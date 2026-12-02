/**
 * Google Drive OAuth 2.0 Service (Phase 10P-GD)
 *
 * Implements backend-only Authorization Code Flow for personal/shared Google Drive
 * using the minimum required scope: https://www.googleapis.com/auth/drive.file
 *
 * Security invariants:
 * - Never exposes OAuth client secrets, access tokens, or refresh tokens to frontend or logs.
 * - Enforces HMAC-SHA256 signed, single-use, time-bounded OAuth CSRF state parameters.
 * - Stores refresh tokens encrypted at rest via AES-256-GCM (GoogleDriveCredential).
 * - Handles expired/revoked credentials (invalid_grant) safely by marking status revoked.
 */

const crypto = require('crypto');
const mongoose = require('mongoose');
const { google } = require('googleapis');
const { GoogleDriveCredential, AuditLog } = require('../models');
const { encryptOAuthToken, decryptOAuthToken } = require('./encryption.service');
const { validateProductionSecrets } = require('../config/secrets');

const DRIVE_FILE_SCOPE = 'https://www.googleapis.com/auth/drive.file';
const INTEGRATION_KEY = 'google_drive_media_bank';
const STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes

// In-memory CSRF state nonce store (single-use enforcement)
const pendingOAuthStates = new Map();

// Optional dependency injection factories for isolated automated testing
let customOAuth2ClientFactory = null;
let customDriveAboutFactory = null;
let refreshInFlightPromise = null;
let refreshRetryBaseDelayMs = 250;

const TRANSIENT_ERROR_CODES = new Set([
  'ECONNRESET',
  'ETIMEDOUT',
  'ECONNREFUSED',
  'EAI_AGAIN',
  'ENOTFOUND',
  'EPIPE',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_SOCKET',
]);

class DriveOAuthError extends Error {
  constructor(code, message, statusCode = 500) {
    super(message);
    this.name = 'DriveOAuthError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

function setOAuth2ClientFactory(factoryFn) {
  customOAuth2ClientFactory = typeof factoryFn === 'function' ? factoryFn : null;
}

function setDriveAboutFactory(factoryFn) {
  customDriveAboutFactory = typeof factoryFn === 'function' ? factoryFn : null;
}

function resetOAuthFactories() {
  customOAuth2ClientFactory = null;
  customDriveAboutFactory = null;
  refreshInFlightPromise = null;
  refreshRetryBaseDelayMs = 250;
}

function setRefreshRetryDelayMs(ms) {
  refreshRetryBaseDelayMs = typeof ms === 'number' && ms >= 0 ? ms : 250;
}

function clearPendingOAuthStates() {
  pendingOAuthStates.clear();
}

function sweepExpiredOAuthStates() {
  const now = Date.now();
  for (const [nonce, entry] of pendingOAuthStates.entries()) {
    if (!entry || entry.exp <= now) {
      pendingOAuthStates.delete(nonce);
    }
  }
}

function normalizeEnvConfigValue(raw) {
  if (!raw || typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (
    (trimmed.startsWith('<') && trimmed.endsWith('>')) ||
    trimmed.startsWith('REPLACE_WITH_') ||
    trimmed.startsWith('ENTER_')
  ) {
    return '';
  }
  return trimmed;
}

function getOAuthStateSecret() {
  const stateSecret = normalizeEnvConfigValue(process.env.GOOGLE_OAUTH_STATE_SECRET);
  if (stateSecret && stateSecret.length >= 16) {
    return stateSecret;
  }
  const secrets = validateProductionSecrets();
  return `rekhta_gdrive_oauth_state_v1:${secrets.accessSecret}`;
}

function getOAuthConfig() {
  const clientId = normalizeEnvConfigValue(process.env.GOOGLE_OAUTH_CLIENT_ID);
  const clientSecret = normalizeEnvConfigValue(process.env.GOOGLE_OAUTH_CLIENT_SECRET);
  const redirectUri = normalizeEnvConfigValue(process.env.GOOGLE_OAUTH_REDIRECT_URI);
  const folderId = normalizeEnvConfigValue(process.env.GOOGLE_DRIVE_FOLDER_ID);

  const missingVariables = [];
  if (!clientId) missingVariables.push('GOOGLE_OAUTH_CLIENT_ID');
  if (!clientSecret) missingVariables.push('GOOGLE_OAUTH_CLIENT_SECRET');
  if (!redirectUri) missingVariables.push('GOOGLE_OAUTH_REDIRECT_URI');

  return {
    clientId,
    clientSecret,
    redirectUri,
    folderId,
    missingVariables,
    configured: missingVariables.length === 0,
  };
}

function isGoogleOAuthConfigured() {
  return getOAuthConfig().configured;
}

function createOAuth2Client() {
  const config = getOAuthConfig();
  if (!config.configured) {
    throw new DriveOAuthError(
      'GOOGLE_OAUTH_NOT_CONFIGURED',
      `Google Drive OAuth is not configured. Missing environment variables: ${config.missingVariables.join(', ')}.`,
      503
    );
  }

  if (customOAuth2ClientFactory) {
    return customOAuth2ClientFactory({
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      redirectUri: config.redirectUri,
    });
  }

  return new google.auth.OAuth2(config.clientId, config.clientSecret, config.redirectUri);
}

/**
 * Generates an HMAC-SHA256 signed, single-use CSRF state token with 10-minute expiry.
 */
function createOAuthState({ actorId, actorName = 'Super Admin', actorRole = 'super_admin' }) {
  sweepExpiredOAuthStates();

  const nonce = crypto.randomBytes(24).toString('hex');
  const now = Date.now();
  const exp = now + STATE_TTL_MS;

  const payload = {
    nonce,
    actorId: actorId ? String(actorId) : '',
    actorName: String(actorName || 'Super Admin'),
    actorRole: String(actorRole || 'super_admin'),
    iat: now,
    exp,
  };

  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = crypto
    .createHmac('sha256', getOAuthStateSecret())
    .update(encodedPayload)
    .digest('base64url');

  pendingOAuthStates.set(nonce, {
    actorId: payload.actorId,
    exp,
  });

  return `${encodedPayload}.${signature}`;
}

/**
 * Validates HMAC signature, expiration, and single-use nonce for an OAuth callback state.
 */
function verifyAndConsumeOAuthState(stateToken) {
  sweepExpiredOAuthStates();

  if (!stateToken || typeof stateToken !== 'string') {
    return { valid: false, code: 'OAUTH_STATE_MISSING', error: 'Missing OAuth state parameter.' };
  }

  const parts = stateToken.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, code: 'OAUTH_STATE_MALFORMED', error: 'Malformed OAuth state parameter.' };
  }

  const [encodedPayload, providedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', getOAuthStateSecret())
    .update(encodedPayload)
    .digest('base64url');

  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');

  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return { valid: false, code: 'OAUTH_STATE_INVALID_SIGNATURE', error: 'Invalid OAuth state signature.' };
  }

  let payload = null;
  try {
    payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'OAUTH_STATE_CORRUPT', error: 'Unable to decode OAuth state payload.' };
  }

  if (!payload || !payload.nonce || typeof payload.exp !== 'number') {
    return { valid: false, code: 'OAUTH_STATE_INVALID', error: 'Invalid OAuth state claims.' };
  }

  if (Date.now() > payload.exp) {
    pendingOAuthStates.delete(payload.nonce);
    return { valid: false, code: 'OAUTH_STATE_EXPIRED', error: 'OAuth state parameter has expired. Please restart authorization.' };
  }

  const pendingEntry = pendingOAuthStates.get(payload.nonce);
  if (!pendingEntry) {
    return {
      valid: false,
      code: 'OAUTH_STATE_REPLAY_OR_UNKNOWN',
      error: 'OAuth state is unknown or has already been consumed.',
    };
  }

  // Single-use consumption
  pendingOAuthStates.delete(payload.nonce);

  if (pendingEntry.exp < Date.now()) {
    return { valid: false, code: 'OAUTH_STATE_EXPIRED', error: 'OAuth state parameter has expired.' };
  }

  return { valid: true, payload };
}

function isDbConnected() {
  return mongoose.connection.readyState === 1;
}

async function loadStoredCredential({ includeTokens = false } = {}) {
  if (isDbConnected()) {
    const query = GoogleDriveCredential.findOne({ integrationKey: INTEGRATION_KEY });
    if (includeTokens) {
      query.select('+encryptedRefreshToken +encryptedAccessToken');
    }
    const doc = await query.lean();
    if (doc) return doc;
  }

  if (process.env.NODE_ENV === 'production' && !isDbConnected()) {
    throw new DriveOAuthError('DATABASE_UNAVAILABLE', 'Database connection unavailable in production.', 503);
  }

  const mem = GoogleDriveCredential.getMemoryDriveCredential();
  if (!mem) return null;
  if (!includeTokens) {
    const safe = { ...mem };
    delete safe.encryptedRefreshToken;
    delete safe.encryptedAccessToken;
    return safe;
  }
  return mem;
}

async function saveStoredCredential(updateFields) {
  const payload = {
    integrationKey: INTEGRATION_KEY,
    provider: 'google_drive',
    ...updateFields,
    updatedAt: new Date(),
  };

  if (isDbConnected()) {
    const doc = await GoogleDriveCredential.findOneAndUpdate(
      { integrationKey: INTEGRATION_KEY },
      { $set: payload },
      { upsert: true, new: true, runValidators: true }
    )
      .select('+encryptedRefreshToken +encryptedAccessToken')
      .lean();
    return doc;
  }

  if (process.env.NODE_ENV === 'production' || process.env.NODE_ENV === 'staging') {
    throw new DriveOAuthError(
      'DATABASE_UNAVAILABLE',
      `Database connection required to persist OAuth credentials in ${process.env.NODE_ENV}.`,
      503
    );
  }

  const existing = GoogleDriveCredential.getMemoryDriveCredential() || {};
  const merged = {
    _id: existing._id || new mongoose.Types.ObjectId().toString(),
    createdAt: existing.createdAt || new Date(),
    ...existing,
    ...payload,
  };
  GoogleDriveCredential.setMemoryDriveCredential(merged);
  return merged;
}

async function recordOAuthAudit({ actorId, actorName, actorRole, action, description, metadata }) {
  if (!isDbConnected()) return null;
  return AuditLog.create({
    actorId: actorId || null,
    actorName: actorName || 'System',
    actorRole: actorRole || 'super_admin',
    action,
    module: 'MEDIA_GALLERY_OAUTH',
    targetId: INTEGRATION_KEY,
    targetModel: 'GoogleDriveCredential',
    description,
    metadata: metadata || undefined,
  }).catch(() => null);
}

/**
 * Generates the Google OAuth 2.0 consent URL for Super Admin authorization.
 */
function generateAuthorizationUrl({ actorId, actorName, actorRole }) {
  const config = getOAuthConfig();
  const oauth2Client = createOAuth2Client();
  const state = createOAuthState({ actorId, actorName, actorRole });

  const authUrl = oauth2Client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    scope: [DRIVE_FILE_SCOPE],
    state,
    include_granted_scopes: false,
  });

  return {
    authUrl,
    scope: DRIVE_FILE_SCOPE,
    redirectUri: config.redirectUri,
    expiresInSeconds: Math.floor(STATE_TTL_MS / 1000),
  };
}

/**
 * Fetches non-secret Google account email/name using drive.file scope.
 */
async function fetchConnectedAccountProfile(oauth2Client) {
  try {
    const drive = customDriveAboutFactory
      ? customDriveAboutFactory(oauth2Client)
      : google.drive({ version: 'v3', auth: oauth2Client });

    if (!drive?.about?.get) return { email: null, name: null };

    const res = await drive.about.get({ fields: 'user(emailAddress,displayName)' });
    return {
      email: res?.data?.user?.emailAddress || null,
      name: res?.data?.user?.displayName || null,
    };
  } catch {
    return { email: null, name: null };
  }
}

/**
 * Detects whether a Google OAuth error indicates an expired or revoked grant.
 */
function isRevokedOrInvalidGrantError(err) {
  if (!err) return false;
  const code = err?.response?.data?.error || err?.code || '';
  const msg = String(err?.response?.data?.error_description || err?.message || '').toLowerCase();
  return (
    code === 'invalid_grant' ||
    msg.includes('invalid_grant') ||
    msg.includes('token has been expired or revoked') ||
    msg.includes('token has been revoked')
  );
}

/**
 * Detects temporary Google OAuth / network errors safe to retry with backoff.
 */
function isTransientOAuthError(err) {
  if (!err || isRevokedOrInvalidGrantError(err)) return false;
  const status = Number(err?.response?.status || err?.status || err?.code || 0);
  if (status === 429 || (status >= 500 && status <= 599)) return true;
  const errCode = String(err?.code || err?.cause?.code || '').toUpperCase();
  return TRANSIENT_ERROR_CODES.has(errCode);
}

async function sleepMs(ms) {
  if (!ms || ms <= 0) return;
  await new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Persists refreshed access tokens and rotated refresh tokens safely without
 * overwriting an unchanged refresh token ciphertext unnecessarily.
 */
async function persistRefreshedTokens({ accessToken, expiryDate, refreshToken, previousRefreshToken }) {
  if (!accessToken && !refreshToken) return;
  const updates = { lastVerifiedAt: new Date() };
  if (accessToken) {
    updates.encryptedAccessToken = encryptOAuthToken(accessToken);
    if (expiryDate) {
      updates.accessTokenExpiresAt = new Date(expiryDate);
    }
  }
  if (refreshToken && refreshToken !== previousRefreshToken) {
    updates.encryptedRefreshToken = encryptOAuthToken(refreshToken);
  }
  await saveStoredCredential(updates).catch(() => null);
}

/**
 * Handles the backend-only Google OAuth 2.0 callback.
 * Validates CSRF state, exchanges authorization code server-side,
 * encrypts refresh token at rest, and persists connection metadata.
 */
async function handleOAuthCallback({ code, state, error: oauthError }) {
  const stateCheck = verifyAndConsumeOAuthState(state);
  if (!stateCheck.valid) {
    throw new DriveOAuthError(stateCheck.code, stateCheck.error, 400);
  }

  const { actorId, actorName, actorRole } = stateCheck.payload;

  if (oauthError) {
    await recordOAuthAudit({
      actorId,
      actorName,
      actorRole,
      action: 'GOOGLE_DRIVE_OAUTH_DENIED',
      description: `Google Drive OAuth authorization was declined or returned error '${String(oauthError).slice(0, 64)}'.`,
    });
    throw new DriveOAuthError(
      'GOOGLE_OAUTH_ACCESS_DENIED',
      `Google authorization was denied or aborted (${String(oauthError).slice(0, 64)}).`,
      400
    );
  }

  if (!code || typeof code !== 'string' || !code.trim()) {
    throw new DriveOAuthError('GOOGLE_OAUTH_CODE_MISSING', 'Authorization code is required.', 400);
  }

  const oauth2Client = createOAuth2Client();
  let tokens;
  try {
    const tokenResponse = await oauth2Client.getToken(code.trim());
    tokens = tokenResponse?.tokens;
  } catch (err) {
    const isInvalidGrant = isRevokedOrInvalidGrantError(err);
    await recordOAuthAudit({
      actorId,
      actorName,
      actorRole,
      action: 'GOOGLE_DRIVE_OAUTH_CALLBACK_FAILED',
      description: `Google Drive OAuth code exchange failed (${isInvalidGrant ? 'invalid_or_expired_code' : 'exchange_error'}).`,
    });
    throw new DriveOAuthError(
      isInvalidGrant ? 'GOOGLE_OAUTH_INVALID_CODE' : 'GOOGLE_OAUTH_EXCHANGE_FAILED',
      isInvalidGrant
        ? 'Invalid or expired Google authorization code. Please restart the connection flow.'
        : 'Failed to exchange Google authorization code for OAuth tokens.',
      400
    );
  }

  if (!tokens || (!tokens.access_token && !tokens.refresh_token)) {
    throw new DriveOAuthError(
      'GOOGLE_OAUTH_EMPTY_TOKENS',
      'Google OAuth token exchange returned no usable credentials.',
      400
    );
  }

  // Verify minimum scope was granted
  if (tokens.scope) {
    const grantedScopes = String(tokens.scope).split(/\s+/).filter(Boolean);
    if (!grantedScopes.includes(DRIVE_FILE_SCOPE)) {
      throw new DriveOAuthError(
        'GOOGLE_OAUTH_MISSING_SCOPE',
        `Required Google Drive scope (${DRIVE_FILE_SCOPE}) was not granted.`,
        403
      );
    }
  }

  const existing = await loadStoredCredential({ includeTokens: true });
  let effectiveRefreshToken = tokens.refresh_token || null;

  if (!effectiveRefreshToken && existing?.encryptedRefreshToken) {
    try {
      effectiveRefreshToken = decryptOAuthToken(existing.encryptedRefreshToken);
    } catch {
      effectiveRefreshToken = null;
    }
  }

  if (!effectiveRefreshToken) {
    throw new DriveOAuthError(
      'GOOGLE_OAUTH_REFRESH_TOKEN_MISSING',
      'Google did not return a refresh token. Revoke prior app consent in Google Account settings and reconnect.',
      400
    );
  }

  oauth2Client.setCredentials({
    refresh_token: effectiveRefreshToken,
    access_token: tokens.access_token || undefined,
    expiry_date: tokens.expiry_date || undefined,
  });

  const profile = await fetchConnectedAccountProfile(oauth2Client);
  const config = getOAuthConfig();

  const encryptedRefreshToken = encryptOAuthToken(effectiveRefreshToken);
  const encryptedAccessToken = tokens.access_token ? encryptOAuthToken(tokens.access_token) : null;
  const now = new Date();

  await saveStoredCredential({
    status: 'connected',
    encryptedRefreshToken,
    encryptedAccessToken,
    accessTokenExpiresAt: tokens.expiry_date ? new Date(tokens.expiry_date) : null,
    scope: DRIVE_FILE_SCOPE,
    tokenType: tokens.token_type || 'Bearer',
    connectedAccountEmail: profile.email || existing?.connectedAccountEmail || null,
    connectedAccountName: profile.name || existing?.connectedAccountName || null,
    driveFolderId: config.folderId || existing?.driveFolderId || null,
    connectedBy: mongoose.Types.ObjectId.isValid(actorId) ? actorId : null,
    connectedByName: actorName,
    connectedAt: now,
    disconnectedBy: null,
    disconnectedByName: null,
    disconnectedAt: null,
    lastErrorCode: null,
    lastErrorMessage: null,
    lastVerifiedAt: now,
  });

  await recordOAuthAudit({
    actorId,
    actorName,
    actorRole,
    action: 'GOOGLE_DRIVE_OAUTH_CONNECTED',
    description: `Super Admin ${actorName} connected Google Drive storage via OAuth 2.0 (scope: ${DRIVE_FILE_SCOPE}).`,
  });

  return {
    connected: true,
    status: 'connected',
    scope: DRIVE_FILE_SCOPE,
    connectedAccountEmail: profile.email || null,
    connectedAccountName: profile.name || null,
    driveFolderConfigured: Boolean(config.folderId),
    connectedAt: now.toISOString(),
  };
}

/**
 * Returns an authorized OAuth2 client backed by decrypted stored refresh token.
 * Automatically updates rotated refresh tokens or marks credentials revoked on invalid_grant.
 */
async function getAuthorizedOAuthClient() {
  const stored = await loadStoredCredential({ includeTokens: true });
  if (!stored) {
    throw new DriveOAuthError(
      'GOOGLE_DRIVE_NOT_CONNECTED',
      'Google Drive is not connected. A Super Admin must authorize access first.',
      503
    );
  }

  if (stored.status === 'revoked' || stored.status === 'expired') {
    throw new DriveOAuthError(
      'GOOGLE_DRIVE_AUTH_REVOKED',
      'Google Drive authorization has expired or been revoked. Please reconnect Google Drive as Super Admin.',
      503
    );
  }

  if (stored.status !== 'connected' || !stored.encryptedRefreshToken) {
    throw new DriveOAuthError(
      'GOOGLE_DRIVE_NOT_CONNECTED',
      'Google Drive OAuth connection is inactive or missing a refresh token.',
      503
    );
  }

  let refreshToken;
  let accessToken = null;
  try {
    refreshToken = decryptOAuthToken(stored.encryptedRefreshToken);
    if (stored.encryptedAccessToken) {
      accessToken = decryptOAuthToken(stored.encryptedAccessToken);
    }
  } catch {
    throw new DriveOAuthError(
      'GOOGLE_DRIVE_TOKEN_DECRYPT_FAILED',
      'Stored Google Drive credentials could not be decrypted with the active encryption key.',
      500
    );
  }

  if (!refreshToken) {
    throw new DriveOAuthError(
      'GOOGLE_DRIVE_REFRESH_TOKEN_MISSING',
      'Google Drive refresh token is missing. Re-authorization is required.',
      503
    );
  }

  const oauth2Client = createOAuth2Client();
  const expiryMs = stored.accessTokenExpiresAt ? new Date(stored.accessTokenExpiresAt).getTime() : undefined;

  oauth2Client.setCredentials({
    refresh_token: refreshToken,
    ...(accessToken ? { access_token: accessToken } : {}),
    ...(expiryMs ? { expiry_date: expiryMs } : {}),
  });

  // Verify/refresh access token if missing or near expiry (within 60s),
  // deduplicated across concurrent callers and retrying transient failures.
  const needsRefresh = !accessToken || !expiryMs || expiryMs <= Date.now() + 60 * 1000;
  if (needsRefresh && typeof oauth2Client.getAccessToken === 'function') {
    if (!refreshInFlightPromise) {
      refreshInFlightPromise = (async () => {
        const maxRetries = 2;
        let lastErr = null;
        for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
          try {
            const tokenRes = await oauth2Client.getAccessToken();
            const updatedCreds = oauth2Client.credentials || {};
            const freshAccessToken = updatedCreds.access_token || tokenRes?.token || null;
            const freshRefreshToken = updatedCreds.refresh_token || null;
            const freshExpiryDate = updatedCreds.expiry_date || null;

            await persistRefreshedTokens({
              accessToken: freshAccessToken,
              expiryDate: freshExpiryDate,
              refreshToken: freshRefreshToken,
              previousRefreshToken: refreshToken,
            });

            return {
              accessToken: freshAccessToken,
              refreshToken: freshRefreshToken || refreshToken,
              expiryDate: freshExpiryDate,
            };
          } catch (err) {
            lastErr = err;
            if (isRevokedOrInvalidGrantError(err) || attempt >= maxRetries || !isTransientOAuthError(err)) {
              break;
            }
            await sleepMs(refreshRetryBaseDelayMs * 2 ** attempt);
          }
        }
        throw lastErr;
      })().finally(() => {
        refreshInFlightPromise = null;
      });
    }

    try {
      const refreshed = await refreshInFlightPromise;
      oauth2Client.setCredentials({
        refresh_token: refreshed.refreshToken || refreshToken,
        ...(refreshed.accessToken ? { access_token: refreshed.accessToken } : {}),
        ...(refreshed.expiryDate ? { expiry_date: refreshed.expiryDate } : {}),
      });
    } catch (err) {
      if (isRevokedOrInvalidGrantError(err)) {
        await markCredentialRevoked({
          code: 'INVALID_GRANT',
          message: 'Google Drive refresh token expired or was revoked.',
        });
        throw new DriveOAuthError(
          'GOOGLE_DRIVE_AUTH_REVOKED',
          'Google Drive authorization has expired or been revoked. A Super Admin must reconnect Google Drive.',
          503
        );
      }
      throw new DriveOAuthError(
        'GOOGLE_DRIVE_TOKEN_REFRESH_FAILED',
        'Failed to refresh Google Drive access token.',
        503
      );
    }
  }

  // Persist rotated tokens if googleapis SDK performs an in-flight background refresh
  if (typeof oauth2Client.on === 'function') {
    oauth2Client.on('tokens', (tokens) => {
      if (!tokens) return;
      persistRefreshedTokens({
        accessToken: tokens.access_token || null,
        expiryDate: tokens.expiry_date || null,
        refreshToken: tokens.refresh_token || null,
        previousRefreshToken: refreshToken,
      });
    });
  }

  return oauth2Client;
}

async function markCredentialRevoked({ code = 'INVALID_GRANT', message = 'Credentials revoked or expired.' } = {}) {
  await saveStoredCredential({
    status: 'revoked',
    encryptedRefreshToken: null,
    encryptedAccessToken: null,
    accessTokenExpiresAt: null,
    lastErrorCode: code,
    lastErrorMessage: message,
  }).catch(() => null);

  await recordOAuthAudit({
    actorId: null,
    actorName: 'System',
    actorRole: 'system',
    action: 'GOOGLE_DRIVE_OAUTH_CREDENTIALS_REVOKED',
    description: `Google Drive OAuth credentials marked revoked (${code}). Super Admin reconnection required.`,
  });
}

/**
 * Disconnects and revokes stored Google Drive OAuth credentials.
 */
async function disconnectOAuth({ actor }) {
  const stored = await loadStoredCredential({ includeTokens: true });
  let revokeAttempted = false;
  let remoteRevoked = false;

  if (stored && (stored.encryptedRefreshToken || stored.encryptedAccessToken)) {
    try {
      const tokenToRevoke = stored.encryptedRefreshToken
        ? decryptOAuthToken(stored.encryptedRefreshToken)
        : decryptOAuthToken(stored.encryptedAccessToken);

      if (tokenToRevoke && isGoogleOAuthConfigured()) {
        revokeAttempted = true;
        const oauth2Client = createOAuth2Client();
        if (typeof oauth2Client.revokeToken === 'function') {
          await oauth2Client.revokeToken(tokenToRevoke);
          remoteRevoked = true;
        }
      }
    } catch {
      // Proceed with local credential purge even if Google already revoked the token
      remoteRevoked = false;
    }
  }

  const now = new Date();
  await saveStoredCredential({
    status: 'disconnected',
    encryptedRefreshToken: null,
    encryptedAccessToken: null,
    accessTokenExpiresAt: null,
    disconnectedBy: actor && mongoose.Types.ObjectId.isValid(actor.id || actor._id) ? (actor.id || actor._id) : null,
    disconnectedByName: actor?.name || 'Super Admin',
    disconnectedAt: now,
    lastErrorCode: null,
    lastErrorMessage: null,
  });

  await recordOAuthAudit({
    actorId: actor?.id || actor?._id,
    actorName: actor?.name || 'Super Admin',
    actorRole: actor?.role || 'super_admin',
    action: 'GOOGLE_DRIVE_OAUTH_DISCONNECTED',
    description: `Super Admin ${actor?.name || 'Unknown'} disconnected Google Drive OAuth integration (remoteRevoked=${remoteRevoked}).`,
  });

  return {
    connected: false,
    status: 'disconnected',
    revokeAttempted,
    remoteRevoked,
    disconnectedAt: now.toISOString(),
  };
}

/**
 * Returns non-sensitive Google Drive OAuth status diagnostics (Super Admin only).
 */
async function getOAuthStatus() {
  const config = getOAuthConfig();
  const stored = await loadStoredCredential({ includeTokens: true }).catch(() => null);

  const hasRefreshToken = Boolean(stored?.encryptedRefreshToken);
  const status = stored?.status || 'disconnected';
  const connected = status === 'connected' && hasRefreshToken;

  return {
    provider: 'google_drive',
    oauthConfigured: config.configured,
    missingVariables: config.missingVariables,
    redirectUri: config.redirectUri || null,
    scope: DRIVE_FILE_SCOPE,
    driveFolderConfigured: Boolean(config.folderId),
    connected,
    status,
    hasRefreshToken,
    connectedAccountEmail: stored?.connectedAccountEmail || null,
    connectedAccountName: stored?.connectedAccountName || null,
    connectedByName: stored?.connectedByName || null,
    connectedAt: stored?.connectedAt || null,
    disconnectedAt: stored?.disconnectedAt || null,
    lastVerifiedAt: stored?.lastVerifiedAt || null,
    lastErrorCode: stored?.lastErrorCode || null,
    lastErrorMessage: stored?.lastErrorMessage || null,
  };
}

module.exports = {
  DRIVE_FILE_SCOPE,
  INTEGRATION_KEY,
  STATE_TTL_MS,
  DriveOAuthError,
  normalizeEnvConfigValue,
  getOAuthConfig,
  isGoogleOAuthConfigured,
  createOAuth2Client,
  createOAuthState,
  verifyAndConsumeOAuthState,
  generateAuthorizationUrl,
  handleOAuthCallback,
  getAuthorizedOAuthClient,
  markCredentialRevoked,
  disconnectOAuth,
  getOAuthStatus,
  isRevokedOrInvalidGrantError,
  isTransientOAuthError,
  setOAuth2ClientFactory,
  setDriveAboutFactory,
  setRefreshRetryDelayMs,
  resetOAuthFactories,
  clearPendingOAuthStates,
  loadStoredCredential,
  saveStoredCredential,
};
