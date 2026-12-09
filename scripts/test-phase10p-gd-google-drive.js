/**
 * Phase 10P-GD Automated Test Suite:
 * Google Drive OAuth 2.0 Integration & Storage Adapter Verification
 *
 * All Google OAuth and Google Drive API calls are mocked cleanly.
 * Zero real production credentials or network calls are used.
 */

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test_jwt_secret_phase10p_gd_2026_minimum_32_chars';
process.env.JWT_REFRESH_SECRET = 'test_refresh_secret_phase10p_gd_2026_minimum_32_chars';
process.env.GOOGLE_OAUTH_CLIENT_ID = 'mock-google-client-id.apps.googleusercontent.com';
process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'mock-google-client-secret-value';
process.env.GOOGLE_OAUTH_REDIRECT_URI = 'http://localhost:5000/api/media/google-drive/oauth/callback';
process.env.GOOGLE_OAUTH_STATE_SECRET = 'mock-oauth-state-hmac-secret-32chars';
process.env.GOOGLE_OAUTH_TOKEN_ENCRYPTION_KEY = 'mock-oauth-token-aes256-key-32chars';
process.env.GOOGLE_DRIVE_FOLDER_ID = 'mock_precreated_drive_folder_id_01';
process.env.MEDIA_STORAGE_PROVIDER = 'google_drive';

const assert = require('assert');
const http = require('http');
const stream = require('stream');
const jwt = require('jsonwebtoken');
const express = require('express');
const mongoose = require('mongoose');

const { MediaAsset, AuditLog, GoogleDriveCredential } = require('../src/models');
const encryptionService = require('../src/services/encryption.service');
const googleDriveOAuth = require('../src/services/googleDriveOAuth.service');
const googleDriveStorage = require('../src/services/googleDriveStorage.service');
const mediaRoutes = require('../src/routes/media.routes');

const JWT_SECRET = process.env.JWT_SECRET;

// Synthetic test personas
const superAdminUser = {
  id: '507f1f77bcf86cd799439011',
  role: 'super_admin',
  name: 'Super Admin Tester',
  status: 'active',
};
const developerUser = {
  id: '507f1f77bcf86cd799439015',
  role: 'developer',
  name: 'Developer Tester',
  status: 'active',
};
const mediaHeadUser = {
  id: '507f1f77bcf86cd799439012',
  role: 'dept_media',
  designation: 'head',
  department: 'Media',
  name: 'Media Head Tester',
  status: 'active',
};
const mediaMemberUser = {
  id: '507f1f77bcf86cd799439013',
  role: 'dept_media',
  designation: 'member',
  department: 'Media',
  name: 'Media Member Tester',
  status: 'active',
};
const welfareMemberUser = {
  id: '507f1f77bcf86cd799439014',
  role: 'dept_welfare',
  designation: 'member',
  department: 'Welfare',
  name: 'Welfare Member Tester',
  status: 'active',
};

function sign(user) {
  return jwt.sign(user, JWT_SECRET, { expiresIn: '1h' });
}

const tokens = {
  superAdmin: sign(superAdminUser),
  developer: sign(developerUser),
  mediaHead: sign(mediaHeadUser),
  mediaMember: sign(mediaMemberUser),
  welfareMember: sign(welfareMemberUser),
};

// Mock Google OAuth & Drive state
const mockDriveStore = {
  files: new Map(),
  permissionsCreateCalls: [],
  deleteCalls: [],
  nextFileNum: 1,
  failNextDelete: false,
};

const mockOAuthBehavior = {
  mode: 'valid', // 'valid' | 'invalid_grant_code' | 'wrong_scope' | 'no_refresh_token' | 'revoked_refresh' | 'transient_once' | 'delayed_refresh'
  rotatedRefreshToken: null,
  revokedTokens: [],
  refreshCalls: 0,
  transientFailuresLeft: 0,
  profileEmail: 'owner.media@gmail.com',
  profileName: 'Ta\'meer Owner',
};

function installGoogleMocks() {
  googleDriveOAuth.setOAuth2ClientFactory(({ clientId, clientSecret, redirectUri }) => {
    const instance = {
      clientId,
      clientSecret,
      redirectUri,
      credentials: {},
      generateAuthUrl(opts) {
        const params = new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: 'code',
          access_type: opts.access_type || 'offline',
          prompt: opts.prompt || 'consent',
          scope: Array.isArray(opts.scope) ? opts.scope.join(' ') : opts.scope,
          state: opts.state,
        });
        return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
      },
      setCredentials(creds) {
        this.credentials = { ...(creds || {}) };
      },
      async getToken(code) {
        if (mockOAuthBehavior.mode === 'invalid_grant_code' || code === 'expired_code') {
          const err = new Error('invalid_grant');
          err.response = { data: { error: 'invalid_grant', error_description: 'Code was already redeemed or expired.' } };
          throw err;
        }
        if (mockOAuthBehavior.mode === 'wrong_scope') {
          return {
            tokens: {
              access_token: 'mock-access-token-wrong-scope',
              refresh_token: 'mock-refresh-token-wrong-scope',
              scope: 'https://www.googleapis.com/auth/userinfo.email',
              token_type: 'Bearer',
              expiry_date: Date.now() + 3600 * 1000,
            },
          };
        }
        if (mockOAuthBehavior.mode === 'no_refresh_token') {
          return {
            tokens: {
              access_token: 'mock-access-token-only',
              scope: 'https://www.googleapis.com/auth/drive.file',
              token_type: 'Bearer',
              expiry_date: Date.now() + 3600 * 1000,
            },
          };
        }
        return {
          tokens: {
            access_token: 'mock-access-token-12345',
            refresh_token: 'mock-refresh-token-secret-xyz',
            scope: 'https://www.googleapis.com/auth/drive.file',
            token_type: 'Bearer',
            expiry_date: Date.now() + 3600 * 1000,
          },
        };
      },
      async getAccessToken() {
        mockOAuthBehavior.refreshCalls += 1;
        if (mockOAuthBehavior.mode === 'revoked_refresh') {
          const err = new Error('Token has been expired or revoked.');
          err.response = { data: { error: 'invalid_grant', error_description: 'Token has been expired or revoked.' } };
          throw err;
        }
        if (mockOAuthBehavior.mode === 'transient_once' && mockOAuthBehavior.transientFailuresLeft > 0) {
          mockOAuthBehavior.transientFailuresLeft -= 1;
          const err = new Error('Temporary Google OAuth outage');
          err.response = { status: 503, data: { error: 'temporarily_unavailable' } };
          throw err;
        }
        if (mockOAuthBehavior.mode === 'delayed_refresh') {
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        const refreshedAccess = 'mock-refreshed-access-token';
        this.credentials = {
          ...this.credentials,
          access_token: refreshedAccess,
          expiry_date: Date.now() + 3600 * 1000,
          ...(mockOAuthBehavior.rotatedRefreshToken
            ? { refresh_token: mockOAuthBehavior.rotatedRefreshToken }
            : {}),
        };
        return { token: refreshedAccess };
      },
      async revokeToken(token) {
        mockOAuthBehavior.revokedTokens.push(token);
        return { status: 200 };
      },
    };
    return instance;
  });

  googleDriveOAuth.setDriveAboutFactory(() => ({
    about: {
      get: async () => ({
        data: {
          user: {
            emailAddress: mockOAuthBehavior.profileEmail,
            displayName: mockOAuthBehavior.profileName,
          },
        },
      }),
    },
  }));

  googleDriveStorage.setDriveClientFactory(() => ({
    files: {
      create: async ({ requestBody, media }) => {
        const chunks = [];
        await new Promise((resolve, reject) => {
          media.body.on('data', (c) => chunks.push(c));
          media.body.on('end', resolve);
          media.body.on('error', reject);
        });
        const buffer = Buffer.concat(chunks);
        const fileId = `gdrive_file_${mockDriveStore.nextFileNum++}`;
        const record = {
          id: fileId,
          name: requestBody.name,
          parents: requestBody.parents || [],
          mimeType: media.mimeType,
          size: buffer.length,
          buffer,
          trashed: false,
          md5Checksum: 'mockmd5checksum123',
        };
        mockDriveStore.files.set(fileId, record);
        return {
          data: {
            id: record.id,
            name: record.name,
            mimeType: record.mimeType,
            size: String(record.size),
            parents: record.parents,
            md5Checksum: record.md5Checksum,
          },
        };
      },
      get: async ({ fileId, alt }) => {
        const record = mockDriveStore.files.get(fileId);
        if (!record) {
          const err = new Error('File not found');
          err.code = 404;
          throw err;
        }
        if (alt === 'media') {
          const pass = new stream.PassThrough();
          pass.end(record.buffer);
          return { data: pass };
        }
        return {
          data: {
            id: record.id,
            name: record.name,
            mimeType: record.mimeType,
            size: String(record.size),
            parents: record.parents,
            trashed: record.trashed,
            md5Checksum: record.md5Checksum,
          },
        };
      },
      delete: async ({ fileId }) => {
        mockDriveStore.deleteCalls.push(fileId);
        if (mockDriveStore.failNextDelete) {
          mockDriveStore.failNextDelete = false;
          throw new Error('Simulated Drive deletion network failure');
        }
        if (!mockDriveStore.files.has(fileId)) {
          const err = new Error('Not found');
          err.code = 404;
          throw err;
        }
        mockDriveStore.files.delete(fileId);
        return { data: {} };
      },
    },
    permissions: {
      create: async (args) => {
        mockDriveStore.permissionsCreateCalls.push(args);
        return { data: {} };
      },
    },
  }));
}

// In-memory stub for Mongoose MediaAsset & AuditLog models (since test mode disables live DB)
const dbMocks = {
  media: new Map(),
  audits: [],
  failNextMediaCreate: false,
};

const origMediaCreate = MediaAsset.create.bind(MediaAsset);
const origMediaFindById = MediaAsset.findById.bind(MediaAsset);
const origMediaFindOne = MediaAsset.findOne.bind(MediaAsset);
const origMediaFind = MediaAsset.find.bind(MediaAsset);
const origMediaCount = MediaAsset.countDocuments.bind(MediaAsset);
const origMediaDelete = MediaAsset.findByIdAndDelete.bind(MediaAsset);
const origAuditCreate = AuditLog.create.bind(AuditLog);

function installModelMocks() {
  MediaAsset.create = async (data) => {
    if (dbMocks.failNextMediaCreate) {
      dbMocks.failNextMediaCreate = false;
      throw new Error('Simulated MongoDB write outage');
    }
    const id = data._id ? data._id : new mongoose.Types.ObjectId();
    const doc = {
      ...data,
      _id: id,
      createdAt: new Date(),
      updatedAt: new Date(),
      toObject() {
        return { ...this };
      },
      async save() {
        dbMocks.media.set(id.toString(), this);
        return this;
      },
    };
    dbMocks.media.set(id.toString(), doc);
    return doc;
  };

  MediaAsset.findById = async (id) => {
    return dbMocks.media.get(String(id)) || null;
  };

  MediaAsset.findOne = async (filter = {}) => {
    for (const d of dbMocks.media.values()) {
      if (filter.archived?.$ne === true && d.archived === true) continue;
      if (filter.driveFileId && d.driveFileId !== filter.driveFileId) continue;
      return d;
    }
    return null;
  };

  MediaAsset.find = (query = {}) => {
    const items = Array.from(dbMocks.media.values()).filter((d) => {
      if (query.archived?.$ne === true && d.archived === true) return false;
      return true;
    });
    const chain = {
      sort() { return chain; },
      skip() { return chain; },
      limit() { return chain; },
      lean: async () => items.map((d) => ({ ...d })),
    };
    return chain;
  };

  MediaAsset.countDocuments = async (query = {}) => {
    return Array.from(dbMocks.media.values()).filter((d) => {
      if (query.archived?.$ne === true && d.archived === true) return false;
      return true;
    }).length;
  };

  MediaAsset.findByIdAndDelete = async (id) => {
    const existing = dbMocks.media.get(String(id)) || null;
    if (existing) dbMocks.media.delete(String(id));
    return existing;
  };

  AuditLog.create = async (entry) => {
    const record = { _id: new mongoose.Types.ObjectId(), ...entry, createdAt: new Date() };
    dbMocks.audits.push(record);
    return record;
  };
}

function restoreModelMocks() {
  MediaAsset.create = origMediaCreate;
  MediaAsset.findById = origMediaFindById;
  MediaAsset.findOne = origMediaFindOne;
  MediaAsset.find = origMediaFind;
  MediaAsset.countDocuments = origMediaCount;
  MediaAsset.findByIdAndDelete = origMediaDelete;
  AuditLog.create = origAuditCreate;
}

async function runTests() {
  console.log('================================================================');
  console.log('PHASE 10P-GD: GOOGLE DRIVE OAUTH & STORAGE ADAPTER TEST SUITE');
  console.log('================================================================\n');

  installGoogleMocks();
  installModelMocks();

  const app = express();
  app.use(express.json({ limit: '15mb' }));
  app.use('/api/media', mediaRoutes);

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}/api/media`;
  const toAbsUrl = (u) => (u && u.startsWith('http') ? u : `http://127.0.0.1:${port}${u}`);

  let passed = 0;
  let failed = 0;

  async function test(name, fn) {
    try {
      await fn();
      passed++;
      console.log(`  [PASS] ${name}`);
    } catch (err) {
      failed++;
      console.error(`  [FAIL] ${name}`);
      console.error('        ', err.message || err);
    }
  }

  try {
    // -----------------------------------------------------------------------
    // 1. Token Encryption / Decryption & Credential Projection Security
    // -----------------------------------------------------------------------
    console.log('--- 1. Token Encryption / Decryption & Model Security ---');

    await test('1.1 OAuth token encryption uses AES-256-GCM enc:v1 prefix and round-trips cleanly', async () => {
      const secretToken = '1//0gMockRefreshTokenSampleValue_999';
      const encrypted = encryptionService.encryptOAuthToken(secretToken);
      assert(encrypted.startsWith('enc:v1:'), 'Must use enc:v1: authenticated encryption format');
      assert(!encrypted.includes(secretToken), 'Ciphertext must never contain plaintext token');
      const decrypted = encryptionService.decryptOAuthToken(encrypted);
      assert.strictEqual(decrypted, secretToken);
    });

    await test('1.2 Tampered encrypted OAuth token fails authentication tag verification', async () => {
      const encrypted = encryptionService.encryptOAuthToken('1//0gTamperTestToken');
      const tampered = encrypted.slice(0, -4) + 'ffff';
      assert.throws(() => encryptionService.decryptOAuthToken(tampered), /Decryption failed/);
    });

    await test('1.3 GoogleDriveCredential toJSON/toObject strips encryptedRefreshToken and encryptedAccessToken', async () => {
      const doc = new GoogleDriveCredential({
        status: 'connected',
        encryptedRefreshToken: encryptionService.encryptOAuthToken('secret-rt'),
        encryptedAccessToken: encryptionService.encryptOAuthToken('secret-at'),
        connectedAccountEmail: 'owner@gmail.com',
      });
      const json = doc.toJSON();
      assert.strictEqual(json.encryptedRefreshToken, undefined);
      assert.strictEqual(json.encryptedAccessToken, undefined);
      assert.strictEqual(json.connectedAccountEmail, 'owner@gmail.com');
    });

    // -----------------------------------------------------------------------
    // 2. RBAC Restrictions on OAuth Endpoints
    // -----------------------------------------------------------------------
    console.log('\n--- 2. OAuth RBAC & Scope Restrictions ---');

    await test('2.1 OAuth status endpoint rejects unauthenticated (401), media head (403), and developer (403)', async () => {
      const r401 = await fetch(`${baseUrl}/google-drive/oauth/status`);
      assert.strictEqual(r401.status, 401);

      const rMediaHead = await fetch(`${baseUrl}/google-drive/oauth/status`, {
        headers: { Authorization: `Bearer ${tokens.mediaHead}` },
      });
      assert.strictEqual(rMediaHead.status, 403);

      const rDev = await fetch(`${baseUrl}/google-drive/oauth/status`, {
        headers: { Authorization: `Bearer ${tokens.developer}` },
      });
      assert.strictEqual(rDev.status, 403);
    });

    await test('2.2 OAuth URL & disconnect endpoints restricted strictly to Super Admin', async () => {
      const rUrlForbidden = await fetch(`${baseUrl}/google-drive/oauth/url`, {
        headers: { Authorization: `Bearer ${tokens.mediaHead}` },
      });
      assert.strictEqual(rUrlForbidden.status, 403);

      const rDisconnectForbidden = await fetch(`${baseUrl}/google-drive/oauth/disconnect`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokens.developer}` },
      });
      assert.strictEqual(rDisconnectForbidden.status, 403);
    });

    await test('2.3 Super Admin gets OAuth URL with minimum drive.file scope only and no secrets', async () => {
      const res = await fetch(`${baseUrl}/google-drive/oauth/url`, {
        headers: { Authorization: `Bearer ${tokens.superAdmin}` },
      });
      assert.strictEqual(res.status, 200);
      const body = await res.json();
      assert.strictEqual(body.success, true);
      assert.strictEqual(body.scope, 'https://www.googleapis.com/auth/drive.file');
      assert(body.authUrl.includes('drive.file'));
      assert(!body.authUrl.includes('auth/drive&'), 'Must not request broad drive scope');
      assert(!body.authUrl.includes(process.env.GOOGLE_OAUTH_CLIENT_SECRET), 'Must never include client secret');
    });

    await test('2.4 General /storage-status never exposes OAuth tokens, email, or folder ID to ordinary users', async () => {
      const res = await fetch(`${baseUrl}/storage-status`, {
        headers: { Authorization: `Bearer ${tokens.welfareMember}` },
      });
      assert.strictEqual(res.status, 200);
      const text = await res.text();
      assert(!text.includes('mock-refresh-token'));
      assert(!text.includes('mock_precreated_drive_folder_id_01'));
      assert(!text.includes('owner.media@gmail.com'));
    });

    await test('2.5 Missing or placeholder OAuth credentials produce a safe, actionable 503 error', async () => {
      const origId = process.env.GOOGLE_OAUTH_CLIENT_ID;
      const origSecret = process.env.GOOGLE_OAUTH_CLIENT_SECRET;
      const origFolder = process.env.GOOGLE_DRIVE_FOLDER_ID;
      try {
        process.env.GOOGLE_OAUTH_CLIENT_ID = '<ENTER_GOOGLE_OAUTH_CLIENT_ID>';
        process.env.GOOGLE_OAUTH_CLIENT_SECRET = '<ENTER_GOOGLE_OAUTH_CLIENT_SECRET>';
        process.env.GOOGLE_DRIVE_FOLDER_ID = '<ENTER_GOOGLE_DRIVE_FOLDER_ID>';

        const urlRes = await fetch(`${baseUrl}/google-drive/oauth/url`, {
          headers: { Authorization: `Bearer ${tokens.superAdmin}` },
        });
        assert.strictEqual(urlRes.status, 503);
        const urlJson = await urlRes.json();
        assert.strictEqual(urlJson.code, 'GOOGLE_OAUTH_NOT_CONFIGURED');
        assert(urlJson.error.includes('GOOGLE_OAUTH_CLIENT_ID'));
        assert(urlJson.error.includes('GOOGLE_OAUTH_CLIENT_SECRET'));

        const statusRes = await fetch(`${baseUrl}/google-drive/oauth/status`, {
          headers: { Authorization: `Bearer ${tokens.superAdmin}` },
        });
        assert.strictEqual(statusRes.status, 200);
        const statusJson = await statusRes.json();
        assert.strictEqual(statusJson.oauth.oauthConfigured, false);
        assert.strictEqual(statusJson.oauth.driveFolderConfigured, false);
        assert(statusJson.oauth.missingVariables.includes('GOOGLE_OAUTH_CLIENT_ID'));
        assert(statusJson.oauth.missingVariables.includes('GOOGLE_OAUTH_CLIENT_SECRET'));
      } finally {
        process.env.GOOGLE_OAUTH_CLIENT_ID = origId;
        process.env.GOOGLE_OAUTH_CLIENT_SECRET = origSecret;
        process.env.GOOGLE_DRIVE_FOLDER_ID = origFolder;
      }
    });

    // -----------------------------------------------------------------------
    // 3. OAuth State Validation, Callback Exchange & Error Handling
    // -----------------------------------------------------------------------
    console.log('\n--- 3. OAuth State Validation & Callback Flow ---');

    await test('3.1 Missing, malformed, or tampered OAuth state is rejected (400)', async () => {
      const rMissing = await fetch(`${baseUrl}/google-drive/oauth/callback?code=abc`, {
        headers: { Accept: 'application/json' },
      });
      assert.strictEqual(rMissing.status, 400);

      const rTampered = await fetch(`${baseUrl}/google-drive/oauth/callback?code=abc&state=eyJmb28iOiJiYXIifQ.bad_sig`, {
        headers: { Accept: 'application/json' },
      });
      assert.strictEqual(rTampered.status, 400);
      const j = await rTampered.json();
      assert.strictEqual(j.code, 'OAUTH_STATE_INVALID_SIGNATURE');
    });

    await test('3.2 Expired OAuth state is rejected (400)', async () => {
      const realNow = Date.now;
      let fakeNow = realNow();
      Date.now = () => fakeNow;
      try {
        const expiredState = googleDriveOAuth.createOAuthState({
          actorId: superAdminUser.id,
          actorName: superAdminUser.name,
          actorRole: 'super_admin',
        });
        fakeNow += googleDriveOAuth.STATE_TTL_MS + 5000;
        const check = googleDriveOAuth.verifyAndConsumeOAuthState(expiredState);
        assert.strictEqual(check.valid, false);
        assert.strictEqual(check.code, 'OAUTH_STATE_EXPIRED');
      } finally {
        Date.now = realNow;
      }
    });

    await test('3.3 Invalid/expired authorization code rejected cleanly (400)', async () => {
      const urlRes = await fetch(`${baseUrl}/google-drive/oauth/url`, {
        headers: { Authorization: `Bearer ${tokens.superAdmin}` },
      });
      const { authUrl } = await urlRes.json();
      const state = new URL(authUrl).searchParams.get('state');

      mockOAuthBehavior.mode = 'invalid_grant_code';
      const cbRes = await fetch(
        `${baseUrl}/google-drive/oauth/callback?code=expired_code&state=${encodeURIComponent(state)}`,
        { headers: { Accept: 'application/json' } }
      );
      mockOAuthBehavior.mode = 'valid';

      assert.strictEqual(cbRes.status, 400);
      const cbJson = await cbRes.json();
      assert.strictEqual(cbJson.code, 'GOOGLE_OAUTH_INVALID_CODE');

      // Replay with the same state must also be rejected
      const replayRes = await fetch(
        `${baseUrl}/google-drive/oauth/callback?code=valid_code&state=${encodeURIComponent(state)}`,
        { headers: { Accept: 'application/json' } }
      );
      assert.strictEqual(replayRes.status, 400);
      const replayJson = await replayRes.json();
      assert.strictEqual(replayJson.code, 'OAUTH_STATE_REPLAY_OR_UNKNOWN');
    });

    await test('3.4 Missing refresh token on initial consent is rejected cleanly (400)', async () => {
      GoogleDriveCredential.clearMemoryDriveCredential();
      const urlRes = await fetch(`${baseUrl}/google-drive/oauth/url`, {
        headers: { Authorization: `Bearer ${tokens.superAdmin}` },
      });
      const { authUrl } = await urlRes.json();
      const state = new URL(authUrl).searchParams.get('state');

      mockOAuthBehavior.mode = 'no_refresh_token';
      const cbRes = await fetch(
        `${baseUrl}/google-drive/oauth/callback?code=valid_code&state=${encodeURIComponent(state)}`,
        { headers: { Accept: 'application/json' } }
      );
      mockOAuthBehavior.mode = 'valid';

      assert.strictEqual(cbRes.status, 400);
      const cbJson = await cbRes.json();
      assert.strictEqual(cbJson.code, 'GOOGLE_OAUTH_REFRESH_TOKEN_MISSING');
    });

    await test('3.5 Valid OAuth callback stores encrypted refresh token and never returns tokens in HTTP response', async () => {
      const urlRes = await fetch(`${baseUrl}/google-drive/oauth/url`, {
        headers: { Authorization: `Bearer ${tokens.superAdmin}` },
      });
      const { authUrl } = await urlRes.json();
      const state = new URL(authUrl).searchParams.get('state');

      const cbRes = await fetch(
        `${baseUrl}/google-drive/oauth/callback?code=good_auth_code&state=${encodeURIComponent(state)}`,
        { headers: { Accept: 'application/json' } }
      );
      assert.strictEqual(cbRes.status, 200);
      const bodyText = await cbRes.text();
      assert(!bodyText.includes('mock-refresh-token-secret-xyz'), 'Response must never leak refresh token');
      assert(!bodyText.includes('mock-access-token-12345'), 'Response must never leak access token');

      const stored = GoogleDriveCredential.getMemoryDriveCredential();
      assert(stored && stored.status === 'connected');
      assert(stored.encryptedRefreshToken.startsWith('enc:v1:'));

      const statusRes = await fetch(`${baseUrl}/google-drive/oauth/status`, {
        headers: { Authorization: `Bearer ${tokens.superAdmin}` },
      });
      assert.strictEqual(statusRes.status, 200);
      const statusText = await statusRes.text();
      const statusJson = JSON.parse(statusText);
      assert.strictEqual(statusJson.oauth.connected, true);
      assert.strictEqual(statusJson.oauth.hasRefreshToken, true);
      assert(!statusText.includes('mock-refresh-token-secret-xyz'));
    });

    // -----------------------------------------------------------------------
    // 4. Missing / Revoked Refresh Token & Disconnect Lifecycle
    // -----------------------------------------------------------------------
    console.log('\n--- 4. Revoked Refresh Token & Disconnect Handling ---');

    await test('4.1 Revoked refresh token (invalid_grant) marks credential revoked and blocks uploads', async () => {
      // Force refresh by clearing expiry
      const stored = GoogleDriveCredential.getMemoryDriveCredential();
      GoogleDriveCredential.setMemoryDriveCredential({
        ...stored,
        encryptedAccessToken: null,
        accessTokenExpiresAt: new Date(Date.now() - 10000),
      });

      mockOAuthBehavior.mode = 'revoked_refresh';
      const res = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ fileName: 'photo.jpg', fileSize: 1024, mimeType: 'image/jpeg' }),
      });
      mockOAuthBehavior.mode = 'valid';

      assert.strictEqual(res.status, 503);
      const json = await res.json();
      assert.strictEqual(json.code, 'GOOGLE_DRIVE_AUTH_REVOKED');

      const after = GoogleDriveCredential.getMemoryDriveCredential();
      assert.strictEqual(after.status, 'revoked');
      assert.strictEqual(after.encryptedRefreshToken, null);
    });

    await test('4.2 Reconnect then disconnect revokes token and clears stored credentials', async () => {
      // Reconnect
      const urlRes = await fetch(`${baseUrl}/google-drive/oauth/url`, {
        headers: { Authorization: `Bearer ${tokens.superAdmin}` },
      });
      const { authUrl } = await urlRes.json();
      const state = new URL(authUrl).searchParams.get('state');
      const cbRes = await fetch(
        `${baseUrl}/google-drive/oauth/callback?code=reconnect_code&state=${encodeURIComponent(state)}`,
        { headers: { Accept: 'application/json' } }
      );
      assert.strictEqual(cbRes.status, 200);

      // Disconnect
      const discRes = await fetch(`${baseUrl}/google-drive/oauth/disconnect`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokens.superAdmin}` },
      });
      assert.strictEqual(discRes.status, 200);
      const discJson = await discRes.json();
      assert.strictEqual(discJson.oauth.connected, false);
      assert.strictEqual(discJson.oauth.remoteRevoked, true);
      assert(mockOAuthBehavior.revokedTokens.includes('mock-refresh-token-secret-xyz'));

      // Reconnect once more for upload tests
      const urlRes2 = await fetch(`${baseUrl}/google-drive/oauth/url`, {
        headers: { Authorization: `Bearer ${tokens.superAdmin}` },
      });
      const { authUrl: authUrl2 } = await urlRes2.json();
      const state2 = new URL(authUrl2).searchParams.get('state');
      const cbRes2 = await fetch(
        `${baseUrl}/google-drive/oauth/callback?code=reconnect_code_2&state=${encodeURIComponent(state2)}`,
        { headers: { Accept: 'application/json' } }
      );
      assert.strictEqual(cbRes2.status, 200);
    });

    await test('4.3 Concurrent near-expiry requests deduplicate Google OAuth token refresh (single-flight)', async () => {
      const stored = GoogleDriveCredential.getMemoryDriveCredential();
      GoogleDriveCredential.setMemoryDriveCredential({
        ...stored,
        encryptedAccessToken: null,
        accessTokenExpiresAt: new Date(Date.now() - 5000),
      });

      mockOAuthBehavior.refreshCalls = 0;
      mockOAuthBehavior.mode = 'delayed_refresh';
      try {
        const clients = await Promise.all([
          googleDriveOAuth.getAuthorizedOAuthClient(),
          googleDriveOAuth.getAuthorizedOAuthClient(),
          googleDriveOAuth.getAuthorizedOAuthClient(),
          googleDriveOAuth.getAuthorizedOAuthClient(),
          googleDriveOAuth.getAuthorizedOAuthClient(),
        ]);
        assert.strictEqual(mockOAuthBehavior.refreshCalls, 1, 'Expected exactly 1 upstream refresh call across 5 concurrent callers');
        clients.forEach((c) => {
          assert.strictEqual(c.credentials.access_token, 'mock-refreshed-access-token');
        });
      } finally {
        mockOAuthBehavior.mode = 'valid';
      }
    });

    await test('4.4 Transient 503 during OAuth refresh retries safely and preserves unrotated refresh token', async () => {
      const stored = GoogleDriveCredential.getMemoryDriveCredential();
      const origRefreshCipher = stored.encryptedRefreshToken;
      GoogleDriveCredential.setMemoryDriveCredential({
        ...stored,
        encryptedAccessToken: null,
        accessTokenExpiresAt: new Date(Date.now() - 5000),
      });

      googleDriveOAuth.setRefreshRetryDelayMs(5);
      mockOAuthBehavior.refreshCalls = 0;
      mockOAuthBehavior.mode = 'transient_once';
      mockOAuthBehavior.transientFailuresLeft = 2;
      try {
        const client = await googleDriveOAuth.getAuthorizedOAuthClient();
        assert.strictEqual(mockOAuthBehavior.refreshCalls, 3, 'Expected 2 transient retries + 1 succeeding call');
        assert.strictEqual(client.credentials.access_token, 'mock-refreshed-access-token');
        const after = GoogleDriveCredential.getMemoryDriveCredential();
        assert.strictEqual(after.status, 'connected');
        assert.strictEqual(after.encryptedRefreshToken, origRefreshCipher, 'Unrotated refresh token must remain untouched');
      } finally {
        mockOAuthBehavior.mode = 'valid';
        mockOAuthBehavior.transientFailuresLeft = 0;
        googleDriveOAuth.setRefreshRetryDelayMs(250);
      }
    });

    // -----------------------------------------------------------------------
    // 5. Upload Authorization, Signature Validation & Metadata Persistence
    // -----------------------------------------------------------------------
    console.log('\n--- 5. Upload Workflow, Private Delivery, Deletion & Recovery ---');

    await test('5.1 Unauthorized role (dept_welfare) cannot initiate upload session (403)', async () => {
      const res = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.welfareMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ fileName: 'event.jpg', fileSize: 1024, mimeType: 'image/jpeg' }),
      });
      assert.strictEqual(res.status, 403);
    });

    await test('5.2 Spoofed file signature (HTML disguised as .jpg) rejected with 400', async () => {
      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ fileName: 'spoof.jpg', fileSize: 32, mimeType: 'image/jpeg' }),
      });
      assert.strictEqual(sessRes.status, 200);
      const sessJson = await sessRes.json();
      assert.strictEqual(sessJson.provider, 'google_drive');

      const uploadRes = await fetch(toAbsUrl(sessJson.uploadUrl), {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'image/jpeg',
        },
        body: Buffer.from('<html><script>alert(1)</script></html>'),
      });
      assert.strictEqual(uploadRes.status, 400);
      const uploadJson = await uploadRes.json();
      assert.strictEqual(uploadJson.code, 'INVALID_FILE_SIGNATURE');
    });

    let persistedAssetId = null;
    let persistedDriveFileId = null;
    const validJpegBuffer = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);

    await test('5.3 Valid JPEG uploads privately to Drive folder, persists MediaAsset, and sets no public Drive permissions', async () => {
      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'bahawalpur_drive.jpg',
          fileSize: validJpegBuffer.length,
          mimeType: 'image/jpeg',
        }),
      });
      assert.strictEqual(sessRes.status, 200);
      const sessJson = await sessRes.json();

      const putRes = await fetch(toAbsUrl(sessJson.uploadUrl), {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'image/jpeg',
        },
        body: validJpegBuffer,
      });
      assert.strictEqual(putRes.status, 200);
      const putJson = await putRes.json();
      assert(putJson.driveFileId);

      // Complete upload
      const compRes = await fetch(`${baseUrl}/complete-upload`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          storageKey: sessJson.storageKey,
          title: 'Bahawalpur Water Drive Photo',
          originalName: 'bahawalpur_drive.jpg',
          mimeType: 'image/jpeg',
          size: validJpegBuffer.length,
          tags: ['WaterDrive'],
        }),
      });
      assert.strictEqual(compRes.status, 201);
      const compJson = await compRes.json();
      assert.strictEqual(compJson.media.storageProvider, 'google_drive');
      assert.strictEqual(compJson.media.driveFileId, putJson.driveFileId);
      assert.strictEqual(compJson.media.driveFolderId, process.env.GOOGLE_DRIVE_FOLDER_ID);
      assert.strictEqual(compJson.media.url, `/api/media/${compJson.media.id}/view`);
      assert(!compJson.media.url.includes('drive.google.com'));
      assert(!compJson.media.url.includes('googleusercontent.com'));
      assert.strictEqual(mockDriveStore.permissionsCreateCalls.length, 0, 'Must never create public permissions');

      persistedAssetId = compJson.media.id;
      persistedDriveFileId = putJson.driveFileId;
    });

    await test('5.4 Private view and download enforce auth & department sharing and stream bytes safely', async () => {
      const unauthView = await fetch(`${baseUrl}/${persistedAssetId}/view`);
      assert.strictEqual(unauthView.status, 401);

      const unauthDownload = await fetch(`${baseUrl}/${persistedAssetId}/download`);
      assert.strictEqual(unauthDownload.status, 401);

      // Unshared Welfare user must be denied (403)
      const unsharedView = await fetch(`${baseUrl}/${persistedAssetId}/view`, {
        headers: { Authorization: `Bearer ${tokens.welfareMember}` },
      });
      assert.strictEqual(unsharedView.status, 403);

      // Owning Media department member can view & download
      const authView = await fetch(`${baseUrl}/${persistedAssetId}/view`, {
        headers: { Authorization: `Bearer ${tokens.mediaMember}` },
      });
      assert.strictEqual(authView.status, 200);
      assert(authView.headers.get('content-disposition').startsWith('inline;'));
      assert.strictEqual(authView.headers.get('x-content-type-options'), 'nosniff');
      const viewBytes = Buffer.from(await authView.arrayBuffer());
      assert(viewBytes.equals(validJpegBuffer));

      const authDownload = await fetch(`${baseUrl}/${persistedAssetId}/download`, {
        headers: { Authorization: `Bearer ${tokens.mediaMember}` },
      });
      assert.strictEqual(authDownload.status, 200);
      assert(authDownload.headers.get('content-disposition').startsWith('attachment;'));
      const dlBytes = Buffer.from(await authDownload.arrayBuffer());
      assert(dlBytes.equals(validJpegBuffer));
    });

    await test('5.5 Orphan cleanup deletes Drive file if MongoDB MediaAsset persistence fails', async () => {
      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'orphan_check.jpg',
          fileSize: validJpegBuffer.length,
          mimeType: 'image/jpeg',
        }),
      });
      const sessJson = await sessRes.json();

      const putRes = await fetch(toAbsUrl(sessJson.uploadUrl), {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json', // deliberately overwritten below
        },
        body: validJpegBuffer,
      });
      // Re-send with image/jpeg if needed; wait: express.json wouldn't touch PUT if content-type is image/jpeg
      // Actually above header had application/json which would hit express.json, so let's verify!
      assert.strictEqual(putRes.status, 400);

      const putRes2 = await fetch(toAbsUrl(sessJson.uploadUrl), {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'image/jpeg',
        },
        body: validJpegBuffer,
      });
      assert.strictEqual(putRes2.status, 200);
      const { driveFileId: orphanFileId } = await putRes2.json();
      assert(mockDriveStore.files.has(orphanFileId), 'Orphan file temporarily present in Drive');

      dbMocks.failNextMediaCreate = true;
      const compRes = await fetch(`${baseUrl}/complete-upload`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          storageKey: sessJson.storageKey,
          title: 'Orphan Failure Recovery Test',
          originalName: 'orphan_check.jpg',
          mimeType: 'image/jpeg',
        }),
      });
      assert.strictEqual(compRes.status, 500);
      assert(!mockDriveStore.files.has(orphanFileId), 'Orphan Drive file must be deleted on DB failure');
    });

    await test('5.6 Deletion enforces RBAC, preserves DB on Drive failure, and records AuditLog on success', async () => {
      // Non-head media member rejected (403)
      const memberDeleteRes = await fetch(`${baseUrl}/${persistedAssetId}?permanent=true`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokens.mediaMember}` },
      });
      assert.strictEqual(memberDeleteRes.status, 403);

      // Drive delete failure preserves DB record (502)
      mockDriveStore.failNextDelete = true;
      const failDelRes = await fetch(`${baseUrl}/${persistedAssetId}?permanent=true`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokens.mediaHead}` },
      });
      assert.strictEqual(failDelRes.status, 502);
      assert(dbMocks.media.has(persistedAssetId), 'DB record must be preserved when Drive deletion fails');

      // Soft-archive deletion logs MEDIA_ASSET_ARCHIVED and deletes Drive file
      const sessRes2 = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'archive_check.jpg',
          fileSize: validJpegBuffer.length,
          mimeType: 'image/jpeg',
        }),
      });
      const sessJson2 = await sessRes2.json();
      await fetch(toAbsUrl(sessJson2.uploadUrl), {
        method: 'PUT',
        headers: { Authorization: `Bearer ${tokens.mediaMember}` }, // omit Content-Type to test default fallback
        body: validJpegBuffer,
      });
      const compRes2 = await fetch(`${baseUrl}/complete-upload`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          storageKey: sessJson2.storageKey,
          title: 'Archive Audit Test',
          originalName: 'archive_check.jpg',
          mimeType: 'image/jpeg',
        }),
      });
      assert.strictEqual(compRes2.status, 201);
      const compJson2 = await compRes2.json();

      // Verify GET /api/media returns private view URL for authorized Media department, never a direct Drive URL
      const listRes = await fetch(`${baseUrl}`, {
        headers: { Authorization: `Bearer ${tokens.mediaMember}` },
      });
      assert.strictEqual(listRes.status, 200);
      const listJson = await listRes.json();
      const listed = listJson.media.find((m) => m.id === compJson2.media.id);
      assert(listed, 'Uploaded Drive asset appears in gallery list');
      assert.strictEqual(listed.url, `/api/media/${compJson2.media.id}/view`);

      const softDelRes = await fetch(`${baseUrl}/${compJson2.media.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokens.mediaHead}` },
      });
      assert.strictEqual(softDelRes.status, 200);
      assert(!mockDriveStore.files.has(compJson2.media.driveFileId), 'Soft-archive removes Drive binary');
      assert.strictEqual(dbMocks.media.get(compJson2.media.id).archived, true);
      assert.strictEqual(dbMocks.audits[dbMocks.audits.length - 1].action, 'MEDIA_ASSET_ARCHIVED');

      // Authorized permanent deletion removes Drive file, removes DB record, and writes AuditLog
      const auditsBefore = dbMocks.audits.length;
      const okDelRes = await fetch(`${baseUrl}/${persistedAssetId}?permanent=true`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokens.mediaHead}` },
      });
      assert.strictEqual(okDelRes.status, 200);
      assert(!mockDriveStore.files.has(persistedDriveFileId), 'Drive file deleted');
      assert(!dbMocks.media.has(persistedAssetId), 'DB record deleted');
      assert.strictEqual(dbMocks.audits.length, auditsBefore + 1);
      assert.strictEqual(dbMocks.audits[dbMocks.audits.length - 1].action, 'MEDIA_ASSET_DELETED_PERMANENT');
    });

    await test('5.7 Full server app (with CSRF middleware) mounts OAuth callback and media routes cleanly', async () => {
      const fullApp = require('../src/server');
      const fullServer = http.createServer(fullApp);
      await new Promise((resolve) => fullServer.listen(0, resolve));
      const fullPort = fullServer.address().port;
      try {
        const statusRes = await fetch(`http://127.0.0.1:${fullPort}/api/media/google-drive/oauth/status`, {
          headers: { Authorization: `Bearer ${tokens.superAdmin}` },
        });
        assert.strictEqual(statusRes.status, 200);

        // Unauthorized CSRF origin on POST disconnect must be rejected with 403
        const csrfReject = await fetch(`http://127.0.0.1:${fullPort}/api/media/google-drive/oauth/disconnect`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${tokens.superAdmin}`,
            Origin: 'https://evil.example.com',
          },
        });
        assert.strictEqual(csrfReject.status, 403);
      } finally {
        fullServer.close();
      }
    });
  } finally {
    server.close();
    restoreModelMocks();
    googleDriveOAuth.resetOAuthFactories();
    googleDriveStorage.resetDriveClientFactory();
    googleDriveOAuth.clearPendingOAuthStates();
    googleDriveStorage.clearPendingUploadSessions();
    GoogleDriveCredential.clearMemoryDriveCredential();
  }

  console.log('\n----------------------------------------------------------------');
  console.log(`Phase 10P-GD Assertions: ${passed} Passed, ${failed} Failed`);
  console.log('================================================================\n');

  if (failed > 0) process.exit(1);
}

if (require.main === module) {
  runTests().catch((err) => {
    console.error('Fatal test suite error:', err);
    process.exit(1);
  });
}

module.exports = runTests;
