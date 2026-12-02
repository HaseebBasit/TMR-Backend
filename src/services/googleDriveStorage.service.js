/**
 * Google Drive Storage Adapter Service (Phase 10P-GD / Phase 10P-GD.6)
 *
 * Production-safe streaming & resumable storage adapter for private Google Drive folders
 * using OAuth 2.0 credentials (scope: https://www.googleapis.com/auth/drive.file).
 *
 * Key properties:
 * - Zero full-file RAM buffering: streams incoming HTTP payloads in 2 MiB (256 KiB-aligned)
 *   chunks directly into Google Drive Resumable Uploads (uploadType=resumable).
 * - Supports both single-request streaming PUT and chunked resumable PUT (Content-Range),
 *   plus status inspection and safe abort/expiry cleanup.
 * - Enforces magic-byte file signature verification on the initial bytes BEFORE sending
 *   any data to Google Drive, and aborts immediately if byte limits are exceeded.
 * - Never makes the Drive folder or uploaded files publicly accessible.
 */

const crypto = require('crypto');
const stream = require('stream');
const { google } = require('googleapis');
const {
  validateAttachmentMetadata,
  verifyStrictFileSignature,
  sanitizeFileName,
  generateSafeUniqueName,
  SIZE_LIMITS_BYTES,
} = require('./storage.service');
const {
  DriveOAuthError,
  normalizeEnvConfigValue,
  getAuthorizedOAuthClient,
  getOAuthConfig,
  isGoogleOAuthConfigured,
  isRevokedOrInvalidGrantError,
  markCredentialRevoked,
  loadStoredCredential,
} = require('./googleDriveOAuth.service');

const UPLOAD_SESSION_TTL_MS = 15 * 60 * 1000; // 15 minutes
const SESSION_REAPER_INTERVAL_MS = 60 * 1000; // 1 minute
const DRIVE_RESUMABLE_GRANULARITY = 256 * 1024; // 256 KiB (Google Drive resumable chunk multiple)
const STREAM_CHUNK_SIZE = 8 * DRIVE_RESUMABLE_GRANULARITY; // 2 MiB
const CLIENT_RECOMMENDED_CHUNK_SIZE = 16 * DRIVE_RESUMABLE_GRANULARITY; // 4 MiB

const pendingUploadSessions = new Map();

// Optional dependency injection for isolated tests
let customDriveClientFactory = null;
let customResumableTransport = null;

function setDriveClientFactory(factoryFn) {
  customDriveClientFactory = typeof factoryFn === 'function' ? factoryFn : null;
}

function resetDriveClientFactory() {
  customDriveClientFactory = null;
}

function setResumableTransport(transport) {
  customResumableTransport = transport || null;
}

function resetResumableTransport() {
  customResumableTransport = null;
}

function clearPendingUploadSessions() {
  pendingUploadSessions.clear();
}

function getConfiguredFolderId() {
  return normalizeEnvConfigValue(process.env.GOOGLE_DRIVE_FOLDER_ID);
}

function isGoogleDriveStorageConfigured() {
  return isGoogleOAuthConfigured() && Boolean(getConfiguredFolderId());
}

/**
 * Returns the active media storage provider ('r2' by default; 'google_drive' only when explicitly enabled).
 */
function getActiveStorageProvider() {
  const raw = process.env.MEDIA_STORAGE_PROVIDER
    ? process.env.MEDIA_STORAGE_PROVIDER.trim().toLowerCase()
    : 'r2';
  if (raw === 'google_drive' || raw === 'gdrive') {
    return 'google_drive';
  }
  return 'r2';
}

/**
 * Non-sensitive diagnostics for Google Drive storage readiness.
 */
async function getDriveStorageStatus() {
  const oauthConfig = getOAuthConfig();
  const folderId = getConfiguredFolderId();
  const stored = await loadStoredCredential({ includeTokens: true }).catch(() => null);
  const missing = [...oauthConfig.missingVariables];
  if (!folderId) missing.push('GOOGLE_DRIVE_FOLDER_ID');

  const connected = Boolean(stored && stored.status === 'connected' && stored.encryptedRefreshToken);

  return {
    provider: 'Google Drive (OAuth 2.0 Resumable)',
    active: getActiveStorageProvider() === 'google_drive',
    configured: missing.length === 0 && connected,
    oauthConfigured: oauthConfig.configured,
    folderConfigured: Boolean(folderId),
    oauthConnected: connected,
    oauthStatus: stored?.status || 'disconnected',
    missingVariables: missing,
  };
}

async function getAuthorizedDriveClient() {
  const folderId = getConfiguredFolderId();
  if (!folderId) {
    throw new DriveOAuthError(
      'GOOGLE_DRIVE_FOLDER_MISSING',
      'GOOGLE_DRIVE_FOLDER_ID is not configured on the server.',
      503
    );
  }

  const auth = await getAuthorizedOAuthClient();
  const drive = customDriveClientFactory
    ? customDriveClientFactory(auth)
    : google.drive({ version: 'v3', auth });

  return { drive, folderId, auth };
}

/**
 * Handles Drive API errors consistently (including mid-flight revoked refresh tokens).
 */
async function handleDriveApiError(err, fallbackMessage) {
  if (err instanceof DriveOAuthError) {
    throw err;
  }
  if (isRevokedOrInvalidGrantError(err)) {
    await markCredentialRevoked({
      code: 'INVALID_GRANT',
      message: 'Google Drive authorization expired or was revoked during API call.',
    });
    throw new DriveOAuthError(
      'GOOGLE_DRIVE_AUTH_REVOKED',
      'Google Drive authorization has expired or been revoked. A Super Admin must reconnect Google Drive.',
      503
    );
  }
  throw new DriveOAuthError(
    'GOOGLE_DRIVE_API_ERROR',
    `${fallbackMessage}: ${err?.message || 'Unknown Drive API error'}`,
    502
  );
}

/**
 * Default Google Drive v3 Resumable Upload HTTP Transport.
 */
const defaultResumableTransport = {
  async initiate({ auth, fileName, mimeType, folderId, totalSize }) {
    const authHeaders =
      typeof auth.getRequestHeaders === 'function'
        ? await auth.getRequestHeaders('https://www.googleapis.com/upload/drive/v3/files')
        : {};

    const headers = {
      ...authHeaders,
      'Content-Type': 'application/json; charset=UTF-8',
      'X-Upload-Content-Type': mimeType || 'application/octet-stream',
    };
    if (totalSize && Number.isFinite(totalSize) && totalSize > 0) {
      headers['X-Upload-Content-Length'] = String(totalSize);
    }

    const res = await fetch(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true&fields=id,name,mimeType,size,parents,md5Checksum',
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: fileName,
          parents: [folderId],
        }),
      }
    );

    if (!res.ok) {
      const errBody = await res.text().catch(() => '');
      const err = new Error(`Google Drive resumable init failed (${res.status}): ${errBody.slice(0, 200)}`);
      err.code = res.status;
      if (errBody.includes('invalid_grant')) {
        err.response = { data: { error: 'invalid_grant' } };
      }
      throw err;
    }

    const location = res.headers.get('location');
    if (!location) {
      throw new Error('Google Drive resumable upload initiation did not return a Location URI.');
    }

    return { sessionUri: location };
  },

  async uploadChunk({ sessionUri, chunkBuffer, startOffset, totalSize, isFinal }) {
    let contentRange;
    if (totalSize && totalSize > 0) {
      if (chunkBuffer.length === 0) {
        contentRange = `bytes */${totalSize}`;
      } else {
        contentRange = `bytes ${startOffset}-${startOffset + chunkBuffer.length - 1}/${totalSize}`;
      }
    } else if (!isFinal) {
      contentRange = `bytes ${startOffset}-${startOffset + chunkBuffer.length - 1}/*`;
    } else if (chunkBuffer.length > 0) {
      const finalTotal = startOffset + chunkBuffer.length;
      contentRange = `bytes ${startOffset}-${finalTotal - 1}/${finalTotal}`;
    } else {
      contentRange = `bytes */${startOffset}`;
    }

    const res = await fetch(sessionUri, {
      method: 'PUT',
      headers: {
        'Content-Length': String(chunkBuffer.length),
        'Content-Range': contentRange,
      },
      body: chunkBuffer,
    });

    if (res.status === 308) {
      const rangeHeader = res.headers.get('range') || '';
      const match = rangeHeader.match(/bytes=0-(\d+)/i);
      return {
        complete: false,
        committedEnd: match ? Number(match[1]) : startOffset + chunkBuffer.length - 1,
      };
    }

    if (res.status === 200 || res.status === 201) {
      const file = await res.json();
      return { complete: true, file };
    }

    if (res.status === 404 || res.status === 410) {
      const err = new DriveOAuthError(
        'GOOGLE_RESUMABLE_SESSION_EXPIRED',
        'Google Drive resumable upload session expired. Please restart upload.',
        410
      );
      throw err;
    }

    const errText = await res.text().catch(() => '');
    const err = new Error(`Google Drive chunk upload failed (${res.status}): ${errText.slice(0, 200)}`);
    err.code = res.status;
    throw err;
  },

  async abort({ sessionUri }) {
    if (!sessionUri) return;
    await fetch(sessionUri, { method: 'DELETE' }).catch(() => null);
  },
};

function getEffectiveResumableTransport() {
  return customResumableTransport || defaultResumableTransport;
}

/**
 * Cleans up an expired or cancelled session's remote resumable URI or partial Drive file.
 */
async function cleanupSessionResources(session) {
  if (!session) return;
  try {
    if (session.googleResumableUri && session.status !== 'uploaded_to_drive') {
      const transport = getEffectiveResumableTransport();
      if (typeof transport.abort === 'function') {
        await transport.abort({ sessionUri: session.googleResumableUri }).catch(() => null);
      }
    }
    if (session.driveFileId) {
      await deleteFile({ fileId: session.driveFileId }).catch(() => null);
    }
  } catch {
    // Best-effort cleanup
  }
}

function sweepExpiredUploadSessions() {
  const now = Date.now();
  for (const [id, session] of pendingUploadSessions.entries()) {
    if (!session || session.expiresAt <= now) {
      pendingUploadSessions.delete(id);
      if (session && !session.consumed && session.status !== 'completed') {
        cleanupSessionResources(session).catch(() => null);
      }
    }
  }
}

const sessionReaperTimer = setInterval(sweepExpiredUploadSessions, SESSION_REAPER_INTERVAL_MS);
if (sessionReaperTimer.unref) {
  sessionReaperTimer.unref();
}

/**
 * Creates a short-lived upload session for direct backend streaming/resumable transfer.
 */
async function createUploadSession({ fileName, fileSize, mimeType, userId, baseUrl = '' }) {
  sweepExpiredUploadSessions();

  const validation = validateAttachmentMetadata({
    fileName,
    mimeType,
    fileSize: typeof fileSize === 'number' ? fileSize : parseInt(fileSize, 10) || 0,
  });

  if (!validation.valid) {
    throw new DriveOAuthError('INVALID_MEDIA_METADATA', validation.error, 400);
  }

  if (!getConfiguredFolderId()) {
    throw new DriveOAuthError(
      'GOOGLE_DRIVE_FOLDER_MISSING',
      'Google Drive target folder (GOOGLE_DRIVE_FOLDER_ID) is not configured on the server.',
      503
    );
  }

  // Verify OAuth connection is valid and active before issuing session
  await getAuthorizedOAuthClient();

  const sessionId = crypto.randomBytes(16).toString('hex');
  const storageKey = `gdrive_pending:${sessionId}`;
  const expiresAt = Date.now() + UPLOAD_SESSION_TTL_MS;
  const maxAllowedBytes = SIZE_LIMITS_BYTES[validation.category] || SIZE_LIMITS_BYTES.default;
  const normalizedBaseUrl = baseUrl ? String(baseUrl).replace(/\/+$/, '') : '';

  pendingUploadSessions.set(sessionId, {
    sessionId,
    storageKey,
    userId: userId ? String(userId) : null,
    originalName: validation.sanitizedFileName,
    safeStorageName: generateSafeUniqueName(validation.sanitizedFileName),
    category: validation.category,
    mimeType: mimeType || 'application/octet-stream',
    detectedMimeType: null,
    expectedSize: typeof fileSize === 'number' ? fileSize : parseInt(fileSize, 10) || 0,
    maxAllowedBytes,
    status: 'pending_binary',
    inFlight: false,
    signatureVerified: false,
    googleResumableUri: null,
    bytesCommittedToDrive: 0,
    bytesReceivedFromClient: 0,
    pendingTailBuffer: Buffer.alloc(0),
    driveFileId: null,
    driveFolderId: getConfiguredFolderId(),
    actualSize: null,
    actualMimeType: null,
    md5Checksum: null,
    expiresAt,
  });

  const relativeUploadPath = `/api/media/google-drive/upload/${sessionId}`;
  return {
    sessionId,
    storageKey,
    uploadUrl: `${normalizedBaseUrl}${relativeUploadPath}`,
    statusUrl: `${normalizedBaseUrl}${relativeUploadPath}/status`,
    resumable: true,
    chunkSizeBytes: CLIENT_RECOMMENDED_CHUNK_SIZE,
    expiresIn: Math.floor(UPLOAD_SESSION_TTL_MS / 1000),
    originalName: validation.sanitizedFileName,
    category: validation.category,
  };
}

/**
 * Parses an HTTP Content-Range header (bytes start-end/total or bytes start-end/*).
 */
function parseContentRange(headerValue) {
  if (!headerValue || typeof headerValue !== 'string') return null;
  const match = headerValue.trim().match(/^bytes\s+(\d+)-(\d+)\/(\d+|\*)$/i);
  if (!match) {
    throw new DriveOAuthError('INVALID_CONTENT_RANGE', 'Malformed Content-Range header.', 400);
  }
  const start = Number(match[1]);
  const end = Number(match[2]);
  const total = match[3] === '*' ? null : Number(match[3]);

  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end < start) {
    throw new DriveOAuthError('INVALID_CONTENT_RANGE', 'Invalid byte range in Content-Range header.', 400);
  }
  if (total !== null && (!Number.isSafeInteger(total) || total <= 0 || end >= total)) {
    throw new DriveOAuthError('INVALID_CONTENT_RANGE', 'Byte range exceeds declared Content-Range total.', 400);
  }

  return {
    start,
    end,
    total,
    chunkLength: end - start + 1,
  };
}

/**
 * Ensures a Google Drive resumable upload session URI is initialized for the upload session.
 */
async function ensureGoogleResumableSession(session, totalSizeHint) {
  if (session.googleResumableUri) return session.googleResumableUri;
  const { folderId, auth } = await getAuthorizedDriveClient();
  const transport = getEffectiveResumableTransport();
  const mimeType = session.detectedMimeType || session.mimeType || 'application/octet-stream';

  try {
    const { sessionUri } = await transport.initiate({
      auth,
      fileName: session.safeStorageName,
      mimeType,
      folderId: session.driveFolderId || folderId,
      totalSize: totalSizeHint || session.expectedSize || 0,
    });
    session.googleResumableUri = sessionUri;
    return sessionUri;
  } catch (err) {
    await handleDriveApiError(err, 'Failed to initiate Google Drive resumable upload session');
  }
}

/**
 * Streams a Node.js Readable request (single PUT or Content-Range chunk) into Google Drive
 * with constant bounded memory (~2 MiB active chunk buffer) and strict signature/size gates.
 */
async function streamUploadForSession({ sessionId, req, userId }) {
  sweepExpiredUploadSessions();

  const session = pendingUploadSessions.get(sessionId);
  if (!session) {
    throw new DriveOAuthError('UPLOAD_SESSION_NOT_FOUND', 'Upload session not found or has expired.', 404);
  }

  if (session.userId && userId && String(session.userId) !== String(userId)) {
    throw new DriveOAuthError('UPLOAD_SESSION_FORBIDDEN', 'You are not authorized to use this upload session.', 403);
  }

  if (session.status === 'uploaded_to_drive' || session.status === 'completed') {
    throw new DriveOAuthError('UPLOAD_SESSION_ALREADY_USED', 'Upload session binary has already been completed.', 409);
  }

  if (session.inFlight) {
    throw new DriveOAuthError('UPLOAD_CONCURRENT_CHUNK', 'Another upload request is currently active for this session.', 409);
  }

  const maxAllowedBytes = session.maxAllowedBytes || SIZE_LIMITS_BYTES[session.category] || SIZE_LIMITS_BYTES.default;
  const range = parseContentRange(req.headers['content-range']);
  const isChunkedRequest = Boolean(range);

  if (range) {
    if (range.start !== session.bytesReceivedFromClient) {
      const err = new DriveOAuthError(
        'UPLOAD_OFFSET_MISMATCH',
        `Expected upload byte offset ${session.bytesReceivedFromClient}, received ${range.start}.`,
        409
      );
      err.expectedOffset = session.bytesReceivedFromClient;
      throw err;
    }
    if (range.total !== null && range.total > maxAllowedBytes) {
      const maxMb = Math.round(maxAllowedBytes / (1024 * 1024));
      throw new DriveOAuthError('FILE_TOO_LARGE', `File size exceeds the permitted limit for ${session.category} (${maxMb} MB maximum).`, 400);
    }
    if (range.end + 1 > maxAllowedBytes) {
      const maxMb = Math.round(maxAllowedBytes / (1024 * 1024));
      throw new DriveOAuthError('FILE_TOO_LARGE', `File size exceeds the permitted limit for ${session.category} (${maxMb} MB maximum).`, 400);
    }
  } else {
    if (session.bytesReceivedFromClient > 0) {
      const err = new DriveOAuthError(
        'UPLOAD_RESUME_REQUIRES_RANGE',
        `Upload session already received ${session.bytesReceivedFromClient} bytes. Resume using Content-Range.`,
        409
      );
      err.expectedOffset = session.bytesReceivedFromClient;
      throw err;
    }
    const contentLengthHeader = req.headers['content-length'] ? Number(req.headers['content-length']) : 0;
    if (contentLengthHeader > maxAllowedBytes) {
      const maxMb = Math.round(maxAllowedBytes / (1024 * 1024));
      throw new DriveOAuthError('FILE_TOO_LARGE', `File size exceeds the permitted limit for ${session.category} (${maxMb} MB maximum).`, 400);
    }
  }

  const isFinalRequest = !isChunkedRequest || (range.total !== null && range.end + 1 === range.total);
  const totalSizeHint = range?.total || (req.headers['content-length'] ? Number(req.headers['content-length']) : 0) || session.expectedSize || 0;

  // Reject if body was accidentally consumed by an earlier JSON parser middleware
  if (req.readableEnded && !Buffer.isBuffer(req.body)) {
    throw new DriveOAuthError('INVALID_BINARY_STREAM', 'Request binary stream was unavailable or already consumed.', 400);
  }

  session.inFlight = true;
  session.expiresAt = Date.now() + UPLOAD_SESSION_TTL_MS;

  // Mock Drive Client Fallback (when customDriveClientFactory is injected without customResumableTransport)
  const useLegacyMockClient = Boolean(customDriveClientFactory && !customResumableTransport);
  if (useLegacyMockClient) {
    try {
      const result = await streamToLegacyMockDrive({
        session,
        req,
        range,
        isFinalRequest,
        maxAllowedBytes,
      });
      return result;
    } finally {
      session.inFlight = false;
    }
  }

  // Production / Staging Resumable Streaming Path (Constant ~2 MiB Buffer Footprint)
  let tailParts = session.pendingTailBuffer.length > 0 ? [session.pendingTailBuffer] : [];
  let tailLen = session.pendingTailBuffer.length;
  let requestBytesReceived = 0;
  let abortedMidStream = false;

  const onAborted = () => {
    abortedMidStream = true;
  };
  req.on('aborted', onAborted);

  try {
    const flushAlignedBuffer = async (chunkToFlush, isFinalFlush, finalTotalBytes) => {
      const sessionUri = await ensureGoogleResumableSession(session, totalSizeHint);
      const transport = getEffectiveResumableTransport();
      const startOffset = session.bytesCommittedToDrive;

      let res;
      try {
        res = await transport.uploadChunk({
          sessionUri,
          chunkBuffer: chunkToFlush,
          startOffset,
          totalSize: isFinalFlush ? finalTotalBytes : (range?.total || (totalSizeHint > 0 ? totalSizeHint : null)),
          isFinal: isFinalFlush,
        });
      } catch (err) {
        await handleDriveApiError(err, 'Failed to stream chunk to Google Drive');
      }

      session.bytesCommittedToDrive += chunkToFlush.length;
      return res;
    };

    const sourceStream = Buffer.isBuffer(req.body) ? stream.Readable.from([req.body]) : req;

    for await (const rawChunk of sourceStream) {
      const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
      if (chunk.length === 0) continue;

      requestBytesReceived += chunk.length;
      if (range && requestBytesReceived > range.chunkLength) {
        throw new DriveOAuthError('INVALID_CONTENT_RANGE', 'Request body exceeded declared Content-Range length.', 400);
      }

      if (session.bytesCommittedToDrive + tailLen + chunk.length > maxAllowedBytes) {
        tailParts = [];
        tailLen = 0;
        await cleanupSessionResources(session);
        pendingUploadSessions.delete(sessionId);
        const maxMb = Math.round(maxAllowedBytes / (1024 * 1024));
        const err = new DriveOAuthError(
          'FILE_TOO_LARGE',
          `File size exceeds the permitted limit for ${session.category} (${maxMb} MB maximum).`,
          400
        );
        err.closeConnection = true;
        throw err;
      }

      tailParts.push(chunk);
      tailLen += chunk.length;

      // Verify strict file signature on initial bytes BEFORE transmitting anything to Google Drive
      if (!session.signatureVerified && tailLen >= 12) {
        const headerBuf = Buffer.concat(tailParts, Math.min(tailLen, 64));
        const sigCheck = verifyStrictFileSignature(headerBuf, session.category, session.originalName);
        if (!sigCheck.valid) {
          tailParts = [];
          tailLen = 0;
          await cleanupSessionResources(session);
          pendingUploadSessions.delete(sessionId);
          const err = new DriveOAuthError('INVALID_FILE_SIGNATURE', sigCheck.error, 400);
          err.closeConnection = true;
          throw err;
        }
        session.signatureVerified = true;
        session.detectedMimeType = sigCheck.detectedType || session.mimeType;
      }

      // Flush in 2 MiB (8 x 256 KiB) aligned slices as data arrives, keeping RAM flat
      while (tailLen > STREAM_CHUNK_SIZE || (tailLen === STREAM_CHUNK_SIZE && (!isFinalRequest || (totalSizeHint > 0 && session.bytesCommittedToDrive + STREAM_CHUNK_SIZE < totalSizeHint)))) {
        const combined = tailParts.length === 1 ? tailParts[0] : Buffer.concat(tailParts, tailLen);
        const sliceToFlush = combined.subarray(0, STREAM_CHUNK_SIZE);
        const remainder = combined.subarray(STREAM_CHUNK_SIZE);

        tailParts = remainder.length > 0 ? [Buffer.from(remainder)] : [];
        tailLen = remainder.length;

        await flushAlignedBuffer(sliceToFlush, false, null);
        session.status = 'uploading_in_progress';
      }
    }

    if (abortedMidStream || req.aborted || (range && requestBytesReceived !== range.chunkLength)) {
      // Interrupted request: discard uncommitted sub-chunk tail and align client offset to last Drive commit
      session.pendingTailBuffer = Buffer.alloc(0);
      session.bytesReceivedFromClient = session.bytesCommittedToDrive;
      session.status = 'uploading_in_progress';
      throw new DriveOAuthError(
        'UPLOAD_INTERRUPTED',
        `Upload interrupted at byte ${session.bytesCommittedToDrive}. Resume from offset ${session.bytesCommittedToDrive}.`,
        499
      );
    }

    if (requestBytesReceived === 0 && session.bytesCommittedToDrive === 0 && tailLen === 0) {
      throw new DriveOAuthError('EMPTY_FILE_BUFFER', 'Uploaded file payload is empty.', 400);
    }

    // If file is very small (< 12 bytes) and signature wasn't checked yet
    if (!session.signatureVerified) {
      const headerBuf = tailParts.length === 1 ? tailParts[0] : Buffer.concat(tailParts, tailLen);
      const sigCheck = verifyStrictFileSignature(headerBuf, session.category, session.originalName);
      if (!sigCheck.valid) {
        await cleanupSessionResources(session);
        pendingUploadSessions.delete(sessionId);
        throw new DriveOAuthError('INVALID_FILE_SIGNATURE', sigCheck.error, 400);
      }
      session.signatureVerified = true;
      session.detectedMimeType = sigCheck.detectedType || session.mimeType;
    }

    if (isFinalRequest) {
      const finalChunk = tailParts.length === 0 ? Buffer.alloc(0) : (tailParts.length === 1 ? tailParts[0] : Buffer.concat(tailParts, tailLen));
      const finalTotalBytes = session.bytesCommittedToDrive + finalChunk.length;
      const result = await flushAlignedBuffer(finalChunk, true, finalTotalBytes);

      if (!result?.complete || !result?.file?.id) {
        throw new DriveOAuthError('GOOGLE_DRIVE_FINALIZE_FAILED', 'Google Drive did not finalize the uploaded file.', 502);
      }

      const file = result.file;
      session.pendingTailBuffer = Buffer.alloc(0);
      session.bytesReceivedFromClient = finalTotalBytes;
      session.status = 'uploaded_to_drive';
      session.driveFileId = file.id;
      session.actualSize = file.size !== undefined ? Number(file.size) : finalTotalBytes;
      session.actualMimeType = file.mimeType || session.detectedMimeType || session.mimeType;
      session.md5Checksum = file.md5Checksum || null;
      session.storageKey = `gdrive:${file.id}`;

      return {
        sessionId,
        partial: false,
        storageKey: `gdrive_pending:${sessionId}`,
        driveFileId: file.id,
        size: session.actualSize,
        mimeType: session.actualMimeType,
        bytesUploaded: session.bytesCommittedToDrive,
      };
    }

    // Non-final chunked request: flush any whole 256 KiB multiples to Google Drive, retain < 256 KiB tail
    const alignedFlushBytes = Math.floor(tailLen / DRIVE_RESUMABLE_GRANULARITY) * DRIVE_RESUMABLE_GRANULARITY;
    if (alignedFlushBytes > 0) {
      const combined = tailParts.length === 1 ? tailParts[0] : Buffer.concat(tailParts, tailLen);
      const toFlush = combined.subarray(0, alignedFlushBytes);
      const remainder = combined.subarray(alignedFlushBytes);
      await flushAlignedBuffer(toFlush, false, null);
      session.pendingTailBuffer = remainder.length > 0 ? Buffer.from(remainder) : Buffer.alloc(0);
    } else {
      session.pendingTailBuffer = tailParts.length === 1 ? tailParts[0] : Buffer.concat(tailParts, tailLen);
    }

    session.bytesReceivedFromClient = session.bytesCommittedToDrive + session.pendingTailBuffer.length;
    session.status = 'uploading_in_progress';

    return {
      sessionId,
      partial: true,
      storageKey: `gdrive_pending:${sessionId}`,
      bytesUploaded: session.bytesCommittedToDrive,
      nextExpectedOffset: session.bytesReceivedFromClient,
    };
  } catch (err) {
    if (!(err instanceof DriveOAuthError) && (abortedMidStream || req.aborted)) {
      session.pendingTailBuffer = Buffer.alloc(0);
      session.bytesReceivedFromClient = session.bytesCommittedToDrive;
      session.status = 'uploading_in_progress';
      throw new DriveOAuthError(
        'UPLOAD_INTERRUPTED',
        `Upload interrupted at byte ${session.bytesCommittedToDrive}. Resume from offset ${session.bytesCommittedToDrive}.`,
        499
      );
    }
    throw err;
  } finally {
    req.removeListener('aborted', onAborted);
    session.inFlight = false;
  }
}

/**
 * Streaming handler for unit tests that inject customDriveClientFactory (drive.files.create).
 */
async function streamToLegacyMockDrive({ session, req, range, isFinalRequest, maxAllowedBytes }) {
  const chunks = session.pendingTailBuffer.length > 0 ? [session.pendingTailBuffer] : [];
  let totalLen = session.pendingTailBuffer.length;
  let requestBytes = 0;

  const sourceStream = Buffer.isBuffer(req.body) ? stream.Readable.from([req.body]) : req;
  for await (const raw of sourceStream) {
    const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    if (chunk.length === 0) continue;
    requestBytes += chunk.length;
    if (totalLen + chunk.length > maxAllowedBytes) {
      chunks.length = 0;
      pendingUploadSessions.delete(session.sessionId);
      const maxMb = Math.round(maxAllowedBytes / (1024 * 1024));
      const err = new DriveOAuthError('FILE_TOO_LARGE', `File size exceeds the permitted limit for ${session.category} (${maxMb} MB maximum).`, 400);
      err.closeConnection = true;
      throw err;
    }
    chunks.push(chunk);
    totalLen += chunk.length;

    if (!session.signatureVerified && totalLen >= 12) {
      const sigCheck = verifyStrictFileSignature(Buffer.concat(chunks, Math.min(totalLen, 64)), session.category, session.originalName);
      if (!sigCheck.valid) {
        chunks.length = 0;
        pendingUploadSessions.delete(session.sessionId);
        const err = new DriveOAuthError('INVALID_FILE_SIGNATURE', sigCheck.error, 400);
        err.closeConnection = true;
        throw err;
      }
      session.signatureVerified = true;
      session.detectedMimeType = sigCheck.detectedType || session.mimeType;
    }
  }

  if (req.aborted || (range && requestBytes !== range.chunkLength)) {
    throw new DriveOAuthError('UPLOAD_INTERRUPTED', 'Upload interrupted before completion.', 499);
  }

  if (totalLen === 0) {
    throw new DriveOAuthError('EMPTY_FILE_BUFFER', 'Uploaded file payload is empty.', 400);
  }

  const combined = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalLen);
  if (!session.signatureVerified) {
    const sigCheck = verifyStrictFileSignature(combined, session.category, session.originalName);
    if (!sigCheck.valid) {
      pendingUploadSessions.delete(session.sessionId);
      throw new DriveOAuthError('INVALID_FILE_SIGNATURE', sigCheck.error, 400);
    }
    session.signatureVerified = true;
    session.detectedMimeType = sigCheck.detectedType || session.mimeType;
  }

  if (!isFinalRequest) {
    session.pendingTailBuffer = combined;
    session.bytesReceivedFromClient = combined.length;
    session.status = 'uploading_in_progress';
    return {
      sessionId: session.sessionId,
      partial: true,
      storageKey: `gdrive_pending:${session.sessionId}`,
      bytesUploaded: 0,
      nextExpectedOffset: combined.length,
    };
  }

  const uploaded = await uploadBufferToDrive({
    buffer: combined,
    fileName: session.originalName,
    mimeType: session.detectedMimeType || session.mimeType,
    category: session.category,
    folderId: session.driveFolderId,
  });

  session.pendingTailBuffer = Buffer.alloc(0);
  session.bytesCommittedToDrive = uploaded.size;
  session.bytesReceivedFromClient = uploaded.size;
  session.status = 'uploaded_to_drive';
  session.driveFileId = uploaded.driveFileId;
  session.actualSize = uploaded.size;
  session.actualMimeType = uploaded.mimeType;
  session.md5Checksum = uploaded.md5Checksum;
  session.storageKey = uploaded.storageKey;

  return {
    sessionId: session.sessionId,
    partial: false,
    storageKey: `gdrive_pending:${session.sessionId}`,
    driveFileId: uploaded.driveFileId,
    size: uploaded.size,
    mimeType: uploaded.mimeType,
    bytesUploaded: uploaded.size,
  };
}

/**
 * Uploads a validated binary buffer into the configured private Google Drive folder.
 * Retained for direct programmatic adapter callers and legacy mock compatibility.
 */
async function uploadBufferToDrive({ buffer, fileName, mimeType, category, folderId: overrideFolderId }) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    throw new DriveOAuthError('EMPTY_FILE_BUFFER', 'Uploaded file payload is empty.', 400);
  }

  const validation = validateAttachmentMetadata({
    fileName,
    mimeType,
    fileSize: buffer.length,
  });
  if (!validation.valid) {
    throw new DriveOAuthError('INVALID_MEDIA_METADATA', validation.error, 400);
  }

  const targetCategory = category || validation.category;
  const maxBytes = SIZE_LIMITS_BYTES[targetCategory] || SIZE_LIMITS_BYTES.default;
  if (buffer.length > maxBytes) {
    const maxMb = Math.round(maxBytes / (1024 * 1024));
    throw new DriveOAuthError(
      'FILE_TOO_LARGE',
      `File size exceeds the permitted limit for ${targetCategory} (${maxMb} MB maximum).`,
      400
    );
  }

  const signatureCheck = verifyStrictFileSignature(buffer, targetCategory, validation.sanitizedFileName);
  if (!signatureCheck.valid) {
    throw new DriveOAuthError('INVALID_FILE_SIGNATURE', signatureCheck.error, 400);
  }

  const { drive, folderId } = await getAuthorizedDriveClient();
  const targetFolderId = overrideFolderId || folderId;
  const safeName = generateSafeUniqueName(validation.sanitizedFileName);
  const effectiveMimeType = signatureCheck.detectedType || mimeType || 'application/octet-stream';

  const passThrough = new stream.PassThrough();
  passThrough.end(buffer);

  try {
    const response = await drive.files.create({
      requestBody: {
        name: safeName,
        parents: [targetFolderId],
      },
      media: {
        mimeType: effectiveMimeType,
        body: passThrough,
      },
      fields: 'id, name, mimeType, size, parents, md5Checksum',
      supportsAllDrives: true,
    });

    const data = response?.data || {};
    if (!data.id) {
      throw new Error('Google Drive API did not return a file ID.');
    }

    return {
      driveFileId: data.id,
      driveFolderId: targetFolderId,
      storageKey: `gdrive:${data.id}`,
      fileName: data.name || safeName,
      originalName: validation.sanitizedFileName,
      mimeType: data.mimeType || effectiveMimeType,
      size: data.size !== undefined ? Number(data.size) : buffer.length,
      md5Checksum: data.md5Checksum || null,
      category: targetCategory,
    };
  } catch (err) {
    await handleDriveApiError(err, 'Failed to upload file binary to Google Drive');
  }
}

/**
 * Completes the binary transfer step from an in-memory Buffer (backward-compatible helper).
 */
async function uploadBinaryForSession({ sessionId, buffer, contentType, userId }) {
  const fakeReq = {
    headers: {
      'content-type': contentType || 'application/octet-stream',
      'content-length': Buffer.isBuffer(buffer) ? String(buffer.length) : '0',
    },
    body: buffer,
    readableEnded: false,
    on() {},
    removeListener() {},
    destroy() {},
  };
  return streamUploadForSession({ sessionId, req: fakeReq, userId });
}

/**
 * Returns non-sensitive status for an active upload session (used for resumable recovery).
 */
function getUploadSessionStatus({ sessionId, userId }) {
  sweepExpiredUploadSessions();

  const session = pendingUploadSessions.get(sessionId);
  if (!session) {
    throw new DriveOAuthError('UPLOAD_SESSION_NOT_FOUND', 'Upload session not found or has expired.', 404);
  }
  if (session.userId && userId && String(session.userId) !== String(userId)) {
    throw new DriveOAuthError('UPLOAD_SESSION_FORBIDDEN', 'You are not authorized to inspect this upload session.', 403);
  }

  return {
    sessionId: session.sessionId,
    status: session.status,
    bytesUploaded: session.bytesCommittedToDrive,
    nextExpectedOffset: session.bytesReceivedFromClient,
    expectedSize: session.expectedSize,
    maxAllowedBytes: session.maxAllowedBytes,
    resumable: true,
    expiresAt: new Date(session.expiresAt).toISOString(),
  };
}

/**
 * Cancels an upload session and cleans up any remote resumable URI or partial Drive file.
 */
async function abortUploadSession({ sessionId, userId }) {
  const session = pendingUploadSessions.get(sessionId);
  if (!session) {
    return { aborted: true, alreadyAbsent: true };
  }
  if (session.userId && userId && String(session.userId) !== String(userId)) {
    throw new DriveOAuthError('UPLOAD_SESSION_FORBIDDEN', 'You are not authorized to cancel this upload session.', 403);
  }

  pendingUploadSessions.delete(sessionId);
  await cleanupSessionResources(session);
  return { aborted: true, sessionId };
}

/**
 * Verifies a Drive file physically exists in the expected folder and is not trashed.
 */
async function verifyFileExists({ fileId, expectedFolderId }) {
  if (!fileId) {
    return { exists: false, error: 'Google Drive fileId is required.' };
  }

  try {
    const { drive, folderId } = await getAuthorizedDriveClient();
    const targetFolder = expectedFolderId || folderId;

    const response = await drive.files.get({
      fileId,
      fields: 'id, name, mimeType, size, parents, trashed, md5Checksum',
      supportsAllDrives: true,
    });

    const file = response?.data;
    if (!file || !file.id || file.trashed) {
      return { exists: false, error: 'File does not exist or is trashed in Google Drive.' };
    }

    if (targetFolder && Array.isArray(file.parents) && !file.parents.includes(targetFolder)) {
      return {
        exists: false,
        error: 'Drive file does not belong to the authorized Media Bank folder.',
      };
    }

    return {
      exists: true,
      driveFileId: file.id,
      name: file.name,
      mimeType: file.mimeType,
      size: file.size !== undefined ? Number(file.size) : undefined,
      parents: file.parents,
      md5Checksum: file.md5Checksum || null,
    };
  } catch (err) {
    if (err instanceof DriveOAuthError) {
      return { exists: false, error: err.message, code: err.code };
    }
    const status = err?.code || err?.response?.status;
    if (status === 404) {
      return { exists: false, error: 'File not found in Google Drive.' };
    }
    if (isRevokedOrInvalidGrantError(err)) {
      await markCredentialRevoked({
        code: 'INVALID_GRANT',
        message: 'Google Drive authorization expired or was revoked during file verification.',
      });
      return {
        exists: false,
        code: 'GOOGLE_DRIVE_AUTH_REVOKED',
        error: 'Google Drive authorization has expired or been revoked.',
      };
    }
    return {
      exists: false,
      error: `Google Drive verification failed: ${err?.message || 'Unknown error'}`,
    };
  }
}

/**
 * Resolves and verifies a pending session or direct gdrive:<fileId> storage key during complete-upload.
 */
async function resolveAndVerifyUpload({ storageKey, userId }) {
  sweepExpiredUploadSessions();

  if (!storageKey || typeof storageKey !== 'string') {
    throw new DriveOAuthError('INVALID_STORAGE_KEY', 'Storage key is required.', 400);
  }

  let driveFileId = null;
  let session = null;

  if (storageKey.startsWith('gdrive_pending:')) {
    const sessionId = storageKey.slice('gdrive_pending:'.length);
    session = pendingUploadSessions.get(sessionId);
    if (!session) {
      throw new DriveOAuthError('UPLOAD_SESSION_NOT_FOUND', 'Upload session expired or not found.', 400);
    }
    if (session.userId && userId && String(session.userId) !== String(userId)) {
      throw new DriveOAuthError('UPLOAD_SESSION_FORBIDDEN', 'Forbidden: upload session belongs to another user.', 403);
    }
    if (session.status !== 'uploaded_to_drive' || !session.driveFileId) {
      throw new DriveOAuthError(
        'UPLOAD_INCOMPLETE',
        'Binary file upload has not been completed for this upload session.',
        400
      );
    }
    driveFileId = session.driveFileId;
  } else if (storageKey.startsWith('gdrive:')) {
    driveFileId = storageKey.slice('gdrive:'.length).trim();
  } else {
    throw new DriveOAuthError('INVALID_STORAGE_KEY', 'Invalid Google Drive storage key format.', 400);
  }

  const verification = await verifyFileExists({
    fileId: driveFileId,
    expectedFolderId: session?.driveFolderId || getConfiguredFolderId(),
  });

  if (!verification.exists) {
    throw new DriveOAuthError(
      verification.code || 'DRIVE_FILE_MISSING',
      verification.error || 'Uploaded file was not found in Google Drive.',
      verification.code === 'GOOGLE_DRIVE_AUTH_REVOKED' ? 503 : 400
    );
  }

  if (session) {
    session.consumed = true;
    pendingUploadSessions.delete(session.sessionId);
  }

  return {
    driveFileId,
    driveFolderId: session?.driveFolderId || getConfiguredFolderId(),
    storageKey: `gdrive:${driveFileId}`,
    originalName: session?.originalName || verification.name,
    mimeType: verification.mimeType || session?.actualMimeType || 'application/octet-stream',
    size: verification.size !== undefined ? verification.size : session?.actualSize || 0,
    md5Checksum: verification.md5Checksum || session?.md5Checksum || null,
  };
}

/**
 * Fetches a readable stream of a private file from Google Drive for authorized backend streaming.
 */
async function getFileStream({ fileId }) {
  if (!fileId) {
    throw new DriveOAuthError('DRIVE_FILE_ID_REQUIRED', 'Google Drive file ID is required.', 400);
  }

  const { drive } = await getAuthorizedDriveClient();
  try {
    const response = await drive.files.get(
      {
        fileId,
        alt: 'media',
        supportsAllDrives: true,
      },
      { responseType: 'stream' }
    );
    return response.data;
  } catch (err) {
    await handleDriveApiError(err, 'Failed to stream file from Google Drive');
  }
}

/**
 * Deletes a file from Google Drive (used for MediaAsset deletion and orphan cleanup).
 */
async function deleteFile({ fileId }) {
  if (!fileId) {
    return { success: false, error: 'Google Drive file ID is required for deletion.' };
  }

  try {
    const { drive } = await getAuthorizedDriveClient();
    await drive.files.delete({
      fileId,
      supportsAllDrives: true,
    });
    return { success: true, fileId };
  } catch (err) {
    const status = err?.code || err?.response?.status;
    if (status === 404) {
      return { success: true, fileId, alreadyAbsent: true };
    }
    if (isRevokedOrInvalidGrantError(err)) {
      await markCredentialRevoked({
        code: 'INVALID_GRANT',
        message: 'Google Drive authorization expired or was revoked during file deletion.',
      });
      return {
        success: false,
        fileId,
        code: 'GOOGLE_DRIVE_AUTH_REVOKED',
        error: 'Google Drive authorization has expired or been revoked.',
      };
    }
    return {
      success: false,
      fileId,
      error: `Failed to delete Google Drive file: ${err?.message || 'Unknown error'}`,
    };
  }
}

/**
 * Extracts Drive file ID from a MediaAsset document when present.
 */
function extractDriveFileId(mediaDoc) {
  if (!mediaDoc) return null;
  if (mediaDoc.driveFileId) return mediaDoc.driveFileId;
  if (typeof mediaDoc.storageKey === 'string' && mediaDoc.storageKey.startsWith('gdrive:')) {
    return mediaDoc.storageKey.slice('gdrive:'.length).trim();
  }
  return null;
}

function getPendingUploadSession(sessionId) {
  return pendingUploadSessions.get(sessionId) || null;
}

function buildContentDisposition(mode, fileName) {
  const safe = sanitizeFileName(fileName || 'media_file');
  if (mode === 'attachment') {
    return `attachment; filename="${encodeURIComponent(safe)}"`;
  }
  return `inline; filename="${encodeURIComponent(safe)}"`;
}

module.exports = {
  UPLOAD_SESSION_TTL_MS,
  DRIVE_RESUMABLE_GRANULARITY,
  STREAM_CHUNK_SIZE,
  CLIENT_RECOMMENDED_CHUNK_SIZE,
  getConfiguredFolderId,
  isGoogleDriveStorageConfigured,
  getActiveStorageProvider,
  getDriveStorageStatus,
  createUploadSession,
  streamUploadForSession,
  getUploadSessionStatus,
  abortUploadSession,
  sweepExpiredUploadSessions,
  uploadBufferToDrive,
  uploadBinaryForSession,
  verifyFileExists,
  resolveAndVerifyUpload,
  getFileStream,
  deleteFile,
  extractDriveFileId,
  getPendingUploadSession,
  buildContentDisposition,
  setDriveClientFactory,
  resetDriveClientFactory,
  setResumableTransport,
  resetResumableTransport,
  clearPendingUploadSessions,
};
