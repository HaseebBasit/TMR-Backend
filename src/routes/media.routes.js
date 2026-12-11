const express = require('express');
const router = express.Router();
const path = require('path');
const mongoose = require('mongoose');
const { MediaAsset, AuditLog } = require('../models');
const {
  protect,
  authorize,
  requireMediaPublisher,
  isMediaPublisher,
  normalizeDesignation,
} = require('../middleware/auth');
const {
  validateAttachmentMetadata,
  detectFileCategory,
  sanitizeFileName,
} = require('../services/storage.service');
const r2Storage = require('../services/r2Storage.service');
const googleDriveOAuth = require('../services/googleDriveOAuth.service');
const googleDriveStorage = require('../services/googleDriveStorage.service');
const mediaAccess = require('../services/mediaAccess.service');

/**
 * Helper to check if a user is authorized to upload / manage media.
 */
function isUserMediaAuthorized(user) {
  if (!user) return false;
  if (user.role === 'super_admin' || user.role === 'developer') return true;
  if (user.role === 'dept_media') return true;
  if (mediaAccess.isCoordinationIncharge(user)) return true;
  if (user.department === 'Media') return true;
  if (Array.isArray(user.memberships) && user.memberships.some((m) => m.department === 'Media')) {
    return true;
  }
  return false;
}

/**
 * Helper to check if a user holds Media Head / Admin deletion & publishing authority.
 */
function isUserMediaHeadOrAdmin(user) {
  if (!user) return false;
  return user.role === 'super_admin' || user.role === 'developer' || isMediaPublisher(user);
}

/**
 * Escapes HTML entities to keep OAuth callback status page safe against XSS.
 */
function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Formats a MediaAsset document safely for authorized portal callers (never exposes tokens/secrets).
 */
function formatPortalMediaDoc(doc) {
  const docId = (doc._id || doc.id).toString();
  return {
    ...doc,
    id: docId,
    department: doc.department || 'Media',
    sharedWithDepartments: Array.isArray(doc.sharedWithDepartments) ? doc.sharedWithDepartments : [],
    sharingHistory: Array.isArray(doc.sharingHistory) ? doc.sharingHistory : [],
    publishedToWebsite: Boolean(doc.publishedToWebsite),
    altText: doc.altText || '',
    galleryCategory: doc.galleryCategory || 'others',
  };
}

/**
 * Shared handler for granting or revoking department access on a MediaAsset.
 */
async function handleMediaShareChange({ req, res, mediaId, targetDepartmentInput, action = 'share', note = '' }) {
  if (!mongoose.Types.ObjectId.isValid(mediaId)) {
    return res.status(404).json({ success: false, error: 'Media asset not found.' });
  }

  const media = await MediaAsset.findById(mediaId);
  if (!media || media.archived) {
    return res.status(404).json({ success: false, error: 'Media asset not found.' });
  }

  if (!mediaAccess.canShareMediaAsset(req.user, media)) {
    return res.status(403).json({
      success: false,
      error: 'Forbidden: Only authorized asset owners, Department Heads, or Super Admin can manage department sharing.',
    });
  }

  const normalizedAction = String(action || 'share').toLowerCase().trim();
  if (!['share', 'revoke'].includes(normalizedAction)) {
    return res.status(400).json({ success: false, error: "Action must be 'share' or 'revoke'." });
  }

  const resolvedDept = await mediaAccess.resolveValidDepartment(targetDepartmentInput);
  if (!resolvedDept) {
    return res.status(400).json({
      success: false,
      error: 'Invalid or unknown target department.',
      code: 'INVALID_TARGET_DEPARTMENT',
    });
  }

  const owningDept = media.department || 'Media';
  if (resolvedDept.name.toLowerCase() === owningDept.toLowerCase()) {
    return res.status(400).json({
      success: false,
      error: `Media asset already belongs to the ${owningDept} department.`,
    });
  }

  const currentShared = Array.isArray(media.sharedWithDepartments) ? [...media.sharedWithDepartments] : [];
  const existsIdx = currentShared.findIndex((d) => d.toLowerCase() === resolvedDept.name.toLowerCase());

  let changed = false;
  if (normalizedAction === 'share' && existsIdx === -1) {
    currentShared.push(resolvedDept.name);
    changed = true;
  } else if (normalizedAction === 'revoke' && existsIdx !== -1) {
    currentShared.splice(existsIdx, 1);
    changed = true;
  }

  if (changed) {
    media.sharedWithDepartments = currentShared;
    if (!Array.isArray(media.sharingHistory)) media.sharingHistory = [];
    media.sharingHistory.push({
      department: resolvedDept.name,
      action: normalizedAction === 'share' ? 'shared' : 'revoked',
      by: req.user.id || req.user._id,
      byName: req.user.name || 'Portal User',
      note: typeof note === 'string' ? note.trim().slice(0, 240) : '',
      timestamp: new Date(),
    });
    await media.save();

    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: normalizedAction === 'share' ? 'MEDIA_ASSET_SHARED' : 'MEDIA_ASSET_SHARE_REVOKED',
      module: 'MEDIA_GALLERY',
      targetId: media._id.toString(),
      targetModel: 'MediaAsset',
      description: `${req.user.name} ${normalizedAction === 'share' ? 'shared' : 'revoked access to'} '${media.title}' for ${resolvedDept.name} department.`,
    }).catch(() => null);
  }

  const savedObj = typeof media.toObject === 'function' ? media.toObject() : media;
  return res.json({
    success: true,
    action: normalizedAction,
    department: resolvedDept.name,
    message:
      normalizedAction === 'share'
        ? `Access granted to ${resolvedDept.name} department.`
        : `Access revoked from ${resolvedDept.name} department.`,
    media: formatPortalMediaDoc(savedObj),
  });
}

/**
 * Streams or redirects a private MediaAsset for authorized view/download endpoints.
 */
async function deliverMediaAsset(media, mode, res) {
  const driveFileId = googleDriveStorage.extractDriveFileId(media);
  const isGoogleDriveAsset =
    media.storageProvider === 'google_drive' ||
    Boolean(driveFileId) ||
    (typeof media.storageKey === 'string' && media.storageKey.startsWith('gdrive:'));

  if (isGoogleDriveAsset) {
    if (!driveFileId) {
      return res.status(404).json({ success: false, error: 'Google Drive file identifier missing.' });
    }
    try {
      const fileStream = await googleDriveStorage.getFileStream({ fileId: driveFileId });
      res.setHeader('Content-Type', media.mimeType || 'application/octet-stream');
      res.setHeader(
        'Content-Disposition',
        googleDriveStorage.buildContentDisposition(mode, media.originalName || media.title)
      );
      res.setHeader('Cache-Control', 'private, no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');

      if (typeof fileStream?.pipe === 'function') {
        fileStream.on('error', () => {
          if (!res.headersSent) {
            res.status(502).json({ success: false, error: 'Failed to stream media file from Google Drive.' });
          } else {
            res.end();
          }
        });
        return fileStream.pipe(res);
      }
      if (Buffer.isBuffer(fileStream)) {
        return res.send(fileStream);
      }
      return res.status(502).json({ success: false, error: 'Invalid media stream returned from Google Drive.' });
    } catch (err) {
      const status = err.statusCode || 502;
      return res.status(status).json({
        success: false,
        error: err.message || 'Failed to retrieve media file from Google Drive.',
        code: err.code || 'GOOGLE_DRIVE_STREAM_FAILED',
      });
    }
  }

  if (media.storageKey && r2Storage.isR2Configured()) {
    const signedUrl =
      mode === 'attachment'
        ? await r2Storage.generatePresignedDownloadUrl({
            key: media.storageKey,
            originalName: media.originalName || media.title,
            expiresIn: 3600,
          })
        : await r2Storage.generatePresignedViewUrl({
            key: media.storageKey,
            contentType: media.mimeType,
            expiresIn: 3600,
          });
    return res.redirect(signedUrl);
  }

  if (media.url) {
    return res.redirect(media.url);
  }

  return res.status(404).json({ success: false, error: 'File location not available.' });
}

// ============================================================================
// GOOGLE DRIVE OAUTH 2.0 ROUTES (Phase 10P-GD — Backend-Only, Super Admin Only)
// ============================================================================

/**
 * @route   GET /api/media/google-drive/oauth/status
 * @desc    Check Google Drive OAuth connection status (non-sensitive diagnostics)
 * @access  Protected (Super Admin ONLY)
 */
router.get('/google-drive/oauth/status', protect, authorize('super_admin'), async (req, res) => {
  try {
    const status = await googleDriveOAuth.getOAuthStatus();
    return res.json({
      success: true,
      activeStorageProvider: googleDriveStorage.getActiveStorageProvider(),
      oauth: status,
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      success: false,
      error: err.message || 'Failed to inspect Google Drive OAuth status.',
      code: err.code || 'GOOGLE_OAUTH_STATUS_ERROR',
    });
  }
});

/**
 * @route   GET /api/media/google-drive/oauth/url
 * @desc    Generate CSRF-protected Google OAuth 2.0 authorization URL (drive.file scope)
 * @access  Protected (Super Admin ONLY)
 */
router.get('/google-drive/oauth/url', protect, authorize('super_admin'), async (req, res) => {
  try {
    const result = googleDriveOAuth.generateAuthorizationUrl({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
    });

    return res.json({
      success: true,
      ...result,
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      success: false,
      error: err.message || 'Failed to generate Google Drive authorization URL.',
      code: err.code || 'GOOGLE_OAUTH_URL_ERROR',
    });
  }
});

/**
 * @route   GET /api/media/google-drive/oauth/callback
 * @desc    Backend-only Google OAuth 2.0 callback; validates CSRF state and exchanges code server-side
 * @access  Protected via HMAC-signed, single-use, expiring OAuth state bound to Super Admin
 */
router.get('/google-drive/oauth/callback', async (req, res) => {
  const wantsJson =
    req.query.format === 'json' ||
    (req.headers.accept && req.headers.accept.includes('application/json') && !req.headers.accept.includes('text/html'));

  try {
    const { code, state, error } = req.query;
    const connection = await googleDriveOAuth.handleOAuthCallback({
      code: typeof code === 'string' ? code : undefined,
      state: typeof state === 'string' ? state : undefined,
      error: typeof error === 'string' ? error : undefined,
    });

    if (wantsJson) {
      return res.status(200).json({
        success: true,
        message: 'Google Drive connected successfully for Media Bank storage.',
        connection,
      });
    }

    const emailDisplay = connection.connectedAccountEmail
      ? `<p>Connected account: <strong>${escapeHtml(connection.connectedAccountEmail)}</strong></p>`
      : '';

    return res
      .status(200)
      .setHeader('Content-Type', 'text/html; charset=utf-8')
      .setHeader('Cache-Control', 'no-store')
      .send(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Google Drive Connected — Ta'meer-e-Rekhta</title></head>
<body style="font-family:system-ui,sans-serif;max-width:560px;margin:60px auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
  <h2 style="color:#065f46;margin-top:0;">Google Drive Connected</h2>
  <p>OAuth 2.0 authorization succeeded with scope <code>${escapeHtml(connection.scope)}</code>.</p>
  ${emailDisplay}
  <p>Encrypted credentials have been stored on the backend. You may close this window and return to the portal.</p>
</body>
</html>`);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    const errorMessage = err.message || 'Google Drive OAuth authorization failed.';
    const errorCode = err.code || 'GOOGLE_OAUTH_CALLBACK_ERROR';

    if (wantsJson) {
      return res.status(statusCode).json({
        success: false,
        error: errorMessage,
        code: errorCode,
      });
    }

    return res
      .status(statusCode)
      .setHeader('Content-Type', 'text/html; charset=utf-8')
      .setHeader('Cache-Control', 'no-store')
      .send(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Google Drive OAuth Error — Ta'meer-e-Rekhta</title></head>
<body style="font-family:system-ui,sans-serif;max-width:560px;margin:60px auto;padding:24px;border:1px solid #fecaca;border-radius:12px;">
  <h2 style="color:#991b1b;margin-top:0;">Google Drive Authorization Failed</h2>
  <p>${escapeHtml(errorMessage)}</p>
  <p><small>Error code: <code>${escapeHtml(errorCode)}</code></small></p>
</body>
</html>`);
  }
});

/**
 * @route   POST /api/media/google-drive/oauth/disconnect
 * @desc    Disconnect and revoke Google Drive OAuth credentials
 * @access  Protected (Super Admin ONLY)
 */
router.post('/google-drive/oauth/disconnect', protect, authorize('super_admin'), async (req, res) => {
  try {
    const result = await googleDriveOAuth.disconnectOAuth({ actor: req.user });
    return res.json({
      success: true,
      message: 'Google Drive OAuth credentials disconnected and purged.',
      oauth: result,
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      success: false,
      error: err.message || 'Failed to disconnect Google Drive OAuth.',
      code: err.code || 'GOOGLE_OAUTH_DISCONNECT_ERROR',
    });
  }
});

/**
 * Resolves the direct backend base URL for large-file binary uploads so browsers
 * bypass the Vercel Next.js rewrite proxy payload limit.
 */
function resolveDirectBackendBaseUrl(req) {
  const isHostedStaging = String(process.env.STAGING_DEPLOYMENT_MODE || '').toLowerCase().trim() === 'true';
  const explicit = googleDriveOAuth.normalizeEnvConfigValue(process.env.BACKEND_PUBLIC_URL);
  const renderUrl = googleDriveOAuth.normalizeEnvConfigValue(process.env.RENDER_EXTERNAL_URL);
  const configured = (explicit || renderUrl || '').replace(/\/+$/, '');

  if (isHostedStaging) {
    if (!configured || /^https:\/\/tmr-backend-6smd\.onrender\.com(\/|$)/i.test(configured)) {
      throw new googleDriveOAuth.DriveOAuthError(
        'STAGING_BACKEND_URL_MISCONFIGURED',
        'Staging deployment mode requires an explicit non-production BACKEND_PUBLIC_URL or RENDER_EXTERNAL_URL.',
        503
      );
    }
    return configured;
  }

  if (configured) return configured;

  if (process.env.NODE_ENV === 'production') {
    return 'https://tmr-backend-6smd.onrender.com';
  }

  const localPort = req.socket?.localPort;
  const rawHost = String(req.headers?.host || '').toLowerCase();
  if (localPort && (rawHost.startsWith('localhost') || rawHost.startsWith('127.0.0.1'))) {
    const hostname = rawHost.startsWith('localhost') ? 'localhost' : '127.0.0.1';
    return `http://${hostname}:${localPort}`;
  }

  return '';
}

/**
 * @route   GET /api/media/google-drive/upload/:sessionId/status
 * @desc    Inspect committed byte offset for a resumable Google Drive upload session
 * @access  Protected (Media Department, Super Admin, Developer; session owner)
 */
router.get('/google-drive/upload/:sessionId/status', protect, (req, res) => {
  try {
    if (!isUserMediaAuthorized(req.user)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have permission to inspect upload sessions.',
      });
    }
    const status = googleDriveStorage.getUploadSessionStatus({
      sessionId: req.params.sessionId,
      userId: req.user.id || req.user._id,
    });
    return res.status(200).json({ success: true, ...status });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      success: false,
      error: err.message || 'Failed to retrieve upload session status.',
      code: err.code || 'UPLOAD_SESSION_STATUS_ERROR',
    });
  }
});

/**
 * @route   DELETE /api/media/google-drive/upload/:sessionId
 * @desc    Cancel an interrupted Google Drive upload session and clean up remote state
 * @access  Protected (Media Department, Super Admin, Developer; session owner)
 */
router.delete('/google-drive/upload/:sessionId', protect, async (req, res) => {
  try {
    if (!isUserMediaAuthorized(req.user)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have permission to cancel upload sessions.',
      });
    }
    const result = await googleDriveStorage.abortUploadSession({
      sessionId: req.params.sessionId,
      userId: req.user.id || req.user._id,
    });
    return res.status(200).json({ success: true, ...result });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      success: false,
      error: err.message || 'Failed to cancel upload session.',
      code: err.code || 'UPLOAD_SESSION_ABORT_ERROR',
    });
  }
});

/**
 * @route   PUT /api/media/google-drive/upload/:sessionId
 * @desc    Stream raw binary payload (full or Content-Range chunk) into Google Drive resumable upload
 * @access  Protected (Media Department, Super Admin, Developer)
 */
router.put(
  '/google-drive/upload/:sessionId',
  protect,
  (req, res, next) => {
    if (!isUserMediaAuthorized(req.user)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have permission to upload media deliverables.',
      });
    }
    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    if (contentType.includes('application/json') || contentType.includes('+json')) {
      return res.status(400).json({
        success: false,
        error: 'Binary file payload is required (JSON content-type is not valid for binary upload).',
        code: 'INVALID_BINARY_CONTENT_TYPE',
      });
    }
    return next();
  },
  async (req, res) => {
    try {
      const { sessionId } = req.params;
      const uploaded = await googleDriveStorage.streamUploadForSession({
        sessionId,
        req,
        userId: req.user.id || req.user._id,
      });

      if (uploaded.bytesUploaded !== undefined) {
        res.setHeader('X-Upload-Offset', String(uploaded.bytesUploaded));
      }

      return res.status(200).json({
        success: true,
        ...uploaded,
      });
    } catch (err) {
      if (err.expectedOffset !== undefined) {
        res.setHeader('X-Upload-Offset', String(err.expectedOffset));
      }
      if (err.closeConnection) {
        res.setHeader('Connection', 'close');
      }
      return res.status(err.statusCode || 500).json({
        success: false,
        error: err.message || 'Failed to stream file binary to Google Drive.',
        code: err.code || 'GOOGLE_DRIVE_UPLOAD_FAILED',
        ...(err.expectedOffset !== undefined
          ? { expectedOffset: err.expectedOffset, nextExpectedOffset: err.expectedOffset }
          : {}),
      });
    }
  }
);

/**
 * @route   GET /api/media/storage-status
 * @desc    Check storage configuration status (Non-sensitive diagnostics, preserves R2 contract)
 * @access  Protected (All authenticated portal users)
 */
router.get('/storage-status', protect, async (req, res) => {
  try {
    const status = r2Storage.getR2Status();
    const activeProvider = googleDriveStorage.getActiveStorageProvider();
    return res.json({
      success: true,
      activeProvider,
      storage: status,
      providers: {
        r2: { configured: status.configured },
        googleDrive: { configured: googleDriveStorage.isGoogleDriveStorageConfigured() },
      },
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: 'Failed to inspect storage status.' });
  }
});

/**
 * @route   GET /api/media/departments
 * @desc    List valid active departments available for Media Bank sharing
 * @access  Protected (All authenticated portal users)
 */
router.get('/departments', protect, async (req, res) => {
  try {
    const departments = await mediaAccess.listShareableDepartments();
    return res.json({ success: true, departments });
  } catch {
    return res.status(500).json({ success: false, error: 'Failed to list shareable departments.' });
  }
});

/**
 * @route   GET /api/media
 * @desc    Fetch department-scoped portal gallery assets from MongoDB Atlas
 * @access  Protected (All authenticated portal users; strictly filtered by ownership/sharing)
 */
router.get('/', protect, async (req, res) => {
  try {
    const { status, fileType, category, search, sharedWithMe, department, page = 1, limit = 50 } = req.query;
    const baseQuery = { archived: { $ne: true } };

    if (status && status !== 'all') {
      baseQuery.publicationStatus = status;
    }
    if (fileType && fileType !== 'all') {
      baseQuery.fileType = fileType;
    }
    if (category && category !== 'all') {
      baseQuery.tags = category;
    }
    if (department && typeof department === 'string' && department.trim() && department !== 'all') {
      const escapedDept = department.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      baseQuery.department = new RegExp(`^${escapedDept}$`, 'i');
    }
    if (sharedWithMe === 'true') {
      const userDepts = mediaAccess.resolveUserDepartments(req.user).map(
        (d) => new RegExp(`^${d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i')
      );
      baseQuery.sharedWithDepartments = { $in: userDepts };
    }
    if (search && typeof search === 'string' && search.trim()) {
      const searchRegex = new RegExp(search.trim(), 'i');
      baseQuery.$or = [
        { title: searchRegex },
        { description: searchRegex },
        { caption: searchRegex },
        { tags: searchRegex },
        { originalName: searchRegex },
      ];
    }

    const query = mediaAccess.buildScopedMediaQuery(req.user, baseQuery);

    const pageNum = Math.max(1, parseInt(page, 10) || 1);
    const limitNum = Math.min(100, Math.max(1, parseInt(limit, 10) || 50));
    const skip = (pageNum - 1) * limitNum;

    const [total, mediaDocs] = await Promise.all([
      MediaAsset.countDocuments(query),
      MediaAsset.find(query)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limitNum)
        .lean(),
    ]);

    // Format and resolve preview URLs
    const formattedMedia = await Promise.all(
      mediaDocs.map(async (doc) => {
        const docId = doc._id.toString();
        let displayUrl = doc.url;

        const isDriveAsset =
          doc.storageProvider === 'google_drive' ||
          Boolean(doc.driveFileId) ||
          (typeof doc.storageKey === 'string' && doc.storageKey.startsWith('gdrive:'));

        if (isDriveAsset) {
          // Never expose direct Google Drive URLs; always route through authorized backend view endpoint
          displayUrl = `/api/media/${docId}/view`;
        } else if (doc.storageKey && r2Storage.isR2Configured() && (!doc.url || doc.url.startsWith('/api/media/'))) {
          // If asset has an R2 storageKey and R2 is configured, resolve view URL if needed
          try {
            displayUrl = await r2Storage.generatePresignedViewUrl({
              key: doc.storageKey,
              contentType: doc.mimeType,
              expiresIn: 3600,
            });
          } catch {
            displayUrl = doc.url;
          }
        }

        return formatPortalMediaDoc({
          ...doc,
          url: displayUrl,
        });
      })
    );

    return res.json({
      success: true,
      count: formattedMedia.length,
      total,
      page: pageNum,
      pages: Math.ceil(total / limitNum) || 1,
      media: formattedMedia,
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: `Failed to fetch media assets from database: ${err.message}`,
    });
  }
});

/**
 * @route   POST /api/media/upload-session
 * @desc    Request an authorized presigned upload session for Cloudflare R2
 * @access  Protected (Media Department, Super Admin, Developer)
 */
router.post('/upload-session', protect, async (req, res) => {
  try {
    if (!isUserMediaAuthorized(req.user)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have permission to upload media deliverables.',
      });
    }

    const { fileName, fileSize, mimeType, fileType, title } = req.body;

    if (!fileName || typeof fileName !== 'string') {
      return res.status(400).json({ success: false, error: 'File name is required.' });
    }

    // Validate attachment metadata & size boundaries
    const validation = validateAttachmentMetadata({
      fileName,
      mimeType,
      fileSize: typeof fileSize === 'number' ? fileSize : parseInt(fileSize, 10) || 0,
    });

    if (!validation.valid) {
      return res.status(400).json({ success: false, error: validation.error });
    }

    const activeProvider = googleDriveStorage.getActiveStorageProvider();

    if (activeProvider === 'google_drive') {
      const driveSession = await googleDriveStorage.createUploadSession({
        fileName,
        fileSize,
        mimeType,
        userId: req.user.id || req.user._id,
        baseUrl: resolveDirectBackendBaseUrl(req),
      });

      return res.status(200).json({
        success: true,
        provider: 'google_drive',
        directUpload: true,
        resumable: driveSession.resumable,
        chunkSizeBytes: driveSession.chunkSizeBytes,
        uploadUrl: driveSession.uploadUrl,
        statusUrl: driveSession.statusUrl,
        storageKey: driveSession.storageKey,
        sessionId: driveSession.sessionId,
        expiresIn: driveSession.expiresIn,
        originalName: driveSession.originalName,
        mimeType,
        size: fileSize,
        category: driveSession.category,
      });
    }

    // Ensure Cloudflare R2 is configured
    if (!r2Storage.isR2Configured()) {
      return res.status(503).json({
        success: false,
        error:
          'Cloudflare R2 storage credentials are not configured on the server. Please set R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, and R2_BUCKET_NAME in server environment.',
      });
    }

    // Generate unique storage key and presigned upload URL
    const storageKey = r2Storage.generateStorageKey(validation.sanitizedFileName, validation.category);
    const presigned = await r2Storage.generatePresignedUploadUrl({
      key: storageKey,
      contentType: mimeType || 'application/octet-stream',
      contentLength: typeof fileSize === 'number' ? fileSize : undefined,
      expiresIn: 900, // 15 minutes
    });

    return res.status(200).json({
      success: true,
      provider: 'r2',
      uploadUrl: presigned.uploadUrl,
      storageKey: presigned.key,
      expiresIn: presigned.expiresIn,
      originalName: validation.sanitizedFileName,
      mimeType,
      size: fileSize,
      category: validation.category,
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      success: false,
      error: `Failed to initialize upload session: ${err.message}`,
      ...(err.code ? { code: err.code } : {}),
    });
  }
});

/**
 * @route   POST /api/media/complete-upload
 * @desc    Verify uploaded storage object and persist permanent MediaAsset record to MongoDB Atlas
 * @access  Protected (Media Department, Super Admin, Developer)
 */
router.post('/complete-upload', protect, async (req, res) => {
  try {
    if (!isUserMediaAuthorized(req.user)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have permission to upload media deliverables.',
      });
    }

    const {
      storageKey,
      title,
      description,
      caption,
      altText,
      galleryCategory,
      department: requestedDepartment,
      fileType,
      originalName,
      mimeType,
      size,
      tags,
      shareWithDepartments,
      publicationStatus,
      publishToWebsite,
    } = req.body;

    // Media Head / Director may publish an image straight to the public website Gallery on upload
    const wantsWebsite = publishToWebsite === true || publishToWebsite === 'true';
    if (wantsWebsite && !isMediaPublisher(req.user)) {
      return res.status(403).json({
        success: false,
        error: 'Only the Media Head or Media Director can publish directly to the website Gallery.',
      });
    }

    if (!storageKey || typeof storageKey !== 'string') {
      return res.status(400).json({ success: false, error: 'Storage key is required to complete upload.' });
    }
    if (!title || typeof title !== 'string' || !title.trim()) {
      return res.status(400).json({ success: false, error: 'Media title is required.' });
    }

    const isGoogleDriveKey =
      storageKey.startsWith('gdrive_pending:') || storageKey.startsWith('gdrive:');
    const activeProvider = googleDriveStorage.getActiveStorageProvider();

    if (isGoogleDriveKey && activeProvider !== 'google_drive') {
      return res.status(400).json({
        success: false,
        error: 'Google Drive storage provider is not active on this server.',
      });
    }

    const isHead = isUserMediaHeadOrAdmin(req.user);
    const initialStatus =
      (publicationStatus === 'published' || wantsWebsite) && isHead ? 'published' : 'pending_review';

    if (isGoogleDriveKey) {
      const verified = await googleDriveStorage.resolveAndVerifyUpload({
        storageKey,
        userId: req.user.id || req.user._id,
      });

      const duplicateExisting = await MediaAsset.findOne({
        driveFileId: verified.driveFileId,
        archived: { $ne: true },
      });
      if (duplicateExisting) {
        return res.status(409).json({
          success: false,
          error: 'This Google Drive file has already been registered in the Media Bank.',
          code: 'DUPLICATE_MEDIA_ASSET',
          mediaId: duplicateExisting._id.toString(),
        });
      }

      const ownerDepartment = mediaAccess.resolveUploaderDepartment(req.user, requestedDepartment);
      // Departments the uploader chose to send this asset to (validated; the owner department is skipped).
      const initialShares = [];
      for (const raw of Array.isArray(shareWithDepartments) ? shareWithDepartments.slice(0, 20) : []) {
        const dept = await mediaAccess.resolveValidDepartment(String(raw || ''));
        if (dept && dept.name.toLowerCase() !== String(ownerDepartment).toLowerCase() && !initialShares.includes(dept.name)) {
          initialShares.push(dept.name);
        }
      }
      const assetId = new mongoose.Types.ObjectId();
      const privateViewUrl = `/api/media/${assetId.toString()}/view`;
      const detectedCategory = detectFileCategory(
        originalName || verified.originalName,
        verified.mimeType || mimeType
      );
      const effectiveFileType = fileType || detectedCategory || 'image';
      const normalizedTags = Array.isArray(tags) ? tags : tags ? [tags] : ['Gallery'];
      if (wantsWebsite && effectiveFileType !== 'image') {
        await googleDriveStorage.deleteFile({ fileId: verified.driveFileId }).catch(() => null);
        return res.status(400).json({
          success: false,
          error: 'Only images can be published to the public website Gallery.',
        });
      }
      const goLive = wantsWebsite && initialStatus === 'published';

      const assetData = {
        _id: assetId,
        title: title.trim(),
        description: description?.trim() || '',
        caption: caption?.trim() || '',
        altText: typeof altText === 'string' && altText.trim() ? altText.trim() : title.trim(),
        galleryCategory: mediaAccess.normalizeGalleryCategory(galleryCategory || normalizedTags[0]),
        department: ownerDepartment,
        sharedWithDepartments: initialShares,
        sharingHistory: initialShares.map((d) => ({
          department: d,
          action: 'shared',
          by: req.user.id || req.user._id,
          byName: req.user.name || 'Portal User',
          timestamp: new Date(),
        })),
        fileType: effectiveFileType,
        originalName: originalName?.trim() || verified.originalName || 'media_file',
        mimeType: verified.mimeType || mimeType || 'application/octet-stream',
        size: verified.size !== undefined ? verified.size : size || 0,
        storageProvider: 'google_drive',
        storageKey: verified.storageKey,
        driveFileId: verified.driveFileId,
        driveFolderId: verified.driveFolderId,
        uploadStatus: 'completed',
        url: privateViewUrl,
        thumbnailUrl: effectiveFileType === 'image' ? privateViewUrl : '',
        tags: normalizedTags,
        visibility: goLive ? 'public' : 'internal',
        publicationStatus: initialStatus,
        approvalStatus: initialStatus === 'published' ? 'approved' : 'pending',
        publishedToWebsite: goLive,
        websitePublishedAt: goLive ? new Date() : null,
        websitePublishedBy: goLive ? req.user.id || req.user._id : null,
        websitePublishedByName: goLive ? req.user.name : null,
        archived: false,
        uploadedBy: req.user.id || req.user._id,
        uploadedByName: req.user.name,
        publishedBy: initialStatus === 'published' ? req.user.id || req.user._id : null,
        publishedByName: initialStatus === 'published' ? req.user.name : null,
        publishedAt: initialStatus === 'published' ? new Date() : null,
        storageMetadata: {
          md5Checksum: verified.md5Checksum,
          driveFolderId: verified.driveFolderId,
        },
      };

      let savedAsset = null;
      try {
        savedAsset = await MediaAsset.create(assetData);
      } catch (dbErr) {
        // SAFE ORPHAN CLEANUP: Remove Drive file if MongoDB persistence fails
        await googleDriveStorage.deleteFile({ fileId: verified.driveFileId }).catch(() => null);
        return res.status(500).json({
          success: false,
          error: `Database persistence failed: ${dbErr.message}. The Google Drive file was safely deleted to prevent orphaned files.`,
        });
      }

      await AuditLog.create({
        actorId: req.user.id || req.user._id,
        actorName: req.user.name,
        actorRole: req.user.role,
        action: 'MEDIA_ASSET_UPLOADED',
        module: 'MEDIA_GALLERY',
        targetId: savedAsset._id.toString(),
        targetModel: 'MediaAsset',
        description: `${req.user.name} uploaded media asset '${title.trim()}' to Google Drive (${effectiveFileType}, Status: ${initialStatus}${goLive ? ', live on website Gallery' : ''}).`,
      }).catch(() => null);

      const savedObj = typeof savedAsset.toObject === 'function' ? savedAsset.toObject() : savedAsset;
      return res.status(201).json({
        success: true,
        message: goLive
          ? `'${title.trim()}' uploaded and published to the website Gallery.`
          : `Media asset '${title.trim()}' uploaded and persisted successfully (${initialStatus}).`,
        media: {
          ...savedObj,
          id: savedAsset._id.toString(),
        },
      });
    }

    // Verify Cloudflare R2 object existence
    if (!r2Storage.isR2Configured()) {
      return res.status(503).json({
        success: false,
        error: 'Cloudflare R2 storage credentials are not configured on the server.',
      });
    }

    const headResult = await r2Storage.verifyObjectExists({ key: storageKey });
    if (!headResult.exists) {
      return res.status(400).json({
        success: false,
        error: headResult.error || 'Uploaded file was not found in Cloudflare R2 storage. Upload may have failed or timed out.',
      });
    }

    // Construct primary access URL
    let resolvedUrl = '';
    if (process.env.R2_PUBLIC_BASE_URL && process.env.R2_PUBLIC_BASE_URL.trim()) {
      const base = process.env.R2_PUBLIC_BASE_URL.trim().replace(/\/$/, '');
      resolvedUrl = `${base}/${storageKey}`;
    } else {
      resolvedUrl = `/api/media/view-by-key?key=${encodeURIComponent(storageKey)}`;
    }

    const detectedCategory = detectFileCategory(originalName || storageKey, headResult.contentType || mimeType);
    const effectiveFileType = fileType || detectedCategory || 'image';
    const r2GoLive = wantsWebsite && initialStatus === 'published' && effectiveFileType === 'image';

    const assetData = {
      title: title.trim(),
      description: description?.trim() || '',
      caption: caption?.trim() || '',
      department: 'Media',
      fileType: effectiveFileType,
      originalName: originalName?.trim() || path.basename(storageKey),
      mimeType: headResult.contentType || mimeType || 'application/octet-stream',
      size: headResult.size !== undefined ? headResult.size : size || 0,
      storageProvider: 'r2',
      storageKey,
      uploadStatus: 'completed',
      url: resolvedUrl,
      thumbnailUrl: resolvedUrl,
      tags: Array.isArray(tags) ? tags : tags ? [tags] : ['Gallery'],
      altText: typeof altText === 'string' && altText.trim() ? altText.trim() : title.trim(),
      galleryCategory: mediaAccess.normalizeGalleryCategory(galleryCategory || 'others'),
      visibility: r2GoLive ? 'public' : 'internal',
      publicationStatus: initialStatus,
      approvalStatus: initialStatus === 'published' ? 'approved' : 'pending',
      publishedToWebsite: r2GoLive,
      websitePublishedAt: r2GoLive ? new Date() : null,
      websitePublishedBy: r2GoLive ? req.user.id || req.user._id : null,
      websitePublishedByName: r2GoLive ? req.user.name : null,
      archived: false,
      uploadedBy: req.user.id || req.user._id,
      uploadedByName: req.user.name,
      publishedBy: initialStatus === 'published' ? req.user.id || req.user._id : null,
      publishedByName: initialStatus === 'published' ? req.user.name : null,
      publishedAt: initialStatus === 'published' ? new Date() : null,
      storageMetadata: {
        etag: headResult.etag,
        lastModified: headResult.lastModified,
      },
    };

    let savedAsset = null;
    try {
      savedAsset = await MediaAsset.create(assetData);
    } catch (dbErr) {
      // SAFE ORPHAN CLEANUP:
      // If MongoDB persistence fails, immediately delete the object from R2 to prevent storage leakage
      await r2Storage.deleteObject({ key: storageKey }).catch(() => null);

      return res.status(500).json({
        success: false,
        error: `Database persistence failed: ${dbErr.message}. The storage object was safely deleted to prevent orphaned files.`,
      });
    }

    // Record audit provenance
    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: 'MEDIA_ASSET_UPLOADED',
      module: 'MEDIA_GALLERY',
      targetId: savedAsset._id.toString(),
      targetModel: 'MediaAsset',
      description: `${req.user.name} uploaded media asset '${title.trim()}' (${effectiveFileType}, Status: ${initialStatus}).`,
    }).catch(() => null);

    const savedObj = typeof savedAsset.toObject === 'function' ? savedAsset.toObject() : savedAsset;
    return res.status(201).json({
      success: true,
      message: `Media asset '${title.trim()}' uploaded and persisted successfully (${initialStatus}).`,
      media: {
        ...savedObj,
        id: savedAsset._id.toString(),
      },
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      success: false,
      error: `Failed to complete media upload: ${err.message}`,
      ...(err.code ? { code: err.code } : {}),
    });
  }
});

/**
 * @route   POST /api/media
 * @desc    Direct media creation (Supports both R2 storageKey and external link fallback)
 * @access  Protected (Media Department, Super Admin, Developer)
 */
router.post('/', protect, async (req, res) => {
  try {
    if (!isUserMediaAuthorized(req.user)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have permission to upload media deliverables.',
      });
    }

    const { title, description, caption, fileType, url, storageKey, originalName, mimeType, tags, size } = req.body;

    if (!title || !title.trim()) {
      return res.status(400).json({ success: false, error: 'Media title is required.' });
    }

    // If storageKey is present, forward to complete-upload flow
    if (storageKey) {
      req.body.title = title;
      req.body.storageKey = storageKey;
      return router.handle(req, res);
    }

    if (!url || !url.trim()) {
      return res.status(400).json({ success: false, error: 'Either storageKey or media url is required.' });
    }

    const isHead =
      req.user.role === 'super_admin' ||
      req.user.role === 'developer' ||
      (req.user.role === 'dept_media' && normalizeDesignation(req.user.designation) === 'head');

    const initialStatus = req.body.publicationStatus === 'published' && isHead ? 'published' : 'pending_review';

    const assetData = {
      title: title.trim(),
      description: description?.trim() || '',
      caption: caption?.trim() || '',
      department: 'Media',
      fileType: fileType || 'image',
      originalName: originalName?.trim() || sanitizeFileName(title),
      mimeType: mimeType || 'image/jpeg',
      size: size || 0,
      url: url.trim(),
      thumbnailUrl: url.trim(),
      tags: Array.isArray(tags) ? tags : tags ? [tags] : ['Gallery'],
      visibility: 'internal',
      publicationStatus: initialStatus,
      approvalStatus: initialStatus === 'published' ? 'approved' : 'pending',
      publishedToWebsite: false,
      archived: false,
      uploadedBy: req.user.id || req.user._id,
      uploadedByName: req.user.name,
      publishedBy: initialStatus === 'published' ? req.user.id || req.user._id : null,
      publishedByName: initialStatus === 'published' ? req.user.name : null,
      publishedAt: initialStatus === 'published' ? new Date() : null,
    };

    const savedAsset = await MediaAsset.create(assetData);

    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: 'MEDIA_ASSET_UPLOADED',
      module: 'MEDIA_GALLERY',
      targetId: savedAsset._id.toString(),
      targetModel: 'MediaAsset',
      description: `${req.user.name} recorded media asset '${title.trim()}'.`,
    }).catch(() => null);

    return res.status(201).json({
      success: true,
      message: `Media asset '${title.trim()}' created successfully.`,
      media: {
        ...savedAsset.toObject(),
        id: savedAsset._id.toString(),
      },
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: `Failed to create media asset: ${err.message}`,
    });
  }
});

/**
 * @route   GET /api/media/:id/view
 * @desc    Stream private Drive file or redirect to presigned R2 view URL (Inline Preview)
 * @access  Protected (Strictly scoped by department ownership and explicit shares)
 */
router.get('/:id/view', protect, async (req, res) => {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    if (!mediaAccess.canAccessMediaAsset(req.user, media)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have department authorization to view this media asset.',
      });
    }

    return await deliverMediaAsset(media, 'inline', res);
  } catch (err) {
    return res.status(500).json({ success: false, error: 'Failed to generate media preview.' });
  }
});

/**
 * @route   GET /api/media/:id/download
 * @desc    Stream private Drive file or redirect to presigned R2 download URL (Forced File Download)
 * @access  Protected (Strictly scoped by department ownership and explicit shares)
 */
router.get('/:id/download', protect, async (req, res) => {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    if (!mediaAccess.canAccessMediaAsset(req.user, media)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have department authorization to download this media asset.',
      });
    }

    return await deliverMediaAsset(media, 'attachment', res);
  } catch (err) {
    return res.status(500).json({ success: false, error: 'Failed to generate download link.' });
  }
});

/**
 * @route   POST /api/media/:id/share & PATCH /api/media/:id/share
 * @desc    Share or revoke department-level access for a MediaAsset
 * @access  Protected (Asset owner, owning Department Head, Media Head, Super Admin)
 */
router.post('/:id/share', protect, async (req, res) => {
  try {
    const targetDept = req.body?.department || req.body?.targetDepartment || req.body?.departmentId;
    return await handleMediaShareChange({
      req,
      res,
      mediaId: req.params.id,
      targetDepartmentInput: targetDept,
      action: req.body?.action || 'share',
      note: req.body?.note || '',
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to update media sharing: ${err.message}` });
  }
});

router.patch('/:id/share', protect, async (req, res) => {
  try {
    const targetDept = req.body?.department || req.body?.targetDepartment || req.body?.departmentId;
    return await handleMediaShareChange({
      req,
      res,
      mediaId: req.params.id,
      targetDepartmentInput: targetDept,
      action: req.body?.action || 'share',
      note: req.body?.note || '',
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to update media sharing: ${err.message}` });
  }
});

router.delete('/:id/share/:department', protect, async (req, res) => {
  try {
    return await handleMediaShareChange({
      req,
      res,
      mediaId: req.params.id,
      targetDepartmentInput: decodeURIComponent(req.params.department || ''),
      action: 'revoke',
      note: req.body?.note || '',
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to revoke media sharing: ${err.message}` });
  }
});

/**
 * @route   GET /api/media/:id
 * @desc    Fetch metadata for a single authorized MediaAsset
 * @access  Protected (Strictly scoped by department ownership and explicit shares)
 */
router.get('/:id', protect, async (req, res) => {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }
    const mediaDoc = await MediaAsset.findById(id);
    const media = mediaDoc && typeof mediaDoc.toObject === 'function' ? mediaDoc.toObject() : mediaDoc;
    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }
    if (!mediaAccess.canAccessMediaAsset(req.user, media)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You do not have department authorization to view this media asset.',
      });
    }
    return res.json({ success: true, media: formatPortalMediaDoc(media) });
  } catch {
    return res.status(500).json({ success: false, error: 'Failed to inspect media asset.' });
  }
});

/**
 * @route   PATCH /api/media/:id/publish
 * @desc    Publish a media asset to the internal gallery (and optionally website when explicitly requested)
 * @access  Protected (Media Department Head, Super Admin, Developer)
 */
router.patch('/:id/publish', protect, requireMediaPublisher, async (req, res) => {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    media.publicationStatus = 'published';
    media.publishedBy = req.user.id || req.user._id;
    media.publishedByName = req.user.name;
    media.publishedAt = new Date();
    media.approvalStatus = 'approved';

    if (req.body?.publishToWebsite === true) {
      if (media.fileType !== 'image') {
        return res.status(400).json({
          success: false,
          error: 'Only approved image assets can be published to the public website Gallery.',
        });
      }
      media.publishedToWebsite = true;
      media.visibility = 'public';
      media.websitePublishedAt = new Date();
      media.websitePublishedBy = req.user.id || req.user._id;
      media.websitePublishedByName = req.user.name;
      if (typeof req.body.altText === 'string' && req.body.altText.trim()) {
        media.altText = req.body.altText.trim();
      }
      if (typeof req.body.category === 'string' && req.body.category.trim()) {
        media.galleryCategory = mediaAccess.normalizeGalleryCategory(req.body.category);
      }
    } else {
      media.publishedToWebsite = false;
      media.visibility = 'internal';
      media.websitePublishedAt = null;
    }

    await media.save();

    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: media.publishedToWebsite ? 'MEDIA_WEBSITE_PUBLISHED' : 'MEDIA_GALLERY_PUBLISHED',
      module: 'MEDIA_GALLERY',
      targetId: id,
      targetModel: 'MediaAsset',
      description: `Media Head ${req.user.name} published asset '${media.title}'${media.publishedToWebsite ? ' to internal & public website gallery' : ' to the internal gallery'}.`,
    }).catch(() => null);

    return res.json({
      success: true,
      message: media.publishedToWebsite
        ? `Media asset '${media.title}' approved and published to the public website Gallery.`
        : `Media asset '${media.title}' published successfully to internal gallery.`,
      media: formatPortalMediaDoc(media.toObject()),
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to publish media asset: ${err.message}` });
  }
});

/**
 * @route   PATCH /api/media/:id/website-publish
 * @desc    Explicitly approve & publish (or remove) an image asset on the public website Gallery
 * @access  Protected (Media Department Head, Super Admin, Developer)
 */
router.patch('/:id/website-publish', protect, requireMediaPublisher, async (req, res) => {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    const shouldPublish = req.body?.publish !== false;

    if (shouldPublish) {
      if (media.fileType !== 'image') {
        return res.status(400).json({
          success: false,
          error: 'Only image assets can be published to the public website Gallery.',
        });
      }

      if (typeof req.body?.title === 'string' && req.body.title.trim()) {
        media.title = req.body.title.trim();
      }
      if (typeof req.body?.description === 'string') {
        media.description = req.body.description.trim();
      }
      if (typeof req.body?.caption === 'string') {
        media.caption = req.body.caption.trim();
      }
      if (typeof req.body?.altText === 'string' && req.body.altText.trim()) {
        media.altText = req.body.altText.trim();
      } else if (!media.altText) {
        media.altText = media.title;
      }
      if (typeof req.body?.category === 'string' && req.body.category.trim()) {
        media.galleryCategory = mediaAccess.normalizeGalleryCategory(req.body.category);
      }

      media.publicationStatus = 'published';
      media.approvalStatus = 'approved';
      media.publishedToWebsite = true;
      media.visibility = 'public';
      if (!media.publishedAt) {
        media.publishedBy = req.user.id || req.user._id;
        media.publishedByName = req.user.name;
        media.publishedAt = new Date();
      }
      media.websitePublishedAt = new Date();
      media.websitePublishedBy = req.user.id || req.user._id;
      media.websitePublishedByName = req.user.name;
    } else {
      media.publishedToWebsite = false;
      media.visibility = 'internal';
      media.websitePublishedAt = null;
    }

    await media.save();

    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: shouldPublish ? 'MEDIA_WEBSITE_PUBLISHED' : 'MEDIA_WEBSITE_UNPUBLISHED',
      module: 'MEDIA_GALLERY',
      targetId: id,
      targetModel: 'MediaAsset',
      description: `${req.user.name} ${shouldPublish ? 'published' : 'removed'} asset '${media.title}' ${shouldPublish ? 'to' : 'from'} the public website Gallery.`,
    }).catch(() => null);

    return res.json({
      success: true,
      message: shouldPublish
        ? `Media asset '${media.title}' is now live on the public website Gallery.`
        : `Media asset '${media.title}' was removed from the public website Gallery.`,
      media: formatPortalMediaDoc(media.toObject()),
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to update website gallery status: ${err.message}` });
  }
});

/**
 * @route   PATCH /api/media/:id/unpublish
 * @desc    Unpublish a media asset from both internal and public website gallery immediately
 * @access  Protected (Media Department Head, Super Admin, Developer)
 */
router.patch('/:id/unpublish', protect, requireMediaPublisher, async (req, res) => {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    media.publicationStatus = 'draft';
    media.approvalStatus = 'pending';
    media.publishedAt = null;
    media.publishedToWebsite = false;
    media.visibility = 'internal';
    media.websitePublishedAt = null;

    await media.save();

    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: 'MEDIA_GALLERY_UNPUBLISHED',
      module: 'MEDIA_GALLERY',
      targetId: id,
      targetModel: 'MediaAsset',
      description: `Media Head ${req.user.name} unpublished asset '${media.title}' and revoked public website visibility.`,
    }).catch(() => null);

    return res.json({
      success: true,
      message: `Media asset '${media.title}' unpublished and removed from public website Gallery.`,
      media: formatPortalMediaDoc(media.toObject()),
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to unpublish media asset: ${err.message}` });
  }
});

/**
 * @route   PATCH /api/media/:id
 * @desc    Update gallery asset metadata (Title, description, caption, tags)
 * @access  Protected (Media Head/Super Admin for published, or Uploader for draft)
 */
router.patch('/:id', protect, async (req, res) => {
  try {
    const { id } = req.params;
    const { title, description, caption, tags } = req.body;

    const media = await MediaAsset.findById(id);
    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    const isMediaHead =
      req.user.role === 'super_admin' ||
      req.user.role === 'developer' ||
      (req.user.role === 'dept_media' && normalizeDesignation(req.user.designation) === 'head');
    const isUploader =
      (media.uploadedBy?.toString() || media.uploadedBy) === (req.user.id || req.user._id)?.toString();

    if (media.publicationStatus === 'published' && !isMediaHead) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: Published gallery items can only be edited by the Media Department Head.',
      });
    }

    if (!isUploader && !isMediaHead) {
      return res.status(403).json({ success: false, error: 'Forbidden: You cannot edit this media asset.' });
    }

    if (title && title.trim()) media.title = title.trim();
    if (description !== undefined) media.description = description.trim();
    if (caption !== undefined) media.caption = caption.trim();
    if (tags) media.tags = Array.isArray(tags) ? tags : [tags];

    await media.save();

    return res.json({
      success: true,
      message: 'Media asset updated successfully.',
      media: {
        ...media.toObject(),
        id: media._id.toString(),
      },
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to update media asset: ${err.message}` });
  }
});

/**
 * @route   DELETE /api/media/:id
 * @desc    Safely delete a media asset (Deletes physical R2 object AND database record)
 * @access  Protected (Media Head, Super Admin, Developer)
 */
router.delete('/:id', protect, async (req, res) => {
  try {
    const isMediaHead =
      req.user.role === 'super_admin' ||
      req.user.role === 'developer' ||
      (req.user.role === 'dept_media' && normalizeDesignation(req.user.designation) === 'head');

    if (!isMediaHead) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: Only the Media Department Head or Super Admin can delete gallery assets.',
      });
    }

    const { id } = req.params;
    const media = await MediaAsset.findById(id);

    if (!media) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    // Step 1: Remove physical storage object (Google Drive or Cloudflare R2) before mutating DB
    const driveFileId = googleDriveStorage.extractDriveFileId(media);
    const isGoogleDriveAsset =
      media.storageProvider === 'google_drive' ||
      Boolean(driveFileId) ||
      (typeof media.storageKey === 'string' && media.storageKey.startsWith('gdrive:'));

    if (isGoogleDriveAsset && driveFileId) {
      const driveDeleteResult = await googleDriveStorage.deleteFile({ fileId: driveFileId });
      if (!driveDeleteResult.success) {
        return res.status(502).json({
          success: false,
          error: `Google Drive deletion failed: ${driveDeleteResult.error}. Database record was preserved to maintain consistency.`,
        });
      }
    } else if (media.storageKey && r2Storage.isR2Configured()) {
      const deleteResult = await r2Storage.deleteObject({ key: media.storageKey });
      if (!deleteResult.success) {
        return res.status(502).json({
          success: false,
          error: `Storage deletion failed: ${deleteResult.error}. Database record was preserved to maintain consistency.`,
        });
      }
    }

    // Step 2: Delete from MongoDB (or soft-archive if permanent !== 'true')
    const permanent = req.query.permanent === 'true';
    if (permanent) {
      await MediaAsset.findByIdAndDelete(id);
    } else {
      media.archived = true;
      media.publicationStatus = 'archived';
      media.publishedToWebsite = false;
      media.visibility = 'internal';
      media.websitePublishedAt = null;
      media.archivedAt = new Date();
      media.archivedBy = req.user.id || req.user._id;
      await media.save();
    }

    // Step 3: Audit log
    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: permanent ? 'MEDIA_ASSET_DELETED_PERMANENT' : 'MEDIA_ASSET_ARCHIVED',
      module: 'MEDIA_GALLERY',
      targetId: id,
      targetModel: 'MediaAsset',
      description: `${req.user.name} ${permanent ? 'permanently deleted' : 'archived'} media asset '${media.title}'.`,
    }).catch(() => null);

    return res.json({
      success: true,
      message: `Media asset '${media.title}' ${permanent ? 'permanently deleted' : 'safely archived'}.`,
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to delete media asset: ${err.message}` });
  }
});

module.exports = router;
