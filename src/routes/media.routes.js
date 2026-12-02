const express = require('express');
const router = express.Router();
const path = require('path');
const mongoose = require('mongoose');
const { MediaAsset, AuditLog } = require('../models');
const {
  protect,
  authorize,
  requireMediaHead,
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

/**
 * Helper to check if a user is authorized to upload / manage media.
 */
function isUserMediaAuthorized(user) {
  if (!user) return false;
  if (user.role === 'super_admin' || user.role === 'developer') return true;
  if (user.role === 'dept_media') return true;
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
  return (
    user.role === 'super_admin' ||
    user.role === 'developer' ||
    (user.role === 'dept_media' && normalizeDesignation(user.designation) === 'head')
  );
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
 * @route   GET /api/media
 * @desc    Fetch internal portal gallery assets with search and filters from MongoDB Atlas
 * @access  Protected (All authenticated portal users)
 */
router.get('/', protect, async (req, res) => {
  try {
    const { status, fileType, category, search, page = 1, limit = 50 } = req.query;
    const query = { archived: { $ne: true } };

    if (status && status !== 'all') {
      query.publicationStatus = status;
    }
    if (fileType && fileType !== 'all') {
      query.fileType = fileType;
    }
    if (category && category !== 'all') {
      query.tags = category;
    }
    if (search && typeof search === 'string' && search.trim()) {
      const searchRegex = new RegExp(search.trim(), 'i');
      query.$or = [
        { title: searchRegex },
        { description: searchRegex },
        { caption: searchRegex },
        { tags: searchRegex },
        { originalName: searchRegex },
      ];
    }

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

        return {
          ...doc,
          id: docId,
          url: displayUrl,
        };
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
      fileType,
      originalName,
      mimeType,
      size,
      tags,
      publicationStatus,
    } = req.body;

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
    const initialStatus = publicationStatus === 'published' && isHead ? 'published' : 'pending_review';

    if (isGoogleDriveKey) {
      const verified = await googleDriveStorage.resolveAndVerifyUpload({
        storageKey,
        userId: req.user.id || req.user._id,
      });

      const assetId = new mongoose.Types.ObjectId();
      const privateViewUrl = `/api/media/${assetId.toString()}/view`;
      const detectedCategory = detectFileCategory(
        originalName || verified.originalName,
        verified.mimeType || mimeType
      );
      const effectiveFileType = fileType || detectedCategory || 'image';

      const assetData = {
        _id: assetId,
        title: title.trim(),
        description: description?.trim() || '',
        caption: caption?.trim() || '',
        department: 'Media',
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
        description: `${req.user.name} uploaded media asset '${title.trim()}' to Google Drive (${effectiveFileType}, Status: ${initialStatus}).`,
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
 * @access  Protected (All authenticated portal users)
 */
router.get('/:id/view', protect, async (req, res) => {
  try {
    const { id } = req.params;
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    return await deliverMediaAsset(media, 'inline', res);
  } catch (err) {
    return res.status(500).json({ success: false, error: 'Failed to generate media preview.' });
  }
});

/**
 * @route   GET /api/media/:id/download
 * @desc    Stream private Drive file or redirect to presigned R2 download URL (Forced File Download)
 * @access  Protected (All authenticated portal users)
 */
router.get('/:id/download', protect, async (req, res) => {
  try {
    const { id } = req.params;
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    return await deliverMediaAsset(media, 'attachment', res);
  } catch (err) {
    return res.status(500).json({ success: false, error: 'Failed to generate download link.' });
  }
});

/**
 * @route   PATCH /api/media/:id/publish
 * @desc    Publish a media asset to the internal gallery
 * @access  Protected (Media Department Head, Super Admin, Developer)
 */
router.patch('/:id/publish', protect, requireMediaHead, async (req, res) => {
  try {
    const { id } = req.params;
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    media.publicationStatus = 'published';
    media.publishedBy = req.user.id || req.user._id;
    media.publishedByName = req.user.name;
    media.publishedAt = new Date();
    media.approvalStatus = 'approved';
    media.publishedToWebsite = false;

    await media.save();

    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: 'MEDIA_GALLERY_PUBLISHED',
      module: 'MEDIA_GALLERY',
      targetId: id,
      targetModel: 'MediaAsset',
      description: `Media Head ${req.user.name} published asset '${media.title}' to the internal gallery.`,
    }).catch(() => null);

    return res.json({
      success: true,
      message: `Media asset '${media.title}' published successfully to internal gallery.`,
      media: {
        ...media.toObject(),
        id: media._id.toString(),
      },
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: `Failed to publish media asset: ${err.message}` });
  }
});

/**
 * @route   PATCH /api/media/:id/unpublish
 * @desc    Unpublish a media asset from the internal gallery
 * @access  Protected (Media Department Head, Super Admin, Developer)
 */
router.patch('/:id/unpublish', protect, requireMediaHead, async (req, res) => {
  try {
    const { id } = req.params;
    const media = await MediaAsset.findById(id);

    if (!media || media.archived) {
      return res.status(404).json({ success: false, error: 'Media asset not found.' });
    }

    media.publicationStatus = 'draft';
    media.publishedAt = null;

    await media.save();

    await AuditLog.create({
      actorId: req.user.id || req.user._id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: 'MEDIA_GALLERY_UNPUBLISHED',
      module: 'MEDIA_GALLERY',
      targetId: id,
      targetModel: 'MediaAsset',
      description: `Media Head ${req.user.name} unpublished asset '${media.title}'.`,
    }).catch(() => null);

    return res.json({
      success: true,
      message: `Media asset '${media.title}' unpublished and set to draft.`,
      media: {
        ...media.toObject(),
        id: media._id.toString(),
      },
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
