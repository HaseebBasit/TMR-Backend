/**
 * Cloudflare R2 Storage Service (S3-Compatible API)
 * Ta'meer-e-Rekhta Management Portal
 * 
 * Provides:
 * 1. Isolated S3-compatible client initialization for Cloudflare R2.
 * 2. Short-lived presigned PUT URLs for direct browser-to-R2 binary uploads.
 * 3. Physical object verification via HeadObjectCommand before database persistence.
 * 4. Short-lived presigned GET URLs for secure, private media previews and downloads.
 * 5. Safe object deletion for media lifecycle management and orphan prevention.
 * 6. Collision-resistant, path-traversal-safe unique storage keys.
 */

const {
  S3Client,
  PutObjectCommand,
  HeadObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
} = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const path = require('path');
const crypto = require('crypto');
const { sanitizeFileName } = require('./storage.service');

// Singleton S3 client reference
let s3ClientInstance = null;

/**
 * Returns the effective Cloudflare R2 S3 endpoint.
 */
function getR2Endpoint() {
  if (process.env.R2_ENDPOINT && process.env.R2_ENDPOINT.trim()) {
    return process.env.R2_ENDPOINT.trim();
  }
  if (process.env.R2_ACCOUNT_ID && process.env.R2_ACCOUNT_ID.trim()) {
    return `https://${process.env.R2_ACCOUNT_ID.trim()}.r2.cloudflarestorage.com`;
  }
  return null;
}

/**
 * Validates whether all mandatory Cloudflare R2 environment variables are present.
 */
function isR2Configured() {
  const hasAccessKey = !!(process.env.R2_ACCESS_KEY_ID && process.env.R2_ACCESS_KEY_ID.trim());
  const hasSecretKey = !!(process.env.R2_SECRET_ACCESS_KEY && process.env.R2_SECRET_ACCESS_KEY.trim());
  const hasBucket = !!(process.env.R2_BUCKET_NAME && process.env.R2_BUCKET_NAME.trim());
  const hasEndpointOrAccount = !!getR2Endpoint();

  return hasAccessKey && hasSecretKey && hasBucket && hasEndpointOrAccount;
}

/**
 * Returns non-sensitive status diagnostics for storage verification.
 */
function getR2Status() {
  const missing = [];
  if (!process.env.R2_ACCESS_KEY_ID) missing.push('R2_ACCESS_KEY_ID');
  if (!process.env.R2_SECRET_ACCESS_KEY) missing.push('R2_SECRET_ACCESS_KEY');
  if (!process.env.R2_BUCKET_NAME) missing.push('R2_BUCKET_NAME');
  if (!process.env.R2_ENDPOINT && !process.env.R2_ACCOUNT_ID) {
    missing.push('R2_ACCOUNT_ID or R2_ENDPOINT');
  }

  return {
    configured: isR2Configured(),
    missingVariables: missing,
    bucketName: process.env.R2_BUCKET_NAME ? process.env.R2_BUCKET_NAME.trim() : null,
    endpoint: getR2Endpoint(),
    hasPublicBaseUrl: !!(process.env.R2_PUBLIC_BASE_URL && process.env.R2_PUBLIC_BASE_URL.trim()),
    provider: 'Cloudflare R2 (S3-Compatible API)',
  };
}

/**
 * Initializes and caches the S3Client configured for Cloudflare R2.
 */
function getR2Client() {
  if (!isR2Configured()) {
    throw new Error(
      'Cloudflare R2 storage is not configured. Missing required environment variables (R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET_NAME, R2_ENDPOINT/R2_ACCOUNT_ID).'
    );
  }

  if (!s3ClientInstance) {
    s3ClientInstance = new S3Client({
      region: 'auto',
      endpoint: getR2Endpoint(),
      credentials: {
        accessKeyId: process.env.R2_ACCESS_KEY_ID.trim(),
        secretAccessKey: process.env.R2_SECRET_ACCESS_KEY.trim(),
      },
      // Cloudflare R2 uses path-style addressing by default or virtual hosted
      forcePathStyle: true,
    });
  }

  return s3ClientInstance;
}

/**
 * Resets the cached S3Client instance (useful when environment changes or in tests).
 */
function resetClient() {
  s3ClientInstance = null;
}

/**
 * Generates a unique, collision-resistant, path-safe storage key.
 * Format: media/YYYY/MM/UUID_sanitized_name.ext
 */
function generateStorageKey(originalName, category = 'gallery') {
  const now = new Date();
  const year = now.getUTCFullYear();
  const month = String(now.getUTCMonth() + 1).padStart(2, '0');
  const clean = sanitizeFileName(originalName);
  const ext = path.extname(clean).toLowerCase();
  const baseName = path.basename(clean, ext).slice(0, 40); // Cap basename length
  const randomHex = crypto.randomBytes(8).toString('hex');

  const safeCategory = sanitizeFileName(category).toLowerCase() || 'media';
  return `media/${safeCategory}/${year}/${month}/${Date.now()}_${randomHex}_${baseName}${ext}`;
}

/**
 * Generates a short-lived presigned PUT URL for direct client upload to R2.
 * 
 * @param {Object} params { key, contentType, contentLength, expiresIn }
 * @returns {Promise<{ uploadUrl: string, key: string, expiresIn: number }>}
 */
async function generatePresignedUploadUrl({ key, contentType, contentLength, expiresIn = 900 }) {
  const client = getR2Client();
  const bucket = process.env.R2_BUCKET_NAME.trim();

  const commandParams = {
    Bucket: bucket,
    Key: key,
    ContentType: contentType,
  };

  if (contentLength && typeof contentLength === 'number' && contentLength > 0) {
    commandParams.ContentLength = contentLength;
  }

  const command = new PutObjectCommand(commandParams);
  const uploadUrl = await getSignedUrl(client, command, { expiresIn });

  return {
    uploadUrl,
    key,
    bucket,
    expiresIn,
  };
}

/**
 * Verifies that an object physically exists in the R2 bucket and retrieves its actual metadata.
 * 
 * @param {Object} params { key }
 * @returns {Promise<{ exists: boolean, size?: number, contentType?: string, etag?: string, lastModified?: Date, error?: string }>}
 */
async function verifyObjectExists({ key }) {
  try {
    const client = getR2Client();
    const bucket = process.env.R2_BUCKET_NAME.trim();

    const command = new HeadObjectCommand({
      Bucket: bucket,
      Key: key,
    });

    const response = await client.send(command);

    return {
      exists: true,
      size: response.ContentLength,
      contentType: response.ContentType,
      etag: response.ETag,
      lastModified: response.LastModified,
      metadata: response.Metadata,
    };
  } catch (err) {
    const status = err.$metadata?.httpStatusCode;
    const code = err.name || err.Code;

    if (status === 404 || code === 'NotFound' || code === 'NoSuchKey') {
      return { exists: false, error: 'Object not found in R2 storage bucket.' };
    }

    return {
      exists: false,
      error: `Storage verification failed: ${err.message || 'Unknown S3 error'}`,
    };
  }
}

/**
 * Generates a short-lived presigned GET URL for inline viewing of private assets.
 * 
 * @param {Object} params { key, contentType, expiresIn }
 * @returns {Promise<string>}
 */
async function generatePresignedViewUrl({ key, contentType, expiresIn = 3600 }) {
  const client = getR2Client();
  const bucket = process.env.R2_BUCKET_NAME.trim();

  const command = new GetObjectCommand({
    Bucket: bucket,
    Key: key,
    ResponseContentDisposition: 'inline',
    ...(contentType ? { ResponseContentType: contentType } : {}),
  });

  return await getSignedUrl(client, command, { expiresIn });
}

/**
 * Generates a short-lived presigned GET URL forcing download with original filename.
 * 
 * @param {Object} params { key, originalName, expiresIn }
 * @returns {Promise<string>}
 */
async function generatePresignedDownloadUrl({ key, originalName, expiresIn = 3600 }) {
  const client = getR2Client();
  const bucket = process.env.R2_BUCKET_NAME.trim();
  const downloadName = sanitizeFileName(originalName || path.basename(key));

  const command = new GetObjectCommand({
    Bucket: bucket,
    Key: key,
    ResponseContentDisposition: `attachment; filename="${encodeURIComponent(downloadName)}"`,
  });

  return await getSignedUrl(client, command, { expiresIn });
}

/**
 * Constructs an asset's primary access URL.
 * If R2_PUBLIC_BASE_URL is configured, returns public CDN URL.
 * Otherwise returns presigned view URL or relative API endpoint.
 */
async function resolveAssetUrl({ key, originalName, contentType, fallbackUrl }) {
  if (process.env.R2_PUBLIC_BASE_URL && process.env.R2_PUBLIC_BASE_URL.trim()) {
    const baseUrl = process.env.R2_PUBLIC_BASE_URL.trim().replace(/\/$/, '');
    return `${baseUrl}/${key}`;
  }

  if (isR2Configured() && key) {
    try {
      return await generatePresignedViewUrl({ key, contentType });
    } catch {
      // Fallback if presigning fails
    }
  }

  return fallbackUrl || `/api/media/view-by-key?key=${encodeURIComponent(key || '')}`;
}

/**
 * Deletes an object physically from Cloudflare R2 storage.
 * Used for media deletion lifecycle and orphan cleanup when database persistence fails.
 * 
 * @param {Object} params { key }
 * @returns {Promise<{ success: boolean, key: string, error?: string }>}
 */
async function deleteObject({ key }) {
  if (!key) return { success: false, error: 'Storage key is required for deletion.' };

  try {
    const client = getR2Client();
    const bucket = process.env.R2_BUCKET_NAME.trim();

    const command = new DeleteObjectCommand({
      Bucket: bucket,
      Key: key,
    });

    await client.send(command);
    return { success: true, key };
  } catch (err) {
    return {
      success: false,
      key,
      error: `Failed to delete R2 storage object: ${err.message || 'Unknown S3 error'}`,
    };
  }
}

module.exports = {
  isR2Configured,
  getR2Status,
  getR2Client,
  getR2Endpoint,
  resetClient,
  generateStorageKey,
  generatePresignedUploadUrl,
  verifyObjectExists,
  generatePresignedViewUrl,
  generatePresignedDownloadUrl,
  resolveAssetUrl,
  deleteObject,
};
