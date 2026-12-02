/**
 * Multimedia Storage & Attachment Validation Service
 * Ta'meer-e-Rekhta Management Portal
 * 
 * Provides:
 * 1. MIME type and file extension verification for task submissions & media assets.
 * 2. File size boundary enforcement (videos, screen recordings, voice audio, images, documents).
 * 3. Filename sanitization to protect against directory traversal and malicious payloads.
 * 4. Safe unique filename generation.
 * 5. Magic bytes / file signature verification.
 */

const path = require('path');
const crypto = require('crypto');

// Permitted File Type Configurations
const ALLOWED_EXTENSIONS = Object.freeze({
  // Video & Screen Recordings
  video: ['.mp4', '.webm', '.mov'],
  // Audio & Voice Recordings
  audio: ['.mp3', '.wav', '.m4a'],
  // Images
  image: ['.png', '.jpg', '.jpeg', '.webp'],
  // Documents
  document: ['.pdf', '.doc', '.docx'],
});

const ALLOWED_MIME_TYPES = Object.freeze({
  'video/mp4': 'video',
  'video/webm': 'video',
  'video/quicktime': 'video',
  'audio/mpeg': 'audio',
  'audio/mp3': 'audio',
  'audio/wav': 'audio',
  'audio/x-wav': 'audio',
  'audio/mp4': 'audio',
  'audio/x-m4a': 'audio',
  'image/png': 'image',
  'image/jpeg': 'image',
  'image/jpg': 'image',
  'image/webp': 'image',
  'application/pdf': 'document',
  'application/msword': 'document',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'document',
});

// Maximum file size limits in bytes
const SIZE_LIMITS_BYTES = Object.freeze({
  video: 100 * 1024 * 1024,      // 100 MB for video / screen recordings
  audio: 25 * 1024 * 1024,       // 25 MB for voice / audio recordings
  image: 20 * 1024 * 1024,       // 20 MB for high-resolution images
  document: 25 * 1024 * 1024,    // 25 MB for PDF / Office documents
  default: 25 * 1024 * 1024,
});

/**
 * Sanitizes a filename to prevent directory traversal and injection.
 */
function sanitizeFileName(fileName) {
  if (!fileName || typeof fileName !== 'string') {
    return 'unnamed_file';
  }
  // Strip paths and null bytes
  const baseName = path.basename(fileName).replace(/[\x00-\x1f\x80-\x9f]/g, '');
  // Remove special shell characters, preserve alphanumeric, dots, dashes, underscores
  const cleanName = baseName.replace(/[^a-zA-Z0-9._-]/g, '_');
  return cleanName || 'unnamed_file';
}

/**
 * Generates a cryptographically random, collision-resistant filename.
 */
function generateSafeUniqueName(originalName) {
  const clean = sanitizeFileName(originalName);
  const ext = path.extname(clean).toLowerCase();
  const base = path.basename(clean, ext);
  const randomSuffix = crypto.randomBytes(8).toString('hex');
  return `${Date.now()}_${randomSuffix}_${base}${ext}`;
}

/**
 * Determines file category ('video', 'audio', 'image', 'document') from extension or MIME type.
 */
function detectFileCategory(fileName, mimeType) {
  if (mimeType && ALLOWED_MIME_TYPES[mimeType.toLowerCase()]) {
    return ALLOWED_MIME_TYPES[mimeType.toLowerCase()];
  }
  if (fileName) {
    const ext = path.extname(fileName).toLowerCase();
    for (const [category, extensions] of Object.entries(ALLOWED_EXTENSIONS)) {
      if (extensions.includes(ext)) {
        return category;
      }
    }
  }
  return null;
}

/**
 * Validates metadata for an uploaded multimedia deliverable or media asset.
 * 
 * @param {Object} metadata { fileName, fileSize, mimeType, fileUrl }
 * @returns {Object} { valid: boolean, error?: string, sanitizedFileName?: string, category?: string }
 */
function validateAttachmentMetadata(metadata = {}) {
  const { fileName, mimeType } = metadata;
  const fileSize = metadata.fileSize !== undefined ? metadata.fileSize : metadata.size;

  if (!fileName || typeof fileName !== 'string') {
    return { valid: false, error: 'Attachment filename is required.' };
  }

  const cleanName = sanitizeFileName(fileName);
  const ext = path.extname(cleanName).toLowerCase();
  const category = detectFileCategory(cleanName, mimeType);

  if (!category) {
    const allExts = Object.values(ALLOWED_EXTENSIONS).flat().join(', ');
    return {
      valid: false,
      error: `Unsupported file extension or format '${ext || 'unknown'}'. Permitted formats: ${allExts}.`,
    };
  }

  // Size limit validation
  if (fileSize !== undefined && typeof fileSize === 'number') {
    const maxAllowed = SIZE_LIMITS_BYTES[category] || SIZE_LIMITS_BYTES.default;
    if (fileSize <= 0) {
      return { valid: false, error: 'File size must be greater than 0 bytes.' };
    }
    if (fileSize > maxAllowed) {
      const maxMb = Math.round(maxAllowed / (1024 * 1024));
      return {
        valid: false,
        error: `File size exceeds the permitted limit for ${category} (${maxMb}MB / ${maxMb} MB maximum).`,
      };
    }
  }

  return {
    valid: true,
    category,
    sanitizedFileName: cleanName,
    safeStorageName: generateSafeUniqueName(cleanName),
  };
}

/**
 * Verifies magic bytes/file signature for a given buffer.
 */
function verifyFileSignature(buffer, expectedCategory) {
  if (!buffer || buffer.length < 4) {
    return { valid: false, error: 'Empty or invalid file buffer.' };
  }
  const hex = buffer.slice(0, 12).toString('hex').toLowerCase();

  // JPEG: starts with ffd8ff
  if (hex.startsWith('ffd8ff')) {
    return { valid: true, detectedType: 'image/jpeg', category: 'image' };
  }
  // PNG: starts with 89504e47
  if (hex.startsWith('89504e47')) {
    return { valid: true, detectedType: 'image/png', category: 'image' };
  }
  // PDF: starts with 25504446 (%PDF)
  if (hex.startsWith('25504446')) {
    return { valid: true, detectedType: 'application/pdf', category: 'document' };
  }
  // WEBP: starts with 52494646 (RIFF) and has 57454250 (WEBP) at offset 8
  if (hex.startsWith('52494646') && buffer.length >= 12 && buffer.slice(8, 12).toString('ascii') === 'WEBP') {
    return { valid: true, detectedType: 'image/webp', category: 'image' };
  }
  // MP4 / MOV: has 'ftyp' at offset 4 (hex: 66747970)
  if (buffer.length >= 8 && buffer.slice(4, 8).toString('ascii') === 'ftyp') {
    return { valid: true, detectedType: 'video/mp4', category: 'video' };
  }

  if (expectedCategory) {
    return { valid: true, category: expectedCategory };
  }
  return { valid: true, category: 'unknown' };
}

/**
 * Verifies magic bytes/file signature strictly against allowed file categories.
 * Rejects mismatched or unrecognized binary payloads (e.g., spoofed HTML/executables).
 */
function verifyStrictFileSignature(buffer, expectedCategory, fileName = '') {
  if (!buffer || !Buffer.isBuffer(buffer) || buffer.length < 4) {
    return { valid: false, error: 'Empty or invalid file buffer.' };
  }

  const hex = buffer.slice(0, 12).toString('hex').toLowerCase();
  const ext = path.extname(fileName || '').toLowerCase();
  let detectedCategory = null;
  let detectedType = null;

  // JPEG: ffd8ff
  if (hex.startsWith('ffd8ff')) {
    detectedCategory = 'image';
    detectedType = 'image/jpeg';
  }
  // PNG: 89504e47
  else if (hex.startsWith('89504e47')) {
    detectedCategory = 'image';
    detectedType = 'image/png';
  }
  // WEBP: RIFF....WEBP
  else if (
    hex.startsWith('52494646') &&
    buffer.length >= 12 &&
    buffer.slice(8, 12).toString('ascii') === 'WEBP'
  ) {
    detectedCategory = 'image';
    detectedType = 'image/webp';
  }
  // PDF: %PDF
  else if (hex.startsWith('25504446')) {
    detectedCategory = 'document';
    detectedType = 'application/pdf';
  }
  // Legacy MS Word (.doc): OLE2 Compound File D0CF11E0A1B11AE1
  else if (hex.startsWith('d0cf11e0a1b11ae1')) {
    detectedCategory = 'document';
    detectedType = 'application/msword';
  }
  // Modern Office Open XML (.docx): ZIP PK\x03\x04
  else if (hex.startsWith('504b0304') && ext === '.docx') {
    detectedCategory = 'document';
    detectedType = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  }
  // MP4 / MOV / M4A: ISO Base Media ftyp box at offset 4
  else if (buffer.length >= 8 && buffer.slice(4, 8).toString('ascii') === 'ftyp') {
    if (ext === '.m4a') {
      detectedCategory = 'audio';
      detectedType = 'audio/mp4';
    } else {
      detectedCategory = 'video';
      detectedType = 'video/mp4';
    }
  }
  // WebM: EBML header 1A45DFA3
  else if (hex.startsWith('1a45dfa3')) {
    detectedCategory = 'video';
    detectedType = 'video/webm';
  }
  // WAV: RIFF....WAVE
  else if (
    hex.startsWith('52494646') &&
    buffer.length >= 12 &&
    buffer.slice(8, 12).toString('ascii') === 'WAVE'
  ) {
    detectedCategory = 'audio';
    detectedType = 'audio/wav';
  }
  // MP3: ID3 tag or MPEG frame sync (fffb / fff3 / fff2)
  else if (
    hex.startsWith('494433') ||
    hex.startsWith('fffb') ||
    hex.startsWith('fff3') ||
    hex.startsWith('fff2')
  ) {
    detectedCategory = 'audio';
    detectedType = 'audio/mpeg';
  }

  if (!detectedCategory) {
    return {
      valid: false,
      error: 'File signature verification failed: unrecognized or unsupported binary header.',
    };
  }

  if (expectedCategory && detectedCategory !== expectedCategory) {
    return {
      valid: false,
      error: `File signature mismatch: expected ${expectedCategory} content but detected ${detectedCategory}.`,
    };
  }

  return {
    valid: true,
    detectedType,
    category: detectedCategory,
  };
}

module.exports = {
  ALLOWED_EXTENSIONS,
  ALLOWED_MIME_TYPES,
  SIZE_LIMITS_BYTES,
  SIZE_LIMITS: SIZE_LIMITS_BYTES,
  sanitizeFileName,
  generateSafeUniqueName,
  generateSafeFileName: generateSafeUniqueName,
  detectFileCategory,
  validateAttachmentMetadata,
  verifyFileSignature,
  verifyStrictFileSignature,
};
