const express = require('express');
const mongoose = require('mongoose');
const router = express.Router();
const { MediaAsset } = require('../models');
const googleDriveStorage = require('../services/googleDriveStorage.service');
const r2Storage = require('../services/r2Storage.service');
const { GALLERY_CATEGORY_LABELS, normalizeGalleryCategory } = require('../services/mediaAccess.service');

const PUBLIC_GALLERY_FILTER = {
  approvalStatus: 'approved',
  publicationStatus: 'published',
  publishedToWebsite: true,
  visibility: 'public',
  archived: { $ne: true },
  fileType: 'image',
};

function isEligiblePublicGalleryAsset(media) {
  return Boolean(
    media &&
      !media.archived &&
      media.publishedToWebsite === true &&
      media.approvalStatus === 'approved' &&
      media.publicationStatus === 'published' &&
      media.visibility === 'public' &&
      media.fileType === 'image'
  );
}

/**
 * @route   GET /api/gallery
 * @desc    Return explicitly approved, website-published, non-archived gallery items
 *          (Never exposes private Google Drive IDs, OAuth tokens, or internal URLs)
 * @access  Public
 */
router.get('/', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');

  try {
    const publishedMedia = await MediaAsset.find(PUBLIC_GALLERY_FILTER)
      .sort({ websitePublishedAt: -1, createdAt: -1 })
      .lean();

    const formatted = publishedMedia.map((m) => {
      const id = m._id.toString();
      const cat = normalizeGalleryCategory(m.galleryCategory || m.tags?.[0]);
      const dateObj = m.websitePublishedAt || m.publishedAt || m.createdAt;
      const dateStr = dateObj
        ? new Date(dateObj).toLocaleDateString('en-US', { day: 'numeric', month: 'long', year: 'numeric' })
        : 'Campaign Highlight';

      const publicImageUrl =
        m.storageProvider === 'external' && m.url && !m.url.startsWith('/api/media/')
          ? m.url
          : `/api/gallery/${id}/media`;

      return {
        id,
        title: m.title,
        description: m.description || m.caption || '',
        altText: m.altText || m.title,
        category: cat,
        categoryLabel: GALLERY_CATEGORY_LABELS[cat] || 'Others',
        image: publicImageUrl,
        date: dateStr,
        location: "Ta'meer-e-Rekhta",
      };
    });

    return res.json({ success: true, count: formatted.length, items: formatted });
  } catch {
    return res.json({ success: true, count: 0, items: [] });
  }
});

/**
 * @route   GET /api/gallery/:id/media
 * @desc    Stream explicitly website-published image bytes safely for public Gallery rendering
 *          without exposing private Google Drive file IDs or credentials.
 * @access  Public (strictly gated to approved + website-published + non-archived images)
 */
router.get('/:id/media', async (req, res) => {
  res.setHeader('Cache-Control', 'private, no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ success: false, error: 'Gallery image not found.' });
    }

    const rawMedia = await MediaAsset.findById(id);
    const media = rawMedia && typeof rawMedia.toObject === 'function' ? rawMedia.toObject() : rawMedia;
    if (!isEligiblePublicGalleryAsset(media)) {
      return res.status(404).json({ success: false, error: 'Gallery image not found.' });
    }

    const driveFileId = googleDriveStorage.extractDriveFileId(media);
    const isGoogleDriveAsset =
      media.storageProvider === 'google_drive' ||
      Boolean(driveFileId) ||
      (typeof media.storageKey === 'string' && media.storageKey.startsWith('gdrive:'));

    if (isGoogleDriveAsset) {
      if (!driveFileId) {
        return res.status(404).json({ success: false, error: 'Gallery image not available.' });
      }
      const fileStream = await googleDriveStorage.getFileStream({ fileId: driveFileId });
      res.setHeader('Content-Type', media.mimeType || 'image/jpeg');
      res.setHeader(
        'Content-Disposition',
        googleDriveStorage.buildContentDisposition('inline', media.originalName || media.title)
      );

      if (typeof fileStream?.pipe === 'function') {
        fileStream.on('error', () => {
          if (!res.headersSent) {
            res.status(502).json({ success: false, error: 'Unable to load gallery image.' });
          } else {
            res.end();
          }
        });
        return fileStream.pipe(res);
      }
      if (Buffer.isBuffer(fileStream)) {
        return res.send(fileStream);
      }
      return res.status(502).json({ success: false, error: 'Invalid gallery image stream.' });
    }

    if (media.storageKey && r2Storage.isR2Configured()) {
      const signedUrl = await r2Storage.generatePresignedViewUrl({
        key: media.storageKey,
        contentType: media.mimeType || 'image/jpeg',
        expiresIn: 300,
      });
      return res.redirect(signedUrl);
    }

    if (media.url && !media.url.startsWith('/api/media/')) {
      return res.redirect(media.url);
    }

    return res.status(404).json({ success: false, error: 'Gallery image not available.' });
  } catch {
    return res.status(502).json({ success: false, error: 'Unable to retrieve gallery image.' });
  }
});

module.exports = router;
