const mongoose = require('mongoose');

const SharingHistoryEntrySchema = new mongoose.Schema(
  {
    department: { type: String, required: true, trim: true },
    action: { type: String, enum: ['shared', 'revoked'], required: true },
    by: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    byName: { type: String, trim: true, default: '' },
    note: { type: String, trim: true, default: '' },
    timestamp: { type: Date, default: Date.now },
  },
  { _id: false }
);

const MediaAssetSchema = new mongoose.Schema(
  {
    title: { type: String, required: true, trim: true },
    description: { type: String, trim: true, default: '' },
    caption: { type: String, trim: true, default: '' },
    altText: { type: String, trim: true, default: '' },
    galleryCategory: {
      type: String,
      enum: ['food', 'orphanage', 'events', 'others'],
      default: 'others',
      index: true,
    },
    department: { type: String, default: 'Media', trim: true, index: true },
    departmentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Department' },
    sharedWithDepartments: [{ type: String, trim: true }],
    sharingHistory: [SharingHistoryEntrySchema],
    fileType: {
      type: String,
      enum: ['image', 'video', 'document', 'audio'],
      default: 'image',
      index: true,
    },
    originalName: { type: String, trim: true, default: '' },
    mimeType: { type: String, trim: true, default: '' },
    size: { type: Number, default: 0, min: 0 },
    storageProvider: {
      type: String,
      enum: ['r2', 'google_drive', 'external'],
      default: 'r2',
      index: true,
    },
    storageKey: { type: String, trim: true, index: true },
    driveFileId: { type: String, trim: true, index: true },
    driveFolderId: { type: String, trim: true },
    uploadStatus: {
      type: String,
      enum: ['pending', 'completed', 'failed'],
      default: 'completed',
      index: true,
    },
    url: { type: String, required: true },
    thumbnailUrl: { type: String, default: '' },
    tags: [{ type: String, trim: true }],
    visibility: {
      type: String,
      enum: ['internal', 'public', 'restricted'],
      default: 'internal',
      index: true,
    },
    // Portal & Website Publication Status (Defaults strictly private/unpublished)
    publicationStatus: {
      type: String,
      enum: ['draft', 'pending_review', 'published', 'archived'],
      default: 'draft',
      index: true,
    },
    publishedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    publishedByName: { type: String, trim: true },
    publishedAt: { type: Date },
    uploadedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    uploadedByName: { type: String, trim: true, required: true },
    approvalStatus: {
      type: String,
      enum: ['pending', 'approved', 'rejected'],
      default: 'pending',
      index: true,
    },
    publishedToWebsite: { type: Boolean, default: false, index: true },
    websitePublishedAt: { type: Date },
    websitePublishedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    websitePublishedByName: { type: String, trim: true },
    archived: { type: Boolean, default: false, index: true },
    archivedAt: { type: Date },
    archivedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    reviewedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    reviewedAt: { type: Date },
    storageMetadata: { type: mongoose.Schema.Types.Mixed },
  },
  { timestamps: true }
);

// Compound indexes for portal gallery, department sharing, and public website queries
MediaAssetSchema.index({ department: 1, publicationStatus: 1, archived: 1 });
MediaAssetSchema.index({ sharedWithDepartments: 1, archived: 1, createdAt: -1 });
MediaAssetSchema.index({ approvalStatus: 1, publishedToWebsite: 1, visibility: 1, archived: 1, createdAt: -1 });
MediaAssetSchema.index({ fileType: 1, archived: 1 });
MediaAssetSchema.index({ createdAt: -1 });

module.exports = mongoose.models.MediaAsset || mongoose.model('MediaAsset', MediaAssetSchema);
