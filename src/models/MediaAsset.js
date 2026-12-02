const mongoose = require('mongoose');

const MediaAssetSchema = new mongoose.Schema(
  {
    title: { type: String, required: true, trim: true },
    description: { type: String, trim: true, default: '' },
    caption: { type: String, trim: true, default: '' },
    department: { type: String, default: 'Media', index: true },
    departmentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Department' },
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
    // Internal Management Portal Publication Status (Standalone - No Public Sync)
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
    // Backward-compatibility and workflow fields
    approvalStatus: {
      type: String,
      enum: ['pending', 'approved', 'rejected'],
      default: 'pending',
      index: true,
    },
    publishedToWebsite: { type: Boolean, default: false, index: true },
    archived: { type: Boolean, default: false, index: true },
    archivedAt: { type: Date },
    archivedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    reviewedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    reviewedAt: { type: Date },
    storageMetadata: { type: mongoose.Schema.Types.Mixed },
  },
  { timestamps: true }
);

// High-performance compound indexes for portal gallery and departmental audits
MediaAssetSchema.index({ department: 1, publicationStatus: 1, archived: 1 });
MediaAssetSchema.index({ fileType: 1, archived: 1 });
MediaAssetSchema.index({ createdAt: -1 });

module.exports = mongoose.models.MediaAsset || mongoose.model('MediaAsset', MediaAssetSchema);
