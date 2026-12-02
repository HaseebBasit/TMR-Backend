const mongoose = require('mongoose');
const { encryptOAuthToken, decryptOAuthToken } = require('../services/encryption.service');

const GoogleDriveCredentialSchema = new mongoose.Schema(
  {
    integrationKey: {
      type: String,
      required: true,
      unique: true,
      trim: true,
      default: 'google_drive_media_bank',
    },
    provider: {
      type: String,
      enum: ['google_drive'],
      default: 'google_drive',
    },
    status: {
      type: String,
      enum: ['connected', 'disconnected', 'revoked', 'expired'],
      default: 'disconnected',
      index: true,
    },
    // Stored encrypted at rest using AES-256-GCM; excluded from default queries
    encryptedRefreshToken: {
      type: String,
      select: false,
      default: null,
    },
    encryptedAccessToken: {
      type: String,
      select: false,
      default: null,
    },
    accessTokenExpiresAt: {
      type: Date,
      default: null,
    },
    scope: {
      type: String,
      trim: true,
      default: 'https://www.googleapis.com/auth/drive.file',
    },
    tokenType: {
      type: String,
      trim: true,
      default: 'Bearer',
    },
    connectedAccountEmail: {
      type: String,
      trim: true,
      lowercase: true,
      default: null,
    },
    connectedAccountName: {
      type: String,
      trim: true,
      default: null,
    },
    driveFolderId: {
      type: String,
      trim: true,
      default: null,
    },
    connectedBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    connectedByName: {
      type: String,
      trim: true,
      default: null,
    },
    connectedAt: {
      type: Date,
      default: null,
    },
    disconnectedBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    disconnectedByName: {
      type: String,
      trim: true,
      default: null,
    },
    disconnectedAt: {
      type: Date,
      default: null,
    },
    lastErrorCode: {
      type: String,
      trim: true,
      default: null,
    },
    lastErrorMessage: {
      type: String,
      trim: true,
      default: null,
    },
    lastVerifiedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform(_doc, ret) {
        delete ret.encryptedRefreshToken;
        delete ret.encryptedAccessToken;
        return ret;
      },
    },
    toObject: {
      transform(_doc, ret) {
        delete ret.encryptedRefreshToken;
        delete ret.encryptedAccessToken;
        return ret;
      },
    },
  }
);

GoogleDriveCredentialSchema.methods.getDecryptedRefreshToken = function () {
  if (!this.encryptedRefreshToken) return null;
  return decryptOAuthToken(this.encryptedRefreshToken);
};

GoogleDriveCredentialSchema.methods.getDecryptedAccessToken = function () {
  if (!this.encryptedAccessToken) return null;
  return decryptOAuthToken(this.encryptedAccessToken);
};

GoogleDriveCredentialSchema.statics.encryptToken = encryptOAuthToken;
GoogleDriveCredentialSchema.statics.decryptToken = decryptOAuthToken;

// In-memory store for isolated unit/integration tests when MongoDB is not connected
let memoryDriveCredential = null;

function setMemoryDriveCredential(cred) {
  memoryDriveCredential = cred ? { ...cred } : null;
}

function getMemoryDriveCredential() {
  return memoryDriveCredential ? { ...memoryDriveCredential } : null;
}

function clearMemoryDriveCredential() {
  memoryDriveCredential = null;
}

const GoogleDriveCredential =
  mongoose.models.GoogleDriveCredential ||
  mongoose.model('GoogleDriveCredential', GoogleDriveCredentialSchema);

GoogleDriveCredential.setMemoryDriveCredential = setMemoryDriveCredential;
GoogleDriveCredential.getMemoryDriveCredential = getMemoryDriveCredential;
GoogleDriveCredential.clearMemoryDriveCredential = clearMemoryDriveCredential;
GoogleDriveCredential.encryptToken = encryptOAuthToken;
GoogleDriveCredential.decryptToken = decryptOAuthToken;

module.exports = GoogleDriveCredential;
