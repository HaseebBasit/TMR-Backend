const mongoose = require('mongoose');

/**
 * Private letter from a department leader to one member of their team.
 * Readable only by the sender and the single recipient.
 */
const LetterSchema = new mongoose.Schema(
  {
    fromId: { type: mongoose.Schema.Types.Mixed, required: true, index: true },
    fromName: { type: String, required: true },
    fromRole: { type: String },
    fromDesignation: { type: String, default: null },
    department: { type: String, required: true },
    toId: { type: mongoose.Schema.Types.Mixed, required: true, index: true },
    toName: { type: String, required: true },
    subject: { type: String, required: true, trim: true, maxlength: 200 },
    body: { type: String, required: true, maxlength: 10000 },
    readAt: { type: Date, default: null },
  },
  { timestamps: true }
);

module.exports = mongoose.model('Letter', LetterSchema);
