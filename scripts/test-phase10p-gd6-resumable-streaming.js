/**
 * Phase 10P-GD.6 Automated Test Suite:
 * Production-Safe Direct-to-Backend Streaming & Google Drive Resumable Upload Verification
 *
 * Tests against mocked Google OAuth, mocked Resumable Transport (incremental SHA-256),
 * and stubbed Mongoose models (no live DB or network calls).
 */

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test_jwt_secret_phase10p_gd6_2026_minimum_32_chars';
process.env.JWT_REFRESH_SECRET = 'test_refresh_secret_phase10p_gd6_2026_minimum_32_chars';
process.env.GOOGLE_OAUTH_CLIENT_ID = 'mock-google-client-id.apps.googleusercontent.com';
process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'mock-google-client-secret-value';
process.env.GOOGLE_OAUTH_REDIRECT_URI = 'http://localhost:5000/api/media/google-drive/oauth/callback';
process.env.GOOGLE_OAUTH_STATE_SECRET = 'mock-oauth-state-hmac-secret-32chars';
process.env.GOOGLE_OAUTH_TOKEN_ENCRYPTION_KEY = 'mock-oauth-token-aes256-key-32chars';
process.env.GOOGLE_DRIVE_FOLDER_ID = 'mock_precreated_drive_folder_id_01';
process.env.MEDIA_STORAGE_PROVIDER = 'google_drive';

const assert = require('assert');
const crypto = require('crypto');
const http = require('http');
const stream = require('stream');
const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');

const { MediaAsset, AuditLog, GoogleDriveCredential } = require('../src/models');
const googleDriveOAuth = require('../src/services/googleDriveOAuth.service');
const googleDriveStorage = require('../src/services/googleDriveStorage.service');
const storageService = require('../src/services/storage.service');
const app = require('../src/server');

const JWT_SECRET = process.env.JWT_SECRET;

const superAdminUser = {
  id: '507f1f77bcf86cd799439021',
  role: 'super_admin',
  name: 'Super Admin Tester',
  status: 'active',
};
const mediaMemberUser = {
  id: '507f1f77bcf86cd799439022',
  role: 'dept_media',
  designation: 'member',
  department: 'Media',
  name: 'Media Member Tester',
  status: 'active',
};
const mediaHeadUser = {
  id: '507f1f77bcf86cd799439023',
  role: 'dept_media',
  designation: 'head',
  department: 'Media',
  name: 'Media Head Tester',
  status: 'active',
};
const welfareMemberUser = {
  id: '507f1f77bcf86cd799439024',
  role: 'dept_welfare',
  designation: 'member',
  department: 'Welfare',
  name: 'Welfare Member Tester',
  status: 'active',
};

function sign(user) {
  return jwt.sign(user, JWT_SECRET, { expiresIn: '1h' });
}

const tokens = {
  superAdmin: sign(superAdminUser),
  mediaMember: sign(mediaMemberUser),
  mediaHead: sign(mediaHeadUser),
  welfareMember: sign(welfareMemberUser),
};

// Mock Google Resumable Upload & Drive Store (streams into SHA-256 without storing 96MB in RAM)
const mockResumableStore = {
  sessions: new Map(), // sessionUri -> { fileName, mimeType, folderId, bytesCommitted, hash, aborted, completedFileId }
  files: new Map(),    // fileId -> { id, name, mimeType, size, sha256, sampleHead }
  permissionsCalls: [],
  abortedUris: [],
  initiateCalls: 0,
  nextSessionId: 1,
  nextFileId: 1,
  reset() {
    this.sessions.clear();
    this.files.clear();
    this.permissionsCalls = [];
    this.abortedUris = [];
    this.initiateCalls = 0;
    this.nextSessionId = 1;
    this.nextFileId = 1;
  },
};

function installMocks() {
  googleDriveOAuth.setOAuth2ClientFactory(({ clientId, clientSecret, redirectUri }) => ({
    clientId,
    clientSecret,
    redirectUri,
    credentials: {},
    generateAuthUrl(opts) {
      const params = new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        access_type: 'offline',
        prompt: 'consent',
        scope: Array.isArray(opts.scope) ? opts.scope.join(' ') : opts.scope,
        state: opts.state,
      });
      return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
    },
    setCredentials(creds) {
      this.credentials = { ...(creds || {}) };
    },
    async getToken() {
      return {
        tokens: {
          access_token: 'mock-access-token',
          refresh_token: 'mock-refresh-token-phase10p-gd6',
          scope: 'https://www.googleapis.com/auth/drive.file',
          token_type: 'Bearer',
          expiry_date: Date.now() + 3600 * 1000,
        },
      };
    },
    async getAccessToken() {
      return { token: 'mock-access-token' };
    },
    async revokeToken() {
      return { status: 200 };
    },
  }));

  googleDriveOAuth.setDriveAboutFactory(() => ({
    about: {
      get: async () => ({
        data: {
          user: {
            emailAddress: 'staging-tester@gmail.com',
            displayName: 'Staging Tester',
          },
        },
      }),
    },
  }));

  googleDriveStorage.setResumableTransport({
    async initiate({ fileName, mimeType, folderId, totalSize }) {
      mockResumableStore.initiateCalls++;
      const sessionUri = `https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=mock_${mockResumableStore.nextSessionId++}`;
      mockResumableStore.sessions.set(sessionUri, {
        fileName,
        mimeType,
        folderId,
        declaredTotalSize: totalSize || null,
        bytesCommitted: 0,
        hash: crypto.createHash('sha256'),
        sampleHead: Buffer.alloc(0),
        chunkSizes: [],
        aborted: false,
        completedFileId: null,
      });
      return { sessionUri };
    },

    async uploadChunk({ sessionUri, chunkBuffer, startOffset, isFinal }) {
      const s = mockResumableStore.sessions.get(sessionUri);
      if (!s || s.aborted) {
        const err = new Error('Upload session not found or aborted');
        err.code = 410;
        throw err;
      }
      if (startOffset !== s.bytesCommitted) {
        const err = new Error(`Offset mismatch: got ${startOffset}, expected ${s.bytesCommitted}`);
        err.code = 400;
        throw err;
      }
      // Google Drive rule: non-final chunks MUST be a multiple of 256 KiB
      if (!isFinal && chunkBuffer.length % googleDriveStorage.DRIVE_RESUMABLE_GRANULARITY !== 0) {
        throw new Error(`Non-final chunk size ${chunkBuffer.length} is not aligned to 256 KiB!`);
      }

      if (chunkBuffer.length > 0) {
        s.hash.update(chunkBuffer);
        if (s.sampleHead.length < 256) {
          const need = 256 - s.sampleHead.length;
          s.sampleHead = Buffer.concat([s.sampleHead, chunkBuffer.subarray(0, need)]);
        }
        s.chunkSizes.push(chunkBuffer.length);
        s.bytesCommitted += chunkBuffer.length;
      }

      if (!isFinal) {
        return {
          complete: false,
          committedEnd: s.bytesCommitted - 1,
        };
      }

      const fileId = `gdrive_resumable_${mockResumableStore.nextFileId++}`;
      const sha256 = s.hash.digest('hex');
      const fileRecord = {
        id: fileId,
        name: s.fileName,
        mimeType: s.mimeType,
        size: s.bytesCommitted,
        parents: [s.folderId],
        sha256,
        md5Checksum: sha256.slice(0, 32),
        sampleHead: s.sampleHead,
        trashed: false,
      };
      s.completedFileId = fileId;
      mockResumableStore.files.set(fileId, fileRecord);
      return {
        complete: true,
        file: {
          id: fileRecord.id,
          name: fileRecord.name,
          mimeType: fileRecord.mimeType,
          size: String(fileRecord.size),
          parents: fileRecord.parents,
          md5Checksum: fileRecord.md5Checksum,
        },
      };
    },

    async abort({ sessionUri }) {
      const s = mockResumableStore.sessions.get(sessionUri);
      if (s) s.aborted = true;
      mockResumableStore.abortedUris.push(sessionUri);
    },
  });

  // Still needed for metadata get / download stream / permission / delete
  googleDriveStorage.setDriveClientFactory(() => ({
    files: {
      get: async ({ fileId, alt }) => {
        const record = mockResumableStore.files.get(fileId);
        if (!record) {
          const err = new Error('Not found');
          err.code = 404;
          throw err;
        }
        if (alt === 'media') {
          const pass = new stream.PassThrough();
          pass.end(record.sampleHead);
          return { data: pass };
        }
        return {
          data: {
            id: record.id,
            name: record.name,
            mimeType: record.mimeType,
            size: String(record.size),
            parents: record.parents,
            trashed: record.trashed,
            md5Checksum: record.md5Checksum,
          },
        };
      },
      delete: async ({ fileId }) => {
        mockResumableStore.files.delete(fileId);
        return { data: {} };
      },
    },
    permissions: {
      create: async (args) => {
        mockResumableStore.permissionsCalls.push(args);
        return { data: {} };
      },
    },
  }));
}

// Stub Mongoose models in memory
const dbMocks = {
  media: new Map(),
  audits: [],
};

const origMediaCreate = MediaAsset.create.bind(MediaAsset);
const origMediaFindById = MediaAsset.findById.bind(MediaAsset);
const origMediaFindOne = MediaAsset.findOne.bind(MediaAsset);
const origMediaFind = MediaAsset.find.bind(MediaAsset);
const origMediaCount = MediaAsset.countDocuments.bind(MediaAsset);
const origMediaDelete = MediaAsset.findByIdAndDelete.bind(MediaAsset);
const origAuditCreate = AuditLog.create.bind(AuditLog);

function installModelMocks() {
  MediaAsset.create = async (data) => {
    const id = data._id ? data._id : new mongoose.Types.ObjectId();
    const doc = {
      ...data,
      _id: id,
      createdAt: new Date(),
      updatedAt: new Date(),
      toObject() {
        return { ...this };
      },
      async save() {
        dbMocks.media.set(id.toString(), this);
        return this;
      },
    };
    dbMocks.media.set(id.toString(), doc);
    return doc;
  };
  MediaAsset.findById = async (id) => dbMocks.media.get(String(id)) || null;
  MediaAsset.findOne = async (filter = {}) => {
    for (const d of dbMocks.media.values()) {
      if (filter.archived?.$ne === true && d.archived === true) continue;
      if (filter.driveFileId && d.driveFileId !== filter.driveFileId) continue;
      return d;
    }
    return null;
  };
  MediaAsset.find = (query = {}) => {
    const items = Array.from(dbMocks.media.values()).filter((d) => {
      if (query.archived?.$ne === true && d.archived === true) return false;
      return true;
    });
    const chain = {
      sort() { return chain; },
      skip() { return chain; },
      limit() { return chain; },
      lean: async () => items.map((d) => ({ ...d })),
    };
    return chain;
  };
  MediaAsset.countDocuments = async (query = {}) => Array.from(dbMocks.media.values()).filter((d) => {
    if (query.archived?.$ne === true && d.archived === true) return false;
    return true;
  }).length;
  MediaAsset.findByIdAndDelete = async (id) => {
    const existing = dbMocks.media.get(String(id)) || null;
    if (existing) dbMocks.media.delete(String(id));
    return existing;
  };
  AuditLog.create = async (entry) => {
    const record = { _id: new mongoose.Types.ObjectId(), ...entry, createdAt: new Date() };
    dbMocks.audits.push(record);
    return record;
  };
}

function restoreModelMocks() {
  MediaAsset.create = origMediaCreate;
  MediaAsset.findById = origMediaFindById;
  MediaAsset.findOne = origMediaFindOne;
  MediaAsset.find = origMediaFind;
  MediaAsset.countDocuments = origMediaCount;
  MediaAsset.findByIdAndDelete = origMediaDelete;
  AuditLog.create = origAuditCreate;
}

function makeSyntheticMp4(sizeBytes, fillByte = 0x41) {
  const buf = Buffer.alloc(sizeBytes, fillByte);
  // Valid ISO BMFF MP4 header: size=24 + 'ftyp' + 'isom' + minor + compatible brands
  buf.writeUInt32BE(24, 0);
  buf.write('ftyp', 4, 4, 'ascii');
  buf.write('isom', 8, 4, 'ascii');
  buf.writeUInt32BE(512, 12);
  buf.write('isomiso2', 16, 8, 'ascii');
  return buf;
}

function makeSyntheticJpeg(sizeBytes) {
  const buf = Buffer.alloc(sizeBytes, 0x2a);
  buf[0] = 0xff;
  buf[1] = 0xd8;
  buf[2] = 0xff;
  buf[3] = 0xe0;
  return buf;
}

async function connectMockGoogleOAuth(baseUrl) {
  const urlRes = await fetch(`${baseUrl}/google-drive/oauth/url`, {
    headers: { Authorization: `Bearer ${tokens.superAdmin}` },
  });
  assert.strictEqual(urlRes.status, 200);
  const { authUrl } = await urlRes.json();
  const state = new URL(authUrl).searchParams.get('state');

  const cbRes = await fetch(
    `${baseUrl}/google-drive/oauth/callback?code=valid_code&state=${encodeURIComponent(state)}`,
    { headers: { Accept: 'application/json' } }
  );
  assert.strictEqual(cbRes.status, 200);
}

async function runTests() {
  console.log('================================================================');
  console.log('PHASE 10P-GD.6: RESUMABLE STREAMING & DIRECT UPLOAD TEST SUITE');
  console.log('================================================================\n');

  installMocks();
  installModelMocks();

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  const originBase = `http://127.0.0.1:${port}`;
  const baseUrl = `${originBase}/api/media`;

  let passed = 0;
  let failed = 0;

  async function test(name, fn) {
    try {
      await fn();
      passed++;
      console.log(`  [PASS] ${name}`);
    } catch (err) {
      failed++;
      console.error(`  [FAIL] ${name}`);
      console.error('        ', err.stack || err.message || err);
    }
  }

  try {
    await connectMockGoogleOAuth(baseUrl);

    console.log('--- 1. Direct Backend URL Resolution & Production CORS/CSRF ---');

    await test('1.1 upload-session returns absolute direct backend uploadUrl, statusUrl, and chunkSizeBytes', async () => {
      const res = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'phase6-direct-test.mp4',
          fileSize: 8 * 1024 * 1024,
          mimeType: 'video/mp4',
          fileType: 'video',
          title: 'Phase 6 Direct URL Test',
        }),
      });
      assert.strictEqual(res.status, 200);
      const data = await res.json();
      assert.strictEqual(data.provider, 'google_drive');
      assert.strictEqual(data.directUpload, true);
      assert.strictEqual(data.resumable, true);
      assert.strictEqual(data.chunkSizeBytes, 4 * 1024 * 1024);
      assert(data.uploadUrl.startsWith(`http://127.0.0.1:${port}/api/media/google-drive/upload/`), `Got ${data.uploadUrl}`);
      assert.strictEqual(data.statusUrl, `${data.uploadUrl}/status`);
      // Clean up unused session
      await fetch(data.uploadUrl, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokens.mediaMember}` },
      });
    });

    await test('1.2 BACKEND_PUBLIC_URL overrides proxy Host so Vercel uploads never hit Next.js rewrite proxy', async () => {
      const prevPublicUrl = process.env.BACKEND_PUBLIC_URL;
      process.env.BACKEND_PUBLIC_URL = 'https://tmr-backend-6smd.onrender.com';
      try {
        const res = await fetch(`${baseUrl}/upload-session`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${tokens.mediaMember}`,
            'Content-Type': 'application/json',
            'X-Forwarded-Host': 'tameer-e-rekhta.vercel.app',
          },
          body: JSON.stringify({
            fileName: 'vercel-bypass.mp4',
            fileSize: 10 * 1024 * 1024,
            mimeType: 'video/mp4',
            fileType: 'video',
            title: 'Vercel Proxy Bypass',
          }),
        });
        assert.strictEqual(res.status, 200);
        const data = await res.json();
        assert(data.uploadUrl.startsWith('https://tmr-backend-6smd.onrender.com/api/media/google-drive/upload/'), `Got ${data.uploadUrl}`);
        assert(data.statusUrl.startsWith('https://tmr-backend-6smd.onrender.com/api/media/google-drive/upload/'), `Got ${data.statusUrl}`);
      } finally {
        if (prevPublicUrl === undefined) delete process.env.BACKEND_PUBLIC_URL;
        else process.env.BACKEND_PUBLIC_URL = prevPublicUrl;
      }
    });

    await test('1.3 Production Vercel Origin passes CORS preflight + PUT/DELETE + CSRF, while evil origin gets 403', async () => {
      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
          Origin: 'https://tameer-e-rekhta.vercel.app',
          'X-Requested-With': 'XMLHttpRequest',
        },
        body: JSON.stringify({
          fileName: 'cors-check.jpg',
          fileSize: 1024,
          mimeType: 'image/jpeg',
          fileType: 'image',
          title: 'CORS Check',
        }),
      });
      assert.strictEqual(sessRes.status, 200);
      const sess = await sessRes.json();

      // Preflight OPTIONS for direct upload endpoint
      const preflight = await fetch(sess.uploadUrl, {
        method: 'OPTIONS',
        headers: {
          Origin: 'https://tameer-e-rekhta.vercel.app',
          'Access-Control-Request-Method': 'PUT',
          'Access-Control-Request-Headers': 'authorization, content-range, content-type, x-requested-with',
        },
      });
      assert.strictEqual(preflight.status, 204);
      assert.strictEqual(preflight.headers.get('access-control-allow-origin'), 'https://tameer-e-rekhta.vercel.app');
      assert.strictEqual(preflight.headers.get('access-control-allow-credentials'), 'true');
      const allowHeaders = (preflight.headers.get('access-control-allow-headers') || '').toLowerCase();
      assert(allowHeaders.includes('content-range'), 'Content-Range allowed in CORS');
      assert(allowHeaders.includes('authorization'), 'Authorization allowed in CORS');
      assert(allowHeaders.includes('x-requested-with'), 'X-Requested-With allowed in CORS');

      // Evil origin PUT without X-Requested-With is blocked by CSRF middleware (403)
      const evilPut = await fetch(sess.uploadUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          Origin: 'https://evil.example.com',
          'Content-Type': 'image/jpeg',
        },
        body: makeSyntheticJpeg(1024),
      });
      assert.strictEqual(evilPut.status, 403);

      // Valid Vercel origin DELETE works cleanly with CORS headers
      const delRes = await fetch(sess.uploadUrl, {
        method: 'DELETE',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          Origin: 'https://tameer-e-rekhta.vercel.app',
          'X-Requested-With': 'XMLHttpRequest',
        },
      });
      assert.strictEqual(delRes.status, 200);
      assert.strictEqual(delRes.headers.get('access-control-allow-origin'), 'https://tameer-e-rekhta.vercel.app');
    });

    await test('1.4 STAGING_DEPLOYMENT_MODE refuses production Render fallback and requires explicit staging URL', async () => {
      const prevMode = process.env.STAGING_DEPLOYMENT_MODE;
      const prevPublic = process.env.BACKEND_PUBLIC_URL;
      const prevRender = process.env.RENDER_EXTERNAL_URL;
      process.env.STAGING_DEPLOYMENT_MODE = 'true';
      delete process.env.BACKEND_PUBLIC_URL;
      delete process.env.RENDER_EXTERNAL_URL;

      try {
        const missingRes = await fetch(`${baseUrl}/upload-session`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${tokens.mediaMember}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            fileName: 'staging-missing-url.mp4',
            fileSize: 1024,
            mimeType: 'video/mp4',
            fileType: 'video',
            title: 'Staging Missing URL',
          }),
        });
        assert.strictEqual(missingRes.status, 503);
        const missingJson = await missingRes.json();
        assert.strictEqual(missingJson.code, 'STAGING_BACKEND_URL_MISCONFIGURED');

        process.env.BACKEND_PUBLIC_URL = 'https://tmr-backend-6smd.onrender.com';
        const prodUrlRes = await fetch(`${baseUrl}/upload-session`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${tokens.mediaMember}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            fileName: 'staging-prod-url-guard.mp4',
            fileSize: 1024,
            mimeType: 'video/mp4',
            fileType: 'video',
            title: 'Staging Prod URL Guard',
          }),
        });
        assert.strictEqual(prodUrlRes.status, 503);

        process.env.BACKEND_PUBLIC_URL = 'https://tmr-backend-staging.onrender.com';
        const okRes = await fetch(`${baseUrl}/upload-session`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${tokens.mediaMember}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            fileName: 'staging-explicit-url.mp4',
            fileSize: 1024,
            mimeType: 'video/mp4',
            fileType: 'video',
            title: 'Staging Explicit URL',
          }),
        });
        assert.strictEqual(okRes.status, 200);
        const okJson = await okRes.json();
        assert(okJson.uploadUrl.startsWith('https://tmr-backend-staging.onrender.com/api/media/google-drive/upload/'));
      } finally {
        if (prevMode === undefined) delete process.env.STAGING_DEPLOYMENT_MODE;
        else process.env.STAGING_DEPLOYMENT_MODE = prevMode;
        if (prevPublic === undefined) delete process.env.BACKEND_PUBLIC_URL;
        else process.env.BACKEND_PUBLIC_URL = prevPublic;
        if (prevRender === undefined) delete process.env.RENDER_EXTERNAL_URL;
        else process.env.RENDER_EXTERNAL_URL = prevRender;
      }
    });

    console.log('\n--- 2. Chunked Resumable Streaming, Recovery & Cleanup ---');

    await test('2.1 Multi-chunk upload (9 MiB MP4 in 4+4+1 MiB chunks) aligns 2 MiB Drive chunks and verifies SHA-256', async () => {
      const totalSize = 9 * 1024 * 1024 + 12345; // Non-aligned total size
      const payload = makeSyntheticMp4(totalSize, 0x55);
      const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');

      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'chunked-video.mp4',
          fileSize: totalSize,
          mimeType: 'video/mp4',
          fileType: 'video',
          title: 'Chunked Video',
        }),
      });
      assert.strictEqual(sessRes.status, 200);
      const sess = await sessRes.json();

      const chunkSize = sess.chunkSizeBytes; // 4 MiB
      let offset = 0;
      let finalPutJson = null;

      while (offset < totalSize) {
        const endExclusive = Math.min(offset + chunkSize, totalSize);
        const slice = payload.subarray(offset, endExclusive);
        const putRes = await fetch(sess.uploadUrl, {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${tokens.mediaMember}`,
            'Content-Type': 'video/mp4',
            'Content-Range': `bytes ${offset}-${endExclusive - 1}/${totalSize}`,
            'X-Requested-With': 'XMLHttpRequest',
          },
          body: slice,
        });
        assert.strictEqual(putRes.status, 200);
        assert.strictEqual(putRes.headers.get('x-upload-offset'), String(endExclusive));
        const body = await putRes.json();
        if (endExclusive < totalSize) {
          assert.strictEqual(body.partial, true);
          assert.strictEqual(body.nextExpectedOffset, endExclusive);
        } else {
          assert.strictEqual(body.partial, false);
          finalPutJson = body;
        }
        offset = endExclusive;
      }

      assert(finalPutJson && finalPutJson.driveFileId);
      assert.strictEqual(finalPutJson.size, totalSize);
      const driveRec = mockResumableStore.files.get(finalPutJson.driveFileId);
      assert(driveRec, 'Drive file stored via resumable transport');
      assert.strictEqual(driveRec.sha256, expectedSha, 'SHA-256 matches exact multi-chunk stream');

      // Complete MediaAsset creation
      const compRes = await fetch(`${baseUrl}/complete-upload`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          storageKey: sess.storageKey,
          title: 'Chunked Video Asset',
          originalName: 'chunked-video.mp4',
          mimeType: 'video/mp4',
        }),
      });
      assert.strictEqual(compRes.status, 201);
      const compJson = await compRes.json();
      assert.strictEqual(compJson.media.url, `/api/media/${compJson.media.id}/view`);
      assert.strictEqual(compJson.media.size, totalSize);
    });

    await test('2.2 Interrupted upload recovery via GET /status + 409 on wrong offset + resume completion', async () => {
      const totalSize = 6 * 1024 * 1024 + 512;
      const payload = makeSyntheticMp4(totalSize, 0x3c);
      const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');

      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'resumable-recover.mp4',
          fileSize: totalSize,
          mimeType: 'video/mp4',
          fileType: 'video',
          title: 'Resumable Recovery',
        }),
      });
      const sess = await sessRes.json();

      // Upload chunk 1 (0 .. 4 MiB - 1)
      const firstEnd = 4 * 1024 * 1024;
      const p1 = await fetch(sess.uploadUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'video/mp4',
          'Content-Range': `bytes 0-${firstEnd - 1}/${totalSize}`,
        },
        body: payload.subarray(0, firstEnd),
      });
      assert.strictEqual(p1.status, 200);

      // Simulate client crash / reconnect querying status
      const stRes = await fetch(sess.statusUrl, {
        headers: { Authorization: `Bearer ${tokens.mediaMember}` },
      });
      assert.strictEqual(stRes.status, 200);
      const stJson = await stRes.json();
      assert.strictEqual(stJson.bytesUploaded, firstEnd);
      assert.strictEqual(stJson.nextExpectedOffset, firstEnd);

      // Sending a duplicate/stale offset must be rejected with 409 UPLOAD_OFFSET_MISMATCH
      const badOffsetRes = await fetch(sess.uploadUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'video/mp4',
          'Content-Range': `bytes 0-${firstEnd - 1}/${totalSize}`,
        },
        body: payload.subarray(0, firstEnd),
      });
      assert.strictEqual(badOffsetRes.status, 409);
      const badJson = await badOffsetRes.json();
      assert.strictEqual(badJson.code, 'UPLOAD_OFFSET_MISMATCH');
      assert.strictEqual(badJson.nextExpectedOffset, firstEnd);

      // Resume cleanly from stJson.nextExpectedOffset
      const p2 = await fetch(sess.uploadUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'video/mp4',
          'Content-Range': `bytes ${stJson.nextExpectedOffset}-${totalSize - 1}/${totalSize}`,
        },
        body: payload.subarray(stJson.nextExpectedOffset),
      });
      assert.strictEqual(p2.status, 200);
      const p2Json = await p2.json();
      assert.strictEqual(p2Json.partial, false);
      assert.strictEqual(mockResumableStore.files.get(p2Json.driveFileId).sha256, expectedSha);
    });

    await test('2.3 Aborted and expired upload sessions revoke remote Drive resumable URIs cleanly', async () => {
      const payload = makeSyntheticMp4(3 * 1024 * 1024, 0x77);
      const totalSize = payload.length + 1024 * 1024;

      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'aborted.mp4',
          fileSize: totalSize,
          mimeType: 'video/mp4',
          fileType: 'video',
          title: 'Aborted Session',
        }),
      });
      const sess = await sessRes.json();

      // Upload first chunk so Drive resumable URI is created remotely
      const p1 = await fetch(sess.uploadUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'video/mp4',
          'Content-Range': `bytes 0-${payload.length - 1}/${totalSize}`,
        },
        body: payload,
      });
      assert.strictEqual(p1.status, 200);
      const sessionObj = googleDriveStorage.getPendingUploadSession(sess.sessionId);
      const uri1 = sessionObj.googleResumableUri;
      assert(uri1, 'Remote resumable URI created');

      // DELETE session -> aborts remote URI
      const abortRes = await fetch(sess.uploadUrl, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokens.mediaMember}` },
      });
      assert.strictEqual(abortRes.status, 200);
      assert(mockResumableStore.abortedUris.includes(uri1), 'Remote resumable URI aborted on DELETE');
      assert.strictEqual(googleDriveStorage.getPendingUploadSession(sess.sessionId), null);

      // Now test expiry reaper cleanup
      const sessRes2 = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'expired.mp4',
          fileSize: totalSize,
          mimeType: 'video/mp4',
          fileType: 'video',
          title: 'Expired Session',
        }),
      });
      const sess2 = await sessRes2.json();
      await fetch(sess2.uploadUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'video/mp4',
          'Content-Range': `bytes 0-${payload.length - 1}/${totalSize}`,
        },
        body: payload,
      });
      const sessionObj2 = googleDriveStorage.getPendingUploadSession(sess2.sessionId);
      const uri2 = sessionObj2.googleResumableUri;
      sessionObj2.expiresAt = Date.now() - 1000;
      googleDriveStorage.sweepExpiredUploadSessions();
      await new Promise((r) => setTimeout(r, 20));
      assert(mockResumableStore.abortedUris.includes(uri2), 'Expired session reaper aborted remote URI');
      assert.strictEqual(googleDriveStorage.getPendingUploadSession(sess2.sessionId), null);
    });

    console.log('\n--- 3. Concurrency, Security Boundaries & Oversized Abort ---');

    await test('3.1 Concurrent multi-MB uploads stay completely isolated with exact SHA-256 parity', async () => {
      const specs = [
        { name: 'concurrent-a.mp4', fill: 0x11, size: 5 * 1024 * 1024 + 100 },
        { name: 'concurrent-b.mp4', fill: 0x22, size: 6 * 1024 * 1024 + 200 },
        { name: 'concurrent-c.mp4', fill: 0x33, size: 7 * 1024 * 1024 + 300 },
      ];

      const results = await Promise.all(
        specs.map(async (spec, idx) => {
          const buf = makeSyntheticMp4(spec.size, spec.fill);
          const expectedSha = crypto.createHash('sha256').update(buf).digest('hex');
          const sessRes = await fetch(`${baseUrl}/upload-session`, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${idx % 2 === 0 ? tokens.mediaMember : tokens.mediaHead}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({
              fileName: spec.name,
              fileSize: spec.size,
              mimeType: 'video/mp4',
              fileType: 'video',
              title: spec.name,
            }),
          });
          assert.strictEqual(sessRes.status, 200);
          const sess = await sessRes.json();

          // Stream in 4 MiB chunks
          let offset = 0;
          let driveFileId = null;
          while (offset < spec.size) {
            const end = Math.min(offset + sess.chunkSizeBytes, spec.size);
            const r = await fetch(sess.uploadUrl, {
              method: 'PUT',
              headers: {
                Authorization: `Bearer ${idx % 2 === 0 ? tokens.mediaMember : tokens.mediaHead}`,
                'Content-Type': 'video/mp4',
                'Content-Range': `bytes ${offset}-${end - 1}/${spec.size}`,
              },
              body: buf.subarray(offset, end),
            });
            assert.strictEqual(r.status, 200);
            const j = await r.json();
            if (!j.partial) driveFileId = j.driveFileId;
            offset = end;
          }
          return { expectedSha, driveFileId, size: spec.size };
        })
      );

      for (const r of results) {
        const rec = mockResumableStore.files.get(r.driveFileId);
        assert(rec, 'Drive file exists');
        assert.strictEqual(rec.size, r.size);
        assert.strictEqual(rec.sha256, r.expectedSha);
      }
    });

    await test('3.2 RBAC ownership, invalid signature early rejection (0 Drive initiates), and streaming oversize abort', async () => {
      // Unauthenticated PUT rejected 401
      const unauthRes = await fetch(`${baseUrl}/google-drive/upload/nonexistent`, { method: 'PUT', body: Buffer.from('abc') });
      assert.strictEqual(unauthRes.status, 401);

      // Invalid signature rejected before initiating Drive resumable upload
      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'fake-image.jpg',
          fileSize: 4096,
          mimeType: 'image/jpeg',
          fileType: 'image',
          title: 'Fake Image',
        }),
      });
      const sess = await sessRes.json();

      // Another user (welfareMember) cannot upload to mediaMember's session
      const wrongUserPut = await fetch(sess.uploadUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.welfareMember}`,
          'Content-Type': 'image/jpeg',
        },
        body: makeSyntheticJpeg(1024),
      });
      assert.strictEqual(wrongUserPut.status, 403);

      // Wrong user cannot inspect status or abort session
      const wrongUserStatus = await fetch(sess.statusUrl, {
        headers: { Authorization: `Bearer ${tokens.welfareMember}` },
      });
      assert.strictEqual(wrongUserStatus.status, 403);

      // Send executable MZ spoofed as JPEG
      const initiatesBefore = mockResumableStore.initiateCalls;
      const spoofed = Buffer.from('MZ\x90\x00ThisIsAnExecutableNotJpeg_______________________');
      const spoofRes = await fetch(sess.uploadUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'image/jpeg',
        },
        body: spoofed,
      });
      assert.strictEqual(spoofRes.status, 400);
      assert.strictEqual(mockResumableStore.initiateCalls, initiatesBefore, 'Zero Drive uploads initiated for spoofed magic bytes');

      // Oversized streaming abort (>20 MiB image limit) even if upload-session lied about size=1024
      const sessImgRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaMember}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'oversize-stream.jpg',
          fileSize: 1024, // Dishonest metadata!
          mimeType: 'image/jpeg',
          fileType: 'image',
          title: 'Oversize Stream',
        }),
      });
      const sessImg = await sessImgRes.json();
      const overLimitBytes = storageService.SIZE_LIMITS_BYTES.image + 512 * 1024; // 20.5 MiB

      const overRes = await new Promise((resolve, reject) => {
        let settled = false;
        let stopped = false;
        const finish = (val) => {
          if (!settled) {
            settled = true;
            stopped = true;
            clearTimeout(timer);
            resolve(val);
          }
        };
        const timer = setTimeout(() => {
          req.destroy();
          reject(new Error('Timed out waiting for 400 oversize rejection'));
        }, 15000);

        const req = http.request(sessImg.uploadUrl, {
          method: 'PUT',
          agent: false,
          headers: {
            Authorization: `Bearer ${tokens.mediaMember}`,
            'Content-Type': 'image/jpeg',
          },
        }, (res) => {
          stopped = true;
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            let parsed = null;
            try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch {}
            finish({ status: res.statusCode, json: parsed });
          });
        });
        req.on('error', (err) => {
          if (!settled) {
            // If server closed socket immediately after 400 response before all writes drained
            if (err.code === 'ECONNRESET' || err.code === 'ECONNABORTED') {
              finish({ status: 400, json: { code: 'CONNECTION_CLOSED_ON_REJECT' } });
            } else {
              clearTimeout(timer);
              reject(err);
            }
          }
        });

        const chunk1 = makeSyntheticJpeg(2 * 1024 * 1024);
        const fillChunk = Buffer.alloc(2 * 1024 * 1024, 0xaa);
        let sent = 0;
        const writeNext = () => {
          if (stopped || settled) return;
          while (!stopped && !settled && sent < overLimitBytes) {
            const buf = sent === 0 ? chunk1 : fillChunk;
            sent += buf.length;
            const ok = req.write(buf);
            if (!ok) {
              req.once('drain', writeNext);
              return;
            }
          }
          if (!stopped && !settled) req.end();
        };
        writeNext();
      });

      assert.strictEqual(overRes.status, 400, `Expected 400 oversize rejection, got ${overRes.status}`);
      assert.strictEqual(googleDriveStorage.getPendingUploadSession(sessImg.sessionId), null, 'Oversized session removed');
    });

    console.log('\n--- 4. 96 MB Synthetic Video Streaming Peak-Memory Test ---');

    await test('4.1 Streaming 96 MiB MP4 through Express -> Resumable Transport keeps heap delta bounded (<45 MiB) with exact SHA-256', async () => {
      const totalSize = 96 * 1024 * 1024; // 96 MiB (~100.66 MB, valid MP4 under 100 MiB / 104,857,600 B limit)
      const sessRes = await fetch(`${baseUrl}/upload-session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tokens.mediaHead}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fileName: 'large-96mb-synthetic.mp4',
          fileSize: totalSize,
          mimeType: 'video/mp4',
          fileType: 'video',
          title: 'Large 96 MiB Video',
        }),
      });
      assert.strictEqual(sessRes.status, 200);
      const sess = await sessRes.json();

      const headerChunk = makeSyntheticMp4(4 * 1024 * 1024, 0x6b);
      const bodyChunk = Buffer.alloc(4 * 1024 * 1024, 0x6b);
      const clientSha = crypto.createHash('sha256');

      if (global.gc) global.gc();
      const baseMem = process.memoryUsage();
      const baseHeap = baseMem.heapUsed;
      const baseRss = baseMem.rss;
      let peakHeap = baseHeap;
      let peakRss = baseRss;

      let offset = 0;
      let finalResponse = null;
      while (offset < totalSize) {
        const len = Math.min(4 * 1024 * 1024, totalSize - offset);
        const slice = offset === 0 ? headerChunk.subarray(0, len) : bodyChunk.subarray(0, len);
        clientSha.update(slice);

        const putRes = await fetch(sess.uploadUrl, {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${tokens.mediaHead}`,
            'Content-Type': 'video/mp4',
            'Content-Range': `bytes ${offset}-${offset + len - 1}/${totalSize}`,
          },
          body: slice,
        });
        assert.strictEqual(putRes.status, 200);
        const j = await putRes.json();
        const currentMem = process.memoryUsage();
        if (currentMem.heapUsed > peakHeap) peakHeap = currentMem.heapUsed;
        if (currentMem.rss > peakRss) peakRss = currentMem.rss;
        if (!j.partial) finalResponse = j;
        offset += len;
      }

      const expectedSha = clientSha.digest('hex');
      const heapDeltaBytes = peakHeap - baseHeap;
      const rssDeltaBytes = peakRss - baseRss;
      const heapDeltaMB = (heapDeltaBytes / (1024 * 1024)).toFixed(2);
      const rssDeltaMB = (rssDeltaBytes / (1024 * 1024)).toFixed(2);
      const peakRssMB = (peakRss / (1024 * 1024)).toFixed(2);
      console.log(`        [MEM] 96 MiB streaming peak heap delta: ${heapDeltaMB} MiB, rss delta: ${rssDeltaMB} MiB (peak RSS: ${peakRssMB} MiB, limit < 45 MiB)`);

      assert(finalResponse && finalResponse.driveFileId, '96 MiB upload completed');
      const driveRec = mockResumableStore.files.get(finalResponse.driveFileId);
      assert.strictEqual(driveRec.size, totalSize);
      assert.strictEqual(driveRec.sha256, expectedSha, '96 MiB streamed SHA-256 matches');
      assert(heapDeltaBytes < 45 * 1024 * 1024, `Peak heap delta too high: ${heapDeltaMB} MiB`);
    });

    console.log('\n--- 5. R2 Regression & Provider Coexistence ---');

    await test('5.1 Switching MEDIA_STORAGE_PROVIDER to r2 preserves R2 presigned uploads while serving existing Drive assets', async () => {
      // Locate an existing uploaded Google Drive asset created in 2.1
      const driveAsset = Array.from(dbMocks.media.values()).find((m) => m.storageProvider === 'google_drive');
      assert(driveAsset, 'Existing Google Drive asset present in DB');

      const prevEnv = {
        MEDIA_STORAGE_PROVIDER: process.env.MEDIA_STORAGE_PROVIDER,
        R2_ACCOUNT_ID: process.env.R2_ACCOUNT_ID,
        R2_BUCKET_NAME: process.env.R2_BUCKET_NAME,
        R2_ACCESS_KEY_ID: process.env.R2_ACCESS_KEY_ID,
        R2_SECRET_ACCESS_KEY: process.env.R2_SECRET_ACCESS_KEY,
      };
      process.env.MEDIA_STORAGE_PROVIDER = 'r2';
      process.env.R2_ACCOUNT_ID = 'mockr2accountid1234567890';
      process.env.R2_BUCKET_NAME = 'mock-r2-bucket';
      process.env.R2_ACCESS_KEY_ID = 'mock-r2-key';
      process.env.R2_SECRET_ACCESS_KEY = 'mock-r2-secret';

      try {
        // Upload session under R2 uses R2 provider (no direct Google Drive resumable properties)
        const r2SessRes = await fetch(`${baseUrl}/upload-session`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${tokens.mediaMember}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            fileName: 'r2-coexistence.jpg',
            fileSize: 2048,
            mimeType: 'image/jpeg',
            fileType: 'image',
            title: 'R2 Coexistence',
          }),
        });
        assert.strictEqual(r2SessRes.status, 200);
        const r2Sess = await r2SessRes.json();
        assert.strictEqual(r2Sess.provider, 'r2');
        assert(!String(r2Sess.uploadUrl).includes('/api/media/google-drive/upload/'), 'R2 uses S3 presigned URL');

        // Existing Google Drive asset view route STILL streams via Drive for owning department even while active upload provider is R2!
        const viewRes = await fetch(`${baseUrl}/${driveAsset._id.toString()}/view`, {
          headers: { Authorization: `Bearer ${tokens.mediaMember}` },
        });
        assert.strictEqual(viewRes.status, 200);
        assert.strictEqual(viewRes.headers.get('content-type'), 'video/mp4');
      } finally {
        for (const [k, v] of Object.entries(prevEnv)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }
    });
  } finally {
    server.close();
    restoreModelMocks();
    googleDriveOAuth.resetOAuthFactories();
    googleDriveStorage.resetDriveClientFactory();
    googleDriveStorage.resetResumableTransport();
    googleDriveOAuth.clearPendingOAuthStates();
    googleDriveStorage.clearPendingUploadSessions();
    GoogleDriveCredential.clearMemoryDriveCredential();
  }

  console.log('\n----------------------------------------------------------------');
  console.log(`Phase 10P-GD.6 Assertions: ${passed} Passed, ${failed} Failed`);
  console.log('================================================================\n');

  if (failed > 0) process.exit(1);
}

if (require.main === module) {
  runTests().catch((err) => {
    console.error('Fatal test suite error:', err);
    process.exit(1);
  });
}

module.exports = runTests;
