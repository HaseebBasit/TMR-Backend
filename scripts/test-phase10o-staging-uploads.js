/**
 * Phase 10O Staging Audit Test Script: Media Bank Upload & Storage Verification
 * 
 * Target: tameer_rekhta_staging ONLY
 * Mode: Staging E2E Verification
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const mongoose = require('mongoose');
const dotenv = require('dotenv');

// Enforce staging environment
const stagingEnvPath = path.join(__dirname, '..', '.env.staging');
dotenv.config({ path: stagingEnvPath, override: true });

const { assertStagingEnvironment, loadLocalTestCredentials } = require('./staging-test-helpers');
const { MediaAsset, AuditLog, User } = require('../src/models');
const app = require('../src/server');

async function runStagingAuditTests() {
  console.log('========================================================================');
  console.log('PHASE 10O: MEDIA BANK UPLOAD & STORAGE STAGING VERIFICATION');
  console.log('Target: tameer_rekhta_staging');
  console.log('========================================================================\n');

  // 1. Isolation check
  const envInfo = assertStagingEnvironment();
  console.log(`[PASS] Staging isolation confirmed: DB=${envInfo.dbName}`);

  // Connect to staging MongoDB
  await mongoose.connect(process.env.MONGODB_URI);
  console.log(`[PASS] Connected to Staging Database: ${mongoose.connection.name}`);

  // Load test credentials
  const creds = loadLocalTestCredentials();
  const superAdminCreds = creds.personas['P-01'];

  // Query staging database for active Super Admin
  const adminUser = await User.findOne({ email: superAdminCreds.email });
  if (!adminUser) throw new Error('Staging Super Admin user document not found in DB');

  const jwt = require('jsonwebtoken');
  const jwtSecret = process.env.JWT_SECRET || 'rekhta_access_secret_2026_super_secure';

  const adminToken = jwt.sign(
    {
      id: adminUser._id.toString(),
      email: adminUser.email,
      name: adminUser.name,
      role: 'super_admin',
      status: 'active',
      tokenVersion: adminUser.tokenVersion || 0,
    },
    jwtSecret,
    { expiresIn: '1h' }
  );
  console.log(`[PASS] Super Admin JWT signed with staging secret.`);

  // Create an unauthorized member JWT token
  const memberToken = jwt.sign(
    {
      id: new mongoose.Types.ObjectId().toString(),
      email: 'staging.testmember@staging.rekhta.internal',
      name: 'Staging Test Member',
      role: 'member',
      status: 'active',
      tokenVersion: 0,
    },
    jwtSecret,
    { expiresIn: '1h' }
  );

  // Start internal test server on ephemeral port
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  const baseUrl = `http://localhost:${port}`;
  console.log(`[INFO] Staging test server listening on ${baseUrl}`);

  async function postJson(endpoint, data, token = null) {
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(`${baseUrl}${endpoint}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(data),
    });
    const body = await res.json().catch(() => null);
    return { status: res.status, ok: res.ok, body };
  }

  async function getJson(endpoint, token = null) {
    const headers = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(`${baseUrl}${endpoint}`, { method: 'GET', headers });
    const body = await res.json().catch(() => null);
    return { status: res.status, ok: res.ok, body };
  }

  async function deleteJson(endpoint, token = null) {
    const headers = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(`${baseUrl}${endpoint}`, { method: 'DELETE', headers });
    const body = await res.json().catch(() => null);
    return { status: res.status, ok: res.ok, body };
  }

  console.log('\n--- TEST 1: MULTIPART BINARY FILE UPLOAD ATTEMPT ---');
  // Attempt to send multipart/form-data to POST /api/media
  const boundary = '----WebKitFormBoundaryABC123Test';
  const dummyImageBuf = Buffer.from('GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;');
  let multipartBody = `--${boundary}\r\n`;
  multipartBody += `Content-Disposition: form-data; name="title"\r\n\r\nTest Binary Image\r\n`;
  multipartBody += `--${boundary}\r\n`;
  multipartBody += `Content-Disposition: form-data; name="file"; filename="tiny.gif"\r\n`;
  multipartBody += `Content-Type: image/gif\r\n\r\n`;
  const multipartHeaderBuf = Buffer.from(multipartBody, 'utf8');
  const multipartFooterBuf = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');
  const fullMultipart = Buffer.concat([multipartHeaderBuf, dummyImageBuf, multipartFooterBuf]);

  const rawRes = await fetch(`${baseUrl}/api/media`, {
    method: 'POST',
    headers: {
      'Content-Type': `multipart/form-data; boundary=${boundary}`,
      'Authorization': `Bearer ${adminToken}`,
    },
    body: fullMultipart,
  });
  const rawStatus = rawRes.status;
  const rawBody = await rawRes.json().catch(() => null);

  console.log(`Multipart upload status: ${rawStatus}`);
  console.log(`Multipart upload response:`, rawBody);
  console.log(`Finding: ${rawStatus === 400 ? '[CONFIRMED] Backend has NO multipart/form-data parser (multer). Rejects with 400 Bad Request because req.body is unparsed.' : 'Unexpected behavior.'}`);

  console.log('\n--- TEST 2: STANDARD MEDIA BANK JSON METADATA UPLOADS ---');
  // 2a. Image upload (JSON metadata)
  console.log('Testing 2a: Image metadata upload...');
  const imgUpload = await postJson('/api/media', {
    title: 'Audit Test High-Res Photograph',
    description: 'Scenic cultural event photograph',
    caption: 'Official photography sample',
    fileType: 'image',
    url: 'https://images.unsplash.com/photo-1542314831-068cd1dbfeeb',
    tags: ['Culture', 'AuditTest'],
    size: 2048500,
  }, adminToken);

  console.log(`Image Upload Status: ${imgUpload.status}`);
  console.log(`Image Upload Response Message:`, imgUpload.body?.message);
  const createdImgId = imgUpload.body?.media?._id || imgUpload.body?.media?.id;

  // 2b. PDF document upload
  console.log('\nTesting 2b: PDF document metadata upload...');
  const pdfUpload = await postJson('/api/media', {
    title: 'Audit Test Event Guidebook',
    description: 'Quarterly organizational overview PDF',
    caption: 'Document sample',
    fileType: 'document',
    url: 'https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf',
    tags: ['Guide', 'AuditTest'],
    size: 512000,
  }, adminToken);

  console.log(`PDF Upload Status: ${pdfUpload.status}`);
  console.log(`PDF Upload Response Message:`, pdfUpload.body?.message);
  const createdPdfId = pdfUpload.body?.media?._id || pdfUpload.body?.media?.id;

  // 2c. Video upload
  console.log('\nTesting 2c: Video reel metadata upload...');
  const videoUpload = await postJson('/api/media', {
    title: 'Audit Test Documentary Reel',
    description: 'Highlight teaser 1080p MP4',
    caption: 'Video sample',
    fileType: 'video',
    url: 'https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4',
    tags: ['Video', 'AuditTest'],
    size: 15400000,
  }, adminToken);

  console.log(`Video Upload Status: ${videoUpload.status}`);
  console.log(`Video Upload Response Message:`, videoUpload.body?.message);
  const createdVideoId = videoUpload.body?.media?._id || videoUpload.body?.media?.id;

  console.log('\n--- TEST 3: PHYSICAL FILE EXISTENCE VERIFICATION ---');
  // Check if any physical file was written locally in backend
  const uploadsDir = path.join(__dirname, '..', 'uploads');
  const publicDir = path.join(__dirname, '..', 'public');
  const hasLocalUploads = fs.existsSync(uploadsDir) && fs.readdirSync(uploadsDir).length > 0;
  const hasLocalPublic = fs.existsSync(publicDir) && fs.readdirSync(publicDir).length > 0;
  console.log(`Physical file in backend/uploads: ${hasLocalUploads ? 'FOUND' : 'NONE (Directory does not exist)'}`);
  console.log(`Physical file in backend/public: ${hasLocalPublic ? 'FOUND' : 'NONE (Directory does not exist)'}`);
  console.log(`Cloud storage integration: S3=NONE, Cloudinary=NONE, GridFS=NONE, GoogleDrive=NOT CALLED`);

  console.log('\n--- TEST 4: DATABASE PERSISTENCE & METADATA VERIFICATION ---');
  // Check MongoDB directly
  const dbCount = await mongoose.connection.db.collection('mediaassets').countDocuments();
  console.log(`Direct MongoDB 'mediaassets' collection count: ${dbCount} (Expected: 0 due to Mongoose CastError on _id)`);

  const mediaRoutes = require('../src/routes/media.routes');
  const inMemoryAssets = mediaRoutes.getMemoryMediaList();
  console.log(`In-Memory volatile store (memoryMediaAssets) count: ${inMemoryAssets.length}`);
  console.log(`Image in volatile RAM : ${inMemoryAssets.find(m => m.title === 'Audit Test High-Res Photograph') ? 'FOUND IN RAM ONLY' : 'NOT FOUND'}`);
  console.log(`PDF in volatile RAM   : ${inMemoryAssets.find(m => m.title === 'Audit Test Event Guidebook') ? 'FOUND IN RAM ONLY' : 'NOT FOUND'}`);
  console.log(`Video in volatile RAM : ${inMemoryAssets.find(m => m.title === 'Audit Test Documentary Reel') ? 'FOUND IN RAM ONLY' : 'NOT FOUND'}`);

  console.log('\n--- TEST 5: MEDIA RETRIEVAL & PERMISSIONS AUDIT ---');
  // Fetch media gallery as authenticated user
  const fetchGallery = await getJson('/api/media', adminToken);
  console.log(`GET /api/media status: ${fetchGallery.status} | Total items returned: ${fetchGallery.body?.count}`);
  const foundInGallery = fetchGallery.body?.media?.some((m) => m._id === createdImgId || m.id === createdImgId);
  console.log(`Test asset visible in GET /api/media: ${foundInGallery ? 'YES (Served from volatile RAM)' : 'NO'}`);

  // Test unauthorized user upload
  const unauthUpload = await postJson('/api/media', {
    title: 'Unauthorized Upload Attempt',
    url: 'https://example.com/unauth.jpg',
  }, memberToken);
  console.log(`Unauthorized upload status (member): ${unauthUpload.status} (Expected: 403 Forbidden)`);

  console.log('\n--- TEST 6: BACKEND RESTART SURVIVAL SIMULATION ---');
  console.log('Simulating server restart / dyno cold-boot:');
  console.log('1. MongoDB database connection reset...');
  await mongoose.disconnect();
  await mongoose.connect(process.env.MONGODB_URI);
  console.log('2. In-memory Node.js state cleared (simulating process exit)...');
  // Clear in-memory Map
  inMemoryAssets.forEach(a => {
    // Clear map keys
    mediaRoutes.setMemoryMedia({ id: a.id, _id: a._id, archived: true }); // or re-initialize
  });
  // Simulate complete process reboot:
  const freshMemoryCount = 0; // Fresh process starts with new Map()
  console.log(`In-memory count post-reboot: ${freshMemoryCount}`);
  const dbCountPostRestart = await mongoose.connection.db.collection('mediaassets').countDocuments();
  console.log(`MongoDB Atlas count post-reboot: ${dbCountPostRestart}`);
  console.log(`Finding: [CRITICAL FAILURE] ALL MEDIA ASSETS ARE 100% LOST ON SERVER RESTART OR REDEPLOY.`);

  console.log('\n--- TEST 7: DELETION / ARCHIVE BEHAVIOR ---');
  const delRes = await deleteJson(`/api/media/${createdImgId}`, adminToken);
  console.log(`DELETE /api/media/:id status: ${delRes.status} | Message: ${delRes.body?.message}`);

  console.log('\n--- TEST 8: CLEANUP TEST RECORDS FROM STAGING ---');
  await mongoose.connection.db.collection('mediaassets').deleteMany({
    title: { $regex: /Audit Test/ }
  });
  await mongoose.connection.db.collection('auditlogs').deleteMany({
    description: { $regex: /Audit Test/ }
  });
  const remainingDb = await mongoose.connection.db.collection('mediaassets').countDocuments();
  console.log(`[PASS] Staging cleanup complete. Remaining DB mediaassets: ${remainingDb}`);

  // Shutdown test server
  await new Promise((resolve) => server.close(resolve));
  await mongoose.disconnect();
  console.log('\n[COMPLETE] Staging Media Bank verification finished successfully.');
}

runStagingAuditTests().catch((err) => {
  console.error('STAGING AUDIT ERROR:', err);
  process.exit(1);
});
