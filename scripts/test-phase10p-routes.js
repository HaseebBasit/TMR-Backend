/**
 * Phase 10P Route Integration & Permission Boundary Test Runner
 * Ta'meer-e-Rekhta Management Portal
 */

const express = require('express');
const http = require('http');
const jwt = require('jsonwebtoken');
const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.resolve(__dirname, '../.env.staging') });

const mediaRoutes = require('../src/routes/media.routes');

const JWT_SECRET = process.env.JWT_SECRET || 'staging_jwt_secret_for_tests';

// Synthetic tokens for RBAC testing
const superAdminToken = jwt.sign(
  { id: '507f1f77bcf86cd799439011', role: 'super_admin', name: 'Super Admin Persona', status: 'active' },
  JWT_SECRET,
  { expiresIn: '1h' }
);

const mediaHeadToken = jwt.sign(
  {
    id: '507f1f77bcf86cd799439012',
    role: 'dept_media',
    designation: 'head',
    department: 'Media',
    name: 'Media Department Head',
    status: 'active',
  },
  JWT_SECRET,
  { expiresIn: '1h' }
);

const mediaMemberToken = jwt.sign(
  {
    id: '507f1f77bcf86cd799439013',
    role: 'dept_media',
    designation: 'member',
    department: 'Media',
    name: 'Media Photographer',
    status: 'active',
  },
  JWT_SECRET,
  { expiresIn: '1h' }
);

const unauthorizedToken = jwt.sign(
  {
    id: '507f1f77bcf86cd799439014',
    role: 'dept_welfare',
    designation: 'member',
    department: 'Welfare',
    name: 'Welfare Officer',
    status: 'active',
  },
  JWT_SECRET,
  { expiresIn: '1h' }
);

let passCount = 0;
let failCount = 0;
function routeAssert(cond, msg) {
  if (cond) {
    passCount++;
    console.log(`  [PASS] ${msg}`);
  } else {
    failCount++;
    console.error(`  [FAIL] ${msg}`);
  }
}

async function runRouteTests() {
  console.log('\n================================================================');
  console.log('   PHASE 10P: ROUTE RBAC & SECURITY INTEGRATION TESTS');
  console.log('================================================================');

  const app = express();
  app.use(express.json());
  app.use('/api/media', mediaRoutes);

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  const baseUrl = `http://localhost:${port}/api/media`;

  try {
    // 1. Unauthenticated GET /api/media -> 401
    const unauthRes = await fetch(`${baseUrl}`);
    routeAssert(unauthRes.status === 401, 'Unauthenticated GET /api/media rejected with 401 Unauthorized');

    // 2. Authenticated GET /api/media/storage-status -> 200
    const statusRes = await fetch(`${baseUrl}/storage-status`, {
      headers: { Authorization: `Bearer ${superAdminToken}` },
    });
    routeAssert(statusRes.status === 200, 'Authenticated GET /storage-status returns 200 OK');
    const statusJson = await statusRes.json();
    routeAssert(statusJson.storage !== undefined && statusJson.storage.configured === false, 'Storage status returns structured diagnostics');

    // 3. Unauthorized POST /api/media/upload-session (Welfare member) -> 403
    const forbiddenRes = await fetch(`${baseUrl}/upload-session`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${unauthorizedToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ fileName: 'banner.jpg', fileSize: 1024, mimeType: 'image/jpeg' }),
    });
    routeAssert(forbiddenRes.status === 403, 'Unauthorized persona (dept_welfare) rejected from upload-session with 403 Forbidden');

    // 4. Authorized Media Member POST /upload-session with missing R2 credentials -> 503
    const sessionRes = await fetch(`${baseUrl}/upload-session`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${mediaMemberToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ fileName: 'banner.jpg', fileSize: 1024 * 500, mimeType: 'image/jpeg', title: 'Banner' }),
    });
    routeAssert(sessionRes.status === 503, 'Media member upload-session without R2 credentials returns explicit 503 Service Unavailable');
    const sessionJson = await sessionRes.json();
    routeAssert(sessionJson.error.includes('Cloudflare R2 storage credentials are not configured'), 'Error message clearly explains missing Cloudflare R2 credentials');

    // 5. Validation failure: Oversized file -> 400
    const oversizedRes = await fetch(`${baseUrl}/upload-session`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${mediaMemberToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ fileName: 'clip.mp4', fileSize: 150 * 1024 * 1024, mimeType: 'video/mp4' }),
    });
    routeAssert(oversizedRes.status === 400, 'Oversized file (150MB) rejected with 400 Bad Request');

    // 6. Complete-upload missing storageKey -> 400
    const completeMissingKey = await fetch(`${baseUrl}/complete-upload`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${superAdminToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ title: 'Banner' }),
    });
    routeAssert(completeMissingKey.status === 400, 'Complete-upload missing storageKey rejected with 400 Bad Request');

    // 7. Publish route RBAC: Media Member (non-head) -> 403 Forbidden
    const unauthPublishRes = await fetch(`${baseUrl}/507f1f77bcf86cd799439099/publish`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${mediaMemberToken}` },
    });
    routeAssert(unauthPublishRes.status === 403, 'Regular Media member cannot publish gallery assets (403 Forbidden)');

    // 8. Delete route RBAC: Welfare member -> 403 Forbidden
    const unauthDeleteRes = await fetch(`${baseUrl}/507f1f77bcf86cd799439099`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${unauthorizedToken}` },
    });
    routeAssert(unauthDeleteRes.status === 403, 'Non-Media persona cannot delete gallery assets (403 Forbidden)');

  } finally {
    server.close();
  }

  console.log('----------------------------------------------------------------');
  console.log(`Route Assertions: ${passCount} Passed, ${failCount} Failed`);
  console.log('================================================================\n');

  if (failCount > 0) process.exit(1);
}

if (require.main === module) {
  runRouteTests().catch((err) => {
    console.error('Fatal route test error:', err);
    process.exit(1);
  });
}

module.exports = runRouteTests;
