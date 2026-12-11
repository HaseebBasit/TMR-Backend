/**
 * Phase 10Q — Department-Scoped Media Access & Sharing Authorization Service
 *
 * Enforces strict backend RBAC for MediaAsset listing, preview, download,
 * department sharing/revocation, and target department validation.
 */

const mongoose = require('mongoose');
const { Department } = require('../models');
const {
  DEPT_ROLE_MAP,
  normalizeDesignation,
  normalizeDesignationForRole,
  isDepartmentMatch,
} = require('../constants/roles');

/** The HR Coordination In-charge has org-wide Media Bank access and can share to any department. */
function isCoordinationIncharge(user) {
  return Boolean(user) && user.role === 'hr' && normalizeDesignationForRole('hr', user.designation) === 'hr_coordination_incharge';
}

const CANONICAL_DEPARTMENTS = Object.freeze([
  { name: 'Media', code: 'MED' },
  { name: 'Literature', code: 'LIT' },
  { name: 'Content Creation', code: 'CON' },
  { name: 'Outreach and Marketing', code: 'OAM' },
  { name: 'Marketing', code: 'MKT' },
  { name: 'Outreach', code: 'OUT' },
  { name: 'Welfare', code: 'WEL' },
  { name: 'HR', code: 'HR' },
  { name: 'Finance', code: 'FIN' },
  { name: 'Administration', code: 'ADM' },
]);

const GALLERY_CATEGORY_LABELS = Object.freeze({
  food: 'Food Drives',
  orphanage: 'Orphanage Visits',
  events: 'Events',
  others: 'Others',
});

/**
 * Resolves all canonical department names/codes associated with a portal user.
 */
function resolveUserDepartments(user) {
  if (!user) return [];
  const deptSet = new Set();

  const addNameAndAliases = (raw) => {
    if (!raw || typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (!trimmed) return;
    const match = CANONICAL_DEPARTMENTS.find(
      (d) =>
        d.name.toLowerCase() === trimmed.toLowerCase() ||
        d.code.toLowerCase() === trimmed.toLowerCase()
    );
    if (match) {
      deptSet.add(match.name);
    } else {
      deptSet.add(trimmed);
    }
  };

  addNameAndAliases(user.activeDepartment);
  addNameAndAliases(user.activeDepartmentCode);
  addNameAndAliases(user.department);
  addNameAndAliases(user.departmentCode);

  const effRole = user.activeRole || user.role;
  if (effRole && DEPT_ROLE_MAP[effRole]) {
    addNameAndAliases(DEPT_ROLE_MAP[effRole].name);
  }
  if (effRole === 'hr') addNameAndAliases('HR');
  if (effRole === 'finance') addNameAndAliases('Finance');

  if (Array.isArray(user.memberships)) {
    for (const m of user.memberships) {
      addNameAndAliases(m?.department);
      addNameAndAliases(m?.departmentCode);
    }
  }

  return Array.from(deptSet);
}

/**
 * Resolves the owning department name to stamp when a user uploads a MediaAsset.
 */
function resolveUploaderDepartment(user, requestedDept) {
  if (user && (user.role === 'super_admin' || user.role === 'developer') && requestedDept) {
    return requestedDept;
  }
  const active = user?.activeDepartment;
  if (active && typeof active === 'string' && active.trim()) {
    return active.trim();
  }
  if (user?.department && typeof user.department === 'string' && user.department.trim()) {
    return user.department.trim();
  }
  if (user?.role && DEPT_ROLE_MAP[user.role]) {
    return DEPT_ROLE_MAP[user.role].name;
  }
  return 'Media';
}

/**
 * Validates and resolves a target department identifier (ObjectId, code, or name)
 * against MongoDB Department records when connected, or canonical department list in offline/test mode.
 */
async function resolveValidDepartment(targetInput) {
  if (!targetInput || typeof targetInput !== 'string') {
    return null;
  }
  const trimmed = targetInput.trim();
  if (!trimmed) return null;

  if (mongoose.connection.readyState === 1) {
    let deptDoc = null;
    if (mongoose.Types.ObjectId.isValid(trimmed)) {
      deptDoc = await Department.findOne({ _id: trimmed, status: 'active' }).lean().catch(() => null);
    }
    if (!deptDoc) {
      const escaped = trimmed.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      deptDoc = await Department.findOne({
        status: 'active',
        $or: [
          { name: new RegExp(`^${escaped}$`, 'i') },
          { code: trimmed.toUpperCase() },
        ],
      })
        .lean()
        .catch(() => null);
    }
    if (deptDoc) {
      return { name: deptDoc.name, code: deptDoc.code, id: deptDoc._id.toString() };
    }
  }

  // Fallback / canonical validation (for HR, Finance, test mocks, and known operational depts)
  const canonical = CANONICAL_DEPARTMENTS.find(
    (d) =>
      d.name.toLowerCase() === trimmed.toLowerCase() ||
      d.code.toLowerCase() === trimmed.toLowerCase()
  );
  if (canonical && mongoose.connection.readyState !== 1) {
    return { name: canonical.name, code: canonical.code, id: null };
  }
  if (canonical && !mongoose.Types.ObjectId.isValid(trimmed) && ['HR', 'Finance', 'Administration'].includes(canonical.name)) {
    return { name: canonical.name, code: canonical.code, id: null };
  }

  return null;
}

/**
 * Lists valid active departments available for sharing.
 */
async function listShareableDepartments() {
  if (mongoose.connection.readyState === 1) {
    const dbDepts = await Department.find({ status: 'active' }).select('name code').sort({ name: 1 }).lean().catch(() => []);
    if (dbDepts.length > 0) {
      const map = new Map();
      dbDepts.forEach((d) => map.set(d.name.toLowerCase(), { id: d._id.toString(), name: d.name, code: d.code }));
      ['HR', 'Finance'].forEach((extra) => {
        if (!map.has(extra.toLowerCase())) {
          map.set(extra.toLowerCase(), { id: null, name: extra, code: extra === 'HR' ? 'HR' : 'FIN' });
        }
      });
      return Array.from(map.values());
    }
  }
  return CANONICAL_DEPARTMENTS.map((d) => ({ id: null, name: d.name, code: d.code }));
}

function isMediaHeadOrAdmin(user) {
  if (!user) return false;
  return (
    user.role === 'super_admin' ||
    user.role === 'developer' ||
    (user.role === 'dept_media' && normalizeDesignation(user.designation) === 'head')
  );
}

/**
 * Determines whether a user can manage sharing for a specific MediaAsset.
 */
function canShareMediaAsset(user, media) {
  if (!user || !media || media.archived) return false;
  if (user.role === 'super_admin' || user.role === 'developer') return true;
  if (isCoordinationIncharge(user)) return true;
  if (isMediaHeadOrAdmin(user)) return true;

  const ownerDept = media.department || 'Media';
  const desig = normalizeDesignation(user.activeDesignation || user.designation);
  const inOwnerDept = isDepartmentMatch(user, ownerDept);

  if (inOwnerDept && ['head', 'head_of_punjab', 'head_of_sindh', 'director', 'director_graphics'].includes(desig || '')) {
    return true;
  }

  const userId = (user.id || user._id)?.toString();
  const uploaderId = media.uploadedBy?.toString();
  if (userId && uploaderId && userId === uploaderId && inOwnerDept) {
    return true;
  }

  return false;
}

/**
 * Enforces strict department-scoped access control for viewing/downloading a MediaAsset.
 */
function canAccessMediaAsset(user, media) {
  if (!user || !media || media.archived) return false;
  if (user.role === 'super_admin' || user.role === 'developer') return true;
  if (isCoordinationIncharge(user)) return true;

  const userId = (user.id || user._id)?.toString();
  const uploaderId = media.uploadedBy?.toString();
  if (userId && uploaderId && userId === uploaderId) {
    return true;
  }

  const ownerDept = media.department || 'Media';
  const userDepts = resolveUserDepartments(user);
  const userDeptLowers = new Set(userDepts.map((d) => d.toLowerCase()));

  if (userDeptLowers.has(ownerDept.toLowerCase()) || isDepartmentMatch(user, ownerDept)) {
    return true;
  }

  // Explicit department-to-department share check (never permits restricted assets across depts)
  if (media.visibility !== 'restricted' && Array.isArray(media.sharedWithDepartments)) {
    const sharedMatch = media.sharedWithDepartments.some(
      (sharedDept) => typeof sharedDept === 'string' && userDeptLowers.has(sharedDept.trim().toLowerCase())
    );
    if (sharedMatch) return true;
  }

  // Publicly website-published non-restricted images are viewable across portal
  if (media.publishedToWebsite === true && media.approvalStatus === 'approved' && media.visibility === 'public') {
    return true;
  }

  return false;
}

/**
 * Builds a MongoDB query filter scoping GET /api/media strictly to authorized assets.
 */
function buildScopedMediaQuery(user, baseQuery = {}) {
  if (!user || user.role === 'super_admin' || user.role === 'developer' || isCoordinationIncharge(user)) {
    return baseQuery;
  }

  const userId = user.id || user._id;
  const userDepts = resolveUserDepartments(user);
  const caseInsensitiveDepts = userDepts.map(
    (d) => new RegExp(`^${d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i')
  );

  const accessOr = [
    { uploadedBy: userId },
    {
      publishedToWebsite: true,
      approvalStatus: 'approved',
      visibility: 'public',
    },
  ];

  if (caseInsensitiveDepts.length > 0) {
    accessOr.push({ department: { $in: caseInsensitiveDepts } });
    accessOr.push({
      sharedWithDepartments: { $in: caseInsensitiveDepts },
      visibility: { $ne: 'restricted' },
    });
  }

  if (Array.isArray(baseQuery.$and)) {
    return { ...baseQuery, $and: [...baseQuery.$and, { $or: accessOr }] };
  }
  return { ...baseQuery, $and: [{ $or: accessOr }] };
}

function normalizeGalleryCategory(raw) {
  if (!raw || typeof raw !== 'string') return 'others';
  const lower = raw.trim().toLowerCase();
  if (lower === 'food' || lower.includes('food')) return 'food';
  if (lower === 'orphanage' || lower.includes('orphan')) return 'orphanage';
  if (lower === 'events' || lower === 'event' || lower.includes('event') || lower.includes('mushaira') || lower.includes('youth')) {
    return 'events';
  }
  return 'others';
}

module.exports = {
  CANONICAL_DEPARTMENTS,
  GALLERY_CATEGORY_LABELS,
  resolveUserDepartments,
  resolveUploaderDepartment,
  resolveValidDepartment,
  listShareableDepartments,
  isMediaHeadOrAdmin,
  isCoordinationIncharge,
  canShareMediaAsset,
  canAccessMediaAsset,
  buildScopedMediaQuery,
  normalizeGalleryCategory,
};
