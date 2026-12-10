/**
 * Private letters: a department leader writes to one member of their own team.
 * Only the sender, that member and the Super Admin (oversight, audited) can read a letter.
 */
const express = require('express');
const { User, AuditLog } = require('../models');
const Letter = require('../models/Letter');
const { protect } = require('../middleware/auth');
const { normalizeDesignation, normalizeDesignationForRole } = require('../constants/roles');

/** HR leadership writes letters to any member of the organisation. */
function isOrgWideWriter(user) {
  return user.role === 'super_admin' ||
    (user.role === 'hr' && ['hr_head', 'hr_director', 'hr_coordination_incharge'].includes(normalizeDesignationForRole('hr', user.designation) || ''));
}
const { sendNotification } = require('../services/notification.service');

const router = express.Router();

const LEADER_DESIGNATIONS = [
  'head',
  'head_of_punjab',
  'head_of_sindh',
  'director',
  'director_graphics',
  'assistant_director',
  'coordination_incharge',
  'hr_head',
  'hr_director',
  'hr_coordination_incharge',
];

const ROLE_DEPARTMENT = {
  dept_literature: 'Literature',
  dept_media: 'Media',
  dept_content: 'Content Creation',
  dept_oam: 'Outreach and Marketing',
  dept_marketing: 'Outreach and Marketing',
  dept_outreach: 'Outreach and Marketing',
  dept_welfare: 'Welfare',
  hr: 'HR',
};

/** Where the recipient reads letters in their own portal. */
function lettersLinkFor(u) {
  if (u.role === 'hr') return '/portal/hr?tab=letters';
  if (u.role === 'dept_media') return '/portal/media?tab=letters';
  if (String(u.role || '').startsWith('dept_')) return '/portal/department?tab=letters';
  return '/portal/member?tab=letters';
}

const uid = (u) => (u?._id || u?.id)?.toString();

/** Departments the user leads (primary assignment or any membership). */
function ledDepartments(user) {
  const out = new Set();
  const role = user.activeRole || user.role;
  const primaryDept = user.department || ROLE_DEPARTMENT[role];
  if (primaryDept && LEADER_DESIGNATIONS.includes(normalizeDesignation(user.designation) || '')) out.add(primaryDept);
  for (const m of user.memberships || []) {
    if (m.department && LEADER_DESIGNATIONS.includes(normalizeDesignation(m.designation) || '')) out.add(m.department);
  }
  return [...out];
}

function canWrite(user) {
  return isOrgWideWriter(user) || ledDepartments(user).length > 0;
}

async function loadSender(req) {
  // Use the stored record so designation/memberships cannot be spoofed via the token context.
  const fresh = await User.findById(req.user.id || req.user._id).lean().catch(() => null);
  return fresh || req.user;
}

/** GET /api/letters/recipients — members the caller may write to. */
router.get('/recipients', protect, async (req, res) => {
  try {
    const me = await loadSender(req);
    if (!canWrite(me)) return res.status(403).json({ success: false, error: 'Only department leaders can write letters.' });
    const depts = isOrgWideWriter(me) ? null : ledDepartments(me);
    const filter = { status: 'active', _id: { $ne: me._id } };
    if (depts) filter.$or = [{ department: { $in: depts } }, { 'memberships.department': { $in: depts } }];
    const users = await User.find(filter).select('_id name email department designation role memberships').sort({ name: 1 }).lean();
    return res.json({
      success: true,
      departments: depts,
      recipients: users.map((u) => ({
        id: uid(u),
        name: u.name,
        email: u.email,
        department: depts ? depts.find((d) => u.department === d || (u.memberships || []).some((m) => m.department === d)) : u.department,
        designation: u.designation,
      })),
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: 'Could not load team members.' });
  }
});

/** POST /api/letters — send a private letter to one member. */
router.post('/', protect, async (req, res) => {
  try {
    const me = await loadSender(req);
    if (!canWrite(me)) return res.status(403).json({ success: false, error: 'Only department leaders can write letters.' });

    const { toId, subject, body } = req.body || {};
    const cleanSubject = String(subject || '').trim();
    const cleanBody = String(body || '').trim();
    if (!toId || !cleanSubject || !cleanBody) {
      return res.status(400).json({ success: false, error: 'Choose a member and write a subject and a letter.' });
    }
    if (cleanSubject.length > 200 || cleanBody.length > 10000) {
      return res.status(400).json({ success: false, error: 'The letter is too long.' });
    }
    if (String(toId) === uid(me)) return res.status(400).json({ success: false, error: 'You cannot write a letter to yourself.' });

    const recipient = await User.findById(toId).lean().catch(() => null);
    if (!recipient || recipient.status !== 'active') {
      return res.status(404).json({ success: false, error: 'That member was not found or is not active.' });
    }

    let department = recipient.department || 'Organization';
    if (!isOrgWideWriter(me)) {
      const mine = ledDepartments(me);
      const shared = mine.find(
        (d) => recipient.department === d || (recipient.memberships || []).some((m) => m.department === d)
      );
      if (!shared) {
        return res.status(403).json({ success: false, error: 'You can only write to members of the team you lead.' });
      }
      department = shared;
    }

    const letter = await Letter.create({
      fromId: uid(me),
      fromName: me.name,
      fromRole: me.role,
      fromDesignation: me.designation || null,
      department,
      toId: uid(recipient),
      toName: recipient.name,
      subject: cleanSubject,
      body: cleanBody,
    });

    await sendNotification({
      userId: uid(recipient),
      title: `New letter from ${me.name}`,
      message: cleanSubject,
      type: 'info',
      category: 'general',
      link: lettersLinkFor(recipient),
    }).catch(() => null);

    // Audit without the letter's content (it is private).
    await AuditLog.create({
      actorId: uid(me),
      actorName: me.name,
      actorRole: me.role,
      action: 'PRIVATE_LETTER_SENT',
      module: 'LETTERS',
      targetId: uid(letter),
      targetModel: 'Letter',
      description: `${me.name} sent a private letter to ${recipient.name} (${department}).`,
    }).catch(() => null);

    return res.status(201).json({ success: true, message: `Letter sent to ${recipient.name}.`, letter });
  } catch (err) {
    return res.status(500).json({ success: false, error: 'Could not send the letter.' });
  }
});

/** GET /api/letters/inbox — letters addressed to the caller. */
router.get('/inbox', protect, async (req, res) => {
  try {
    const me = uid(req.user);
    const letters = await Letter.find({ toId: me }).sort({ createdAt: -1 }).limit(200).lean();
    return res.json({ success: true, unread: letters.filter((l) => !l.readAt).length, letters });
  } catch {
    return res.status(500).json({ success: false, error: 'Could not load your letters.' });
  }
});

/** GET /api/letters/sent — letters the caller wrote. */
router.get('/sent', protect, async (req, res) => {
  try {
    const letters = await Letter.find({ fromId: uid(req.user) }).sort({ createdAt: -1 }).limit(200).lean();
    return res.json({ success: true, letters });
  } catch {
    return res.status(500).json({ success: false, error: 'Could not load sent letters.' });
  }
});

/** GET /api/letters/all — Super Admin oversight: every department's letters (optional ?department=). */
router.get('/all', protect, async (req, res) => {
  try {
    if (req.user.role !== 'super_admin') return res.status(403).json({ success: false, error: 'Only the Super Admin can view all letters.' });
    const filter = {};
    if (req.query.department) filter.department = String(req.query.department);
    const [letters, byDept] = await Promise.all([
      Letter.find(filter).select('-body').sort({ createdAt: -1 }).limit(500).lean(),
      Letter.aggregate([{ $group: { _id: '$department', count: { $sum: 1 } } }]),
    ]);
    return res.json({
      success: true,
      letters,
      departments: byDept.map((d) => ({ department: d._id, count: d.count })).sort((x, y) => String(x.department).localeCompare(String(y.department))),
    });
  } catch {
    return res.status(500).json({ success: false, error: 'Could not load letters.' });
  }
});

/** GET /api/letters/:id — the sender, the recipient, or the Super Admin. */
router.get('/:id', protect, async (req, res) => {
  try {
    const letter = await Letter.findById(req.params.id).lean().catch(() => null);
    const me = uid(req.user);
    const isParty = letter && (String(letter.toId) === me || String(letter.fromId) === me);
    const isAdmin = req.user.role === 'super_admin';
    if (!letter || (!isParty && !isAdmin)) {
      return res.status(404).json({ success: false, error: 'Letter not found.' });
    }
    if (!isParty && isAdmin) {
      await AuditLog.create({
        actorId: me,
        actorName: req.user.name,
        actorRole: req.user.role,
        action: 'PRIVATE_LETTER_VIEWED_BY_ADMIN',
        module: 'LETTERS',
        targetId: String(letter._id),
        targetModel: 'Letter',
        description: `Super Admin opened the letter from ${letter.fromName} to ${letter.toName} (${letter.department}).`,
      }).catch(() => null);
    }
    return res.json({ success: true, letter });
  } catch {
    return res.status(500).json({ success: false, error: 'Could not open the letter.' });
  }
});

/** PATCH /api/letters/:id/read — recipient marks it as read. */
router.patch('/:id/read', protect, async (req, res) => {
  try {
    const letter = await Letter.findById(req.params.id).catch(() => null);
    if (!letter || String(letter.toId) !== uid(req.user)) {
      return res.status(404).json({ success: false, error: 'Letter not found.' });
    }
    if (!letter.readAt) {
      letter.readAt = new Date();
      await letter.save();
    }
    return res.json({ success: true, letter });
  } catch {
    return res.status(500).json({ success: false, error: 'Could not update the letter.' });
  }
});

module.exports = router;
