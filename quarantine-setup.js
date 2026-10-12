import { db, admin } from 'hatchable';

export const access = 'admin';
export const methods = ['GET', 'POST'];

const clean = (v, max = 250) => typeof v === 'string' ? v.trim().slice(0, max) : '';

export default async function (req, res) {
  const allowed = await admin.require(req, res);
  if (!allowed) return;
  if (req.method === 'GET') {
    const result = await db.query('SELECT id, updated_at, updated_by, provider, criteria, schedule_mode, automation_enabled, provider_connected, notes FROM phishlens_quarantine_setup ORDER BY updated_at DESC LIMIT 1');
    return res.json({ setup: result.rows[0] || null, provider_connected: false, automation_enabled: false, execution_enabled: false, message: 'Google Workspace is not connected. Configuration can be saved as a draft only; automation and quarantine execution are disabled.' });
  }
  const b = req.body && typeof req.body === 'object' ? req.body : {};
  const criteria = {
    sender: clean(b.sender, 254),
    subject_contains: clean(b.subject_contains, 250),
    message_id: clean(b.message_id, 500),
    lookback_days: Number.isInteger(Number(b.lookback_days)) ? Math.max(1, Math.min(30, Number(b.lookback_days))) : 7
  };
  if (!criteria.sender && !criteria.subject_contains && !criteria.message_id) return res.status(400).json({ error: 'Provide at least one sender, subject, or exact message ID criterion.' });
  if (criteria.sender && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(criteria.sender)) return res.status(400).json({ error: 'Sender must be a valid email address.' });
  const schedule = ['manual','hourly','daily'].includes(b.schedule_mode) ? b.schedule_mode : 'manual';
  const actor = clean(req.member?.email || req.member?.id || req.user?.email || req.user?.id, 254) || 'authenticated-admin';
  const notes = 'Saved as a disabled configuration draft. Provider is not connected; no mailbox searches or actions were performed. Automation remains disabled.';
  const result = await db.query(
    'INSERT INTO phishlens_quarantine_setup (updated_by, provider, criteria, schedule_mode, automation_enabled, provider_connected, notes) VALUES ($1, $2, $3::jsonb, $4, FALSE, FALSE, $5) RETURNING id, updated_at, updated_by, provider, criteria, schedule_mode, automation_enabled, provider_connected, notes',
    [actor, 'google_workspace', JSON.stringify(criteria), schedule, false, false, notes]
  );
  return res.status(201).json({ setup: result.rows[0], execution_enabled: false, message: notes });
}