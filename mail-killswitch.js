import { db, admin } from 'hatchable';

export const access = 'admin';
export const methods = ['GET', 'POST'];

function clean(value, max = 250) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

export default async function (req, res) {
  const allowed = await admin.require(req, res);
  if (!allowed) return;

  if (req.method === 'GET') {
    const result = await db.query(
      'SELECT id, created_at, actor, action, provider, criteria, provider_connected, matched_count, outcome, details FROM phishlens_mail_response_audit ORDER BY created_at DESC LIMIT 30'
    );
    return res.json({
      provider: 'google_workspace',
      connection_status: 'not_connected',
      execution_enabled: false,
      mode: 'read_only_dry_run',
      audit_events: result.rows
    });
  }

  const body = req.body && typeof req.body === 'object' ? req.body : {};
  if (body.mode !== 'dry_run') {
    return res.status(400).json({ error: 'Only read-only dry-run previews are enabled. Live quarantine actions are disabled.' });
  }

  const criteria = {
    sender: clean(body.sender, 254),
    subject: clean(body.subject, 250),
    message_id: clean(body.message_id, 500),
    after: clean(body.after, 30),
    before: clean(body.before, 30)
  };
  if (!Object.values(criteria).some(Boolean)) {
    return res.status(400).json({ error: 'Enter at least one search criterion to create a dry-run preview.' });
  }
  if (criteria.sender && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(criteria.sender)) {
    return res.status(400).json({ error: 'Sender must be a valid email address.' });
  }
  for (const field of ['after', 'before']) {
    if (criteria[field] && !/^\d{4}-\d{2}-\d{2}$/.test(criteria[field])) {
      return res.status(400).json({ error: 'Dates must use YYYY-MM-DD format.' });
    }
  }
  if (criteria.after && criteria.before && criteria.after > criteria.before) {
    return res.status(400).json({ error: 'The start date must be on or before the end date.' });
  }

  const actor = clean(req.member?.email || req.member?.id || req.user?.email || req.user?.id, 254) || 'authenticated-admin';
  const outcome = 'blocked_no_provider_connection';
  const details = 'Read-only preview criteria recorded. Google Workspace is not connected, so no mailbox search was performed. Match count is unknown. No messages were changed. Live quarantine is disabled.';
  const inserted = await db.query(
    'INSERT INTO phishlens_mail_response_audit (actor, action, provider, criteria, provider_connected, matched_count, outcome, details) VALUES ($1, $2, $3, $4::jsonb, FALSE, NULL, $5, $6) RETURNING id, created_at, actor, action, provider, criteria, provider_connected, matched_count, outcome, details',
    [actor, 'dry_run_preview', 'google_workspace', JSON.stringify(criteria), outcome, details]
  );
  return res.status(201).json({
    preview: {
      status: 'not_executed',
      provider: 'Google Workspace / Gmail',
      connection_status: 'not_connected',
      criteria,
      matched_count: null,
      match_count_label: 'Unknown — Google Workspace is not connected',
      planned_action: 'Quarantine matching messages using an authorized Google Workspace admin workflow, if supported by the organization edition and permissions',
      changes_made: false,
      execution_enabled: false,
      message: details
    },
    audit_event: inserted.rows[0]
  });
}