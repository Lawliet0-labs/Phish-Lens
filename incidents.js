import { db, admin } from 'hatchable';

export const access = 'admin';
export const methods = ['GET', 'POST', 'PATCH'];

export default async function (req, res) {
  const allowed = await admin.require(req, res);
  if (!allowed) return;
  if (req.method === 'GET') {
    const result = await db.query('SELECT id, created_at, source_mode, risk_level, risk_score, summary, warning_signs, recommended_actions, official_email, status, analyst_notes FROM phishlens_incidents ORDER BY created_at DESC LIMIT 100');
    return res.json({ incidents: result.rows });
  }
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  if (req.method === 'POST') {
    const mode = ['text','image','pdf','url'].includes(body.source_mode) ? body.source_mode : 'text';
    const level = ['Low','Medium','High','Critical'].includes(body.risk_level) ? body.risk_level : '';
    const score = Number(body.risk_score);
    const summary = typeof body.summary === 'string' ? body.summary.slice(0, 3000) : '';
    const officialEmail = typeof body.official_email === 'string' ? body.official_email.slice(0, 254) : '';
    const hash = typeof body.content_sha256 === 'string' ? body.content_sha256.slice(0, 128) : '';
    if (!level || !Number.isInteger(score) || score < 0 || score > 10 || !summary || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(officialEmail) || !/^[a-f0-9]{64}$/i.test(hash)) return res.status(400).json({ error: 'Incident data is incomplete or invalid.' });
    const warnings = Array.isArray(body.warning_signs) ? body.warning_signs.filter(x => typeof x === 'string').slice(0, 12).map(x => x.slice(0, 500)) : [];
    const actions = Array.isArray(body.recommended_actions) ? body.recommended_actions.filter(x => typeof x === 'string').slice(0, 12).map(x => x.slice(0, 500)) : [];
    const result = await db.query('INSERT INTO phishlens_incidents (source_mode, risk_level, risk_score, summary, warning_signs, recommended_actions, official_email, content_sha256) VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8) RETURNING id, created_at, status', [mode, level, score, summary, JSON.stringify(warnings), JSON.stringify(actions), officialEmail, hash]);
    return res.status(201).json({ incident: result.rows[0] });
  }
  if (req.method === 'PATCH') {
    const id = typeof body.id === 'string' ? body.id : '';
    const status = ['New','Under Review','Reported','Resolved'].includes(body.status) ? body.status : '';
    const notes = typeof body.analyst_notes === 'string' ? body.analyst_notes.slice(0, 4000) : '';
    if (!/^[0-9a-f-]{36}$/i.test(id) || !status) return res.status(400).json({ error: 'A valid incident ID and status are required.' });
    const result = await db.query('UPDATE phishlens_incidents SET status=$1, analyst_notes=$2 WHERE id=$3 RETURNING id, status', [status, notes, id]);
    if (!result.rows.length) return res.status(404).json({ error: 'Incident not found.' });
    return res.json({ incident: result.rows[0] });
  }
  return res.status(405).json({ error: 'Method not allowed.' });
}