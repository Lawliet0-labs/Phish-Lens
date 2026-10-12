import { db, storage } from 'hatchable';

export const access = 'user';
export const methods = ['GET', 'PATCH'];

function validateAvatarUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  if (value.trim().length > 2048) throw new Error('Image URL must be 2048 characters or fewer.');
  let parsed;
  try { parsed = new URL(value.trim()); } catch { throw new Error('Enter a valid image URL.'); }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    throw new Error('Use a secure HTTPS image URL without embedded credentials.');
  }
  return parsed.href;
}

export default async function (req, res) {
  const userId = req.user.id;

  if (req.method === 'GET') {
    const result = await db.query(
      'SELECT display_name, avatar_key, avatar_url FROM phishlens_profiles WHERE user_id = $1 LIMIT 1',
      [userId]
    );
    const profile = result.rows[0] || {};
    let avatarUrl = profile.avatar_url || '';
    if (!avatarUrl && profile.avatar_key) avatarUrl = await storage.url(profile.avatar_key);
    return res.json({ display_name: profile.display_name || '', avatar_url: avatarUrl, avatar_source: profile.avatar_key ? 'upload' : (profile.avatar_url ? 'url' : '') });
  }

  if (req.method === 'PATCH') {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const displayName = typeof body.display_name === 'string' ? body.display_name.trim() : '';
    if (!displayName || displayName.length > 60) {
      return res.status(400).json({ error: 'Enter a display name between 1 and 60 characters.' });
    }

    if (Object.prototype.hasOwnProperty.call(body, 'avatar_url')) {
      let avatarUrl;
      try { avatarUrl = validateAvatarUrl(body.avatar_url); }
      catch (error) { return res.status(400).json({ error: error.message }); }
      const previous = await db.query('SELECT avatar_key FROM phishlens_profiles WHERE user_id = $1 LIMIT 1', [userId]);
      const oldKey = previous.rows[0]?.avatar_key || null;
      await db.query(
        'INSERT INTO phishlens_profiles (user_id, display_name, avatar_key, avatar_url, updated_at) VALUES ($1, $2, NULL, $3, now()) ON CONFLICT (user_id) DO UPDATE SET display_name = EXCLUDED.display_name, avatar_key = NULL, avatar_url = EXCLUDED.avatar_url, updated_at = now()',
        [userId, displayName, avatarUrl]
      );
      if (oldKey) { try { await storage.del(oldKey); } catch (error) { console.warn('Could not remove previous profile picture.'); } }
      return res.json({ display_name: displayName, avatar_url: avatarUrl || '', avatar_source: avatarUrl ? 'url' : '' });
    }

    const result = await db.query(
      'INSERT INTO phishlens_profiles (user_id, display_name, updated_at) VALUES ($1, $2, now()) ON CONFLICT (user_id) DO UPDATE SET display_name = EXCLUDED.display_name, updated_at = now() RETURNING display_name, avatar_key, avatar_url',
      [userId, displayName]
    );
    const profile = result.rows[0];
    let avatarUrl = profile.avatar_url || '';
    if (!avatarUrl && profile.avatar_key) avatarUrl = await storage.url(profile.avatar_key);
    return res.json({ display_name: profile.display_name, avatar_url: avatarUrl, avatar_source: profile.avatar_key ? 'upload' : (profile.avatar_url ? 'url' : '') });
  }

  return res.status(405).json({ error: 'Method not allowed.' });
}