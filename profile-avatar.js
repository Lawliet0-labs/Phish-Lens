import { db, storage } from 'hatchable';
import crypto from 'node:crypto';

export const access = 'user';
export const methods = ['POST'];

const MAX_BYTES = 1024 * 1024;
function isJpeg(bytes) {
  return bytes && bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
}

export default async function (req, res) {
  const userId = req.user.id;
  const file = (req.files || []).find(item => item.field === 'file');
  if (!file || !file.buffer) return res.status(400).json({ error: 'Choose a photo before uploading.' });
  if (file.buffer.length > MAX_BYTES) return res.status(413).json({ error: 'Photo is too large after resizing. Try a smaller image.' });
  if (file.contentType !== 'image/jpeg' || !isJpeg(file.buffer)) {
    return res.status(415).json({ error: 'The photo must be a valid JPEG image. Choose an image and let PhishLens resize it before upload.' });
  }

  const key = `profile-avatars/${encodeURIComponent(String(userId))}/${crypto.randomUUID()}.jpg`;
  const storedUrl = await storage.put(key, file.buffer, 'image/jpeg');
  try {
    const existing = await db.query('SELECT display_name, avatar_key FROM phishlens_profiles WHERE user_id = $1 LIMIT 1', [userId]);
    const oldKey = existing.rows[0]?.avatar_key || null;
    const fallbackName = String(req.user.name || req.user.email?.split('@')[0] || 'User').trim().slice(0, 60) || 'User';
    await db.query(
      'INSERT INTO phishlens_profiles (user_id, display_name, avatar_key, avatar_url, updated_at) VALUES ($1, $2, $3, NULL, now()) ON CONFLICT (user_id) DO UPDATE SET avatar_key = EXCLUDED.avatar_key, avatar_url = NULL, updated_at = now()',
      [userId, existing.rows[0]?.display_name || fallbackName, key]
    );
    if (oldKey && oldKey !== key) { try { await storage.del(oldKey); } catch (error) { console.warn('Could not remove previous profile picture.'); } }
    return res.json({ avatar_url: storedUrl, avatar_source: 'upload' });
  } catch (error) {
    try { await storage.del(key); } catch (cleanupError) { console.warn('Could not clean up an unsuccessful avatar upload.'); }
    throw error;
  }
}