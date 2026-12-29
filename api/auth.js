const crypto = require('crypto');

function safeEqual(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a), 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(String(b), 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

async function readPassword(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return typeof req.body.password === 'string' ? req.body.password : '';
  }

  let raw = '';
  if (typeof req.body === 'string') {
    raw = req.body;
  } else if (Buffer.isBuffer(req.body)) {
    raw = req.body.toString('utf8');
  } else {
    raw = await new Promise((resolve, reject) => {
      let data = '';
      req.on('data', chunk => {
        data += chunk;
        if (data.length > 10000) reject(new Error('Body too large'));
      });
      req.on('end', () => resolve(data));
      req.on('error', reject);
    });
  }

  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (ct.includes('application/json')) {
    try {
      const parsed = JSON.parse(raw);
      return typeof parsed.password === 'string' ? parsed.password : '';
    } catch (_) {
      return '';
    }
  }
  const params = new URLSearchParams(raw);
  return params.get('password') || '';
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (req.method !== 'POST') {
    res.statusCode = 405;
    return res.end(JSON.stringify({ ok: false, error: 'Method not allowed.' }));
  }

  const expected = process.env.SITE_PASSWORD;
  if (!expected) {
    res.statusCode = 503;
    return res.end(JSON.stringify({ ok: false, error: 'SITE_PASSWORD is not configured in Vercel environment variables.' }));
  }

  let submitted = '';
  try {
    submitted = await readPassword(req);
  } catch (_) {
    submitted = '';
  }

  if (!submitted || !safeEqual(submitted, expected)) {
    res.statusCode = 401;
    return res.end(JSON.stringify({ ok: false, error: 'Incorrect password. Please try again.' }));
  }

  res.statusCode = 200;
  return res.end(JSON.stringify({ ok: true }));
};
