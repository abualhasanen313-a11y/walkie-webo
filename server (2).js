const http = require('http');
const fs = require('fs');
const { WebSocketServer } = require('ws');
const crypto = require('crypto');
// SECRET is set in Render so that stored emails stay unreadable
const SKEY = crypto.createHash('sha256').update(process.env.SECRET || 'change-me').digest();
const KEY = 'AIzaSyCn4Wwpw61fb6lYvFLr9bQmPdIrRi_5aiw';

function seal(text) {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', SKEY, iv);
  const data = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), data]).toString('base64');
}
function unseal(enc) {
  const b = Buffer.from(enc, 'base64'), d = crypto.createDecipheriv('aes-256-gcm', SKEY, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}
const google = async (method, body) => {
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:' + method + '?key=' + KEY,
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return r.ok ? r.json() : null;
};

async function api(url, m) {
  if (url === '/seal') {
    const d = await google('lookup', { idToken: m.token });
    return d && { enc: seal(d.users[0].email) };
  }
  // /login: give back the email only if the password is correct
  const r = await fetch('https://firestore.googleapis.com/v1/projects/walkie-f4765/databases/(default)/documents/usernames/'
    + encodeURIComponent(m.name) + '?key=' + KEY);
  if (!r.ok) return null;
  const email = unseal((await r.json()).fields.enc.stringValue);
  return await google('signInWithPassword', { email, password: m.password }) && { email };
}

const files = { '/logo.png': 'image/png', '/bg.mp4': 'video/mp4' };
const server = http.createServer((req, res) => {
  if (req.method === 'POST' && (req.url === '/login' || req.url === '/seal')) {
    let body = '';
    req.on('data', d => { body += d; if (body.length > 5000) req.destroy(); });
    req.on('end', async () => {
      let out = null;
      try { out = await api(req.url, JSON.parse(body)); } catch (e) { console.log(e.message); }
      res.writeHead(out ? 200 : 401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(out || {}));
    });
    return;
  }
  const type = files[req.url];
  const file = __dirname + (type ? req.url : '/index.html');
  if (!fs.existsSync(file)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'Content-Type': type || 'text/html; charset=utf-8' });
  fs.createReadStream(file).pipe(res);
});
const wss = new WebSocketServer({ server, maxPayload: 64 * 1024 });

async function verified(token) {
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + KEY, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ idToken: token })
  });
  const d = await r.json();
  return r.ok && d.users && d.users[0].emailVerified ? d.users[0] : null;
}

// save the user's last IP in their Firestore document
async function saveIp(uid, token, ip) {
  const url = 'https://firestore.googleapis.com/v1/projects/walkie-f4765/databases/(default)/documents/users/'
    + uid + '?updateMask.fieldPaths=lastIp';
  const r = await fetch(url, {
    method: 'PATCH', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify({ fields: { lastIp: { stringValue: ip } } })
  });
  if (!r.ok) console.log('saveIp failed', r.status);
}

wss.on('connection', (ws, req) => {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0].trim();
  ws.channel = 0;   // 0 = not logged in yet
  ws.on('error', () => {});
  ws.on('message', async (data, isBinary) => {
    if (!isBinary) {
      try {
        const m = JSON.parse(data);
        const user = await verified(m.token);
        if (user) {
          ws.channel = Number(m.ch) || 1; ws.send('ok');
          console.log('login', user.email, ip);
          saveIp(user.localId, m.token, ip).catch(e => console.log(e.message));
        }
        else ws.close(4001);
      } catch { ws.close(); }
      return;
    }
    if (!ws.channel) return;
    for (const c of wss.clients)
      if (c !== ws && c.readyState === 1 && c.channel === ws.channel && c.bufferedAmount < 256000)
        c.send(data);
  });
});

server.listen(process.env.PORT || 3000, () => console.log('running'));
