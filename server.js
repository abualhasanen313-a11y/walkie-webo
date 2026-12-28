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

const ADMIN = 'abualhasanen313@gmail.com';
let cfg = { bans: {}, pass: {} };   // bans: uid -> name, pass: channel -> hash
const CFG = 'https://firestore.googleapis.com/v1/projects/walkie-f4765/databases/(default)/documents/config/admin';
fetch(CFG + '?key=' + KEY).then(r => r.ok ? r.json() : null)
  .then(d => { if (d) cfg = JSON.parse(d.fields.json.stringValue); }).catch(e => console.log(e.message));
const hash = p => crypto.createHmac('sha256', SKEY).update(String(p)).digest('hex');
const isAdmin = ws => ws.user?.email === ADMIN;

function panel(ws, saved = true) {
  const users = [...wss.clients].filter(c => c.user)
    .map(c => ({ id: c.id, name: c.user.displayName || c.user.email, email: c.user.email, ch: c.channel }));
  send(ws, { type: 'admin', users, bans: cfg.bans, locked: Object.keys(cfg.pass), saved });
}
function drop(c, type) { send(c, { type }); c.close(4003); }

async function admin(ws, m) {
  const target = [...wss.clients].find(c => c.id === m.id && c.user);
  let changed = false;
  if (m.act === 'kick' && target && !isAdmin(target)) drop(target, 'kicked');
  if (m.act === 'ban' && target && !isAdmin(target)) {
    const uid = target.user.localId;
    cfg.bans[uid] = target.user.displayName || target.user.email; changed = true;
    wss.clients.forEach(c => { if (c.user?.localId === uid) drop(c, 'banned'); });
  }
  if (m.act === 'unban') { delete cfg.bans[m.uid]; changed = true; }
  if (m.act === 'pass' && m.ch >= 1 && m.ch <= 99) {
    if (m.pass) {
      cfg.pass[m.ch] = hash(m.pass);
      members(m.ch).filter(c => !isAdmin(c)).forEach(c => {
        release(c); c.channel = 0; send(c, { type: 'locked', ch: m.ch });
      });
      roster(m.ch);
    } else delete cfg.pass[m.ch];
    changed = true;
  }
  if (m.act === 'note' && m.text) wss.clients.forEach(c => { if (c.user) send(c, { type: 'note', text: String(m.text).slice(0, 200) }); });
  let saved = true;
  if (changed) {
    const r = await fetch(CFG, { method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + m.token },
      body: JSON.stringify({ fields: { json: { stringValue: JSON.stringify(cfg) } } }) });
    saved = r.ok;
  }
  setTimeout(() => panel(ws, saved), 300);
}

const floor = {};   // channel -> socket that is talking
let nextId = 1;
const send = (ws, m) => ws.readyState === 1 && ws.send(JSON.stringify(m));
const members = ch => [...wss.clients].filter(c => c.channel === ch);
function roster(ch) {
  if (!ch) return;
  const users = members(ch).map(c => ({ id: c.id, uid: c.user.localId, name: c.user.displayName || '?', avatar: c.avatar, q: c.q }));
  members(ch).forEach(c => send(c, { type: 'roster', me: c.id, talker: floor[ch]?.id || 0, users }));
}
function release(ws) {
  if (floor[ws.channel] === ws) { delete floor[ws.channel]; roster(ws.channel); }
}

wss.on('connection', (ws, req) => {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0].trim();
  ws.id = nextId++ % 65000 || 1;
  ws.channel = 0;
  ws.seen = Date.now();
  ws.on('error', () => {});
  ws.on('close', () => { const ch = ws.channel; release(ws); ws.channel = 0; roster(ch); });
  ws.on('message', async (data, isBinary) => {
    ws.seen = Date.now();
    if (isBinary) {
      if (!ws.channel || floor[ws.channel] !== ws) return;
      ws.voice = Date.now();
      const head = Buffer.alloc(2); head.writeUInt16LE(ws.id);
      const out = Buffer.concat([head, data]);
      for (const c of members(ws.channel))
        if (c !== ws && c.readyState === 1 && c.bufferedAmount < 128000) c.send(out);
      return;
    }
    try {
      const m = JSON.parse(data);
      if (m.type === 'join') {
        if (!ws.user) {
          const user = await verified(m.token);
          if (!user) return ws.close(4001);
          ws.user = user;
          console.log('login', user.email, ip);
          saveIp(user.localId, m.token, ip).catch(e => console.log(e.message));
        }
        if (cfg.bans[ws.user.localId] && !isAdmin(ws)) return drop(ws, 'banned');
        const old = ws.channel;
        release(ws);
        const next = Math.min(99, Math.max(1, Number(m.ch) || 1));
        if (cfg.pass[next] && !isAdmin(ws) && hash(m.pass || '') !== cfg.pass[next]) {
          ws.channel = 0; roster(old);
          return send(ws, { type: 'locked', ch: next });
        }
        ws.channel = next;
        ws.avatar = m.avatar === 'girl' ? 'girl' : 'boy';
        ws.q = m.q === 'weak' ? 'weak' : 'good';
        if (old !== ws.channel) roster(old);
        roster(ws.channel);
      } else if (m.type === 'admin') {
        if (isAdmin(ws)) await admin(ws, m);
      } else if (m.type === 'ping') {
        send(ws, { type: 'pong', t: m.t });
        const q = m.q === 'weak' ? 'weak' : 'good';
        if (q !== ws.q) { ws.q = q; roster(ws.channel); }
      } else if (!ws.channel) {
        return;
      } else if (m.type === 'ptt') {
        if (!m.on) return release(ws);
        if (floor[ws.channel] && floor[ws.channel] !== ws) return send(ws, { type: 'busy' });
        floor[ws.channel] = ws; ws.voice = Date.now();
        send(ws, { type: 'grant' }); roster(ws.channel);
      }
    } catch { ws.close(); }
  });
});
setInterval(() => {
  for (const c of wss.clients) if (Date.now() - c.seen > 20000) c.terminate();
  Object.values(floor).forEach(c => { if (Date.now() - c.voice > 5000) release(c); });
}, 2000);

server.listen(process.env.PORT || 3000, () => console.log('running'));
