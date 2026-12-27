const http = require('http');
const fs = require('fs');
const { WebSocketServer } = require('ws');
const KEY = 'AIzaSyCn4Wwpw61fb6lYvFLr9bQmPdIrRi_5aiw';

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  fs.createReadStream(__dirname + '/index.html').pipe(res);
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
