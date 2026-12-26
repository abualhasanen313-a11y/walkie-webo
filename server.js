const http = require('http');
const fs = require('fs');
const { WebSocketServer } = require('ws');

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  fs.createReadStream(__dirname + '/index.html').pipe(res);
});
const wss = new WebSocketServer({ server, maxPayload: 64 * 1024 });

wss.on('connection', (ws, req) => {
  ws.channel = Number(new URL(req.url, 'http://x').searchParams.get('ch')) || 1;
  ws.on('error', () => {});
  ws.on('message', (data, isBinary) => {
    if (!isBinary) return;
    for (const c of wss.clients)
      if (c !== ws && c.readyState === 1 && c.channel === ws.channel && c.bufferedAmount < 256000)
        c.send(data);
  });
});

server.listen(process.env.PORT || 3000, () => console.log('running'));
