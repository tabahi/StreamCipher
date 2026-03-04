/*
 * StreamCipher — Node.js Express + TCP Demo Server
 *
 * Receives encrypted messages from ESP32 over TCP,
 * displays them on a web dashboard, and lets you
 * send encrypted replies back to the device.
 *
 * Usage:
 *   npm install
 *   node server.js
 *
 * Then open http://localhost:3000
 */

const net     = require('net');
const express = require('express');
const { StreamCipher } = require('./streamcipher');

// ===== Configuration (must match ESP32 sketch) =====
const SHARED_SECRET = 'mY_$ecret_keY';
const TCP_PORT      = 2096;
const HTTP_PORT     = 3000;

// ===== Shared state =====
const messages    = [];
let activeSocket  = null;
let activeCipher  = null;

// ---- helpers ----
function addMessage(from, text) {
  messages.push({
    time: new Date().toLocaleTimeString(),
    from,
    text
  });
  if (messages.length > 500) messages.shift();
}

function sendToESP32(text) {
  if (!activeSocket || !activeCipher) return false;
  try {
    const encrypted = activeCipher.encString(text);
    const header    = Buffer.alloc(2);
    header.writeUInt16BE(encrypted.length);
    activeSocket.write(Buffer.concat([header, encrypted]));
    addMessage('Server', text);
    console.log(`[Server  -> ESP32] ${text}`);
    return true;
  } catch (e) {
    console.log('[TCP] Send error:', e.message);
    return false;
  }
}

// ===== TCP Server =====
const tcpServer = net.createServer((socket) => {
  const addr = socket.remoteAddress + ':' + socket.remotePort;
  console.log(`[TCP] ESP32 connected from ${addr}`);

  const cipher = new StreamCipher(SHARED_SECRET);
  activeSocket = socket;
  activeCipher = cipher;
  addMessage('System', `ESP32 connected from ${addr}`);

  let rxBuf = Buffer.alloc(0);

  socket.on('data', (data) => {
    rxBuf = Buffer.concat([rxBuf, data]);

    while (rxBuf.length >= 2) {
      const msgLen = (rxBuf[0] << 8) | rxBuf[1];
      if (msgLen === 0 || msgLen > 512) { rxBuf = Buffer.alloc(0); break; }
      if (rxBuf.length < 2 + msgLen)    break;            // incomplete frame

      const decrypted = cipher.decString(rxBuf.slice(2, 2 + msgLen));
      rxBuf = rxBuf.slice(2 + msgLen);

      addMessage('ESP32', decrypted);
      console.log(`[ESP32  -> Server] ${decrypted}`);
    }
  });

  socket.on('close', () => {
    console.log(`[TCP] ESP32 disconnected (${addr})`);
    addMessage('System', 'ESP32 disconnected');
    if (activeSocket === socket) { activeSocket = null; activeCipher = null; }
  });

  socket.on('error', (err) => {
    console.log(`[TCP] Socket error: ${err.message}`);
    if (activeSocket === socket) { activeSocket = null; activeCipher = null; }
  });
});

// ===== Express HTTP Server =====
const app = express();
app.use(express.json());

app.get('/', (_req, res) => res.send(HTML_PAGE));

app.get('/api/messages', (req, res) => {
  const since = parseInt(req.query.since) || 0;
  res.json({ connected: activeSocket !== null, messages: messages.slice(since) });
});

app.post('/api/send', (req, res) => {
  const text = (req.body.message || '').trim();
  if (!text)             return res.json({ ok: false, error: 'Empty message' });
  if (sendToESP32(text)) return res.json({ ok: true });
  return res.json({ ok: false, error: 'No ESP32 connected' });
});

// ===== Embedded web dashboard =====
const HTML_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>StreamCipher Dashboard</title>
<style>
  *{margin:0;padding:0;box-sizing:border-box}
  body{font-family:'Segoe UI',system-ui,sans-serif;background:#0f0f1a;color:#d4d4d4;
       display:flex;flex-direction:column;height:100vh;padding:16px 20px}
  h1{color:#00d4ff;font-size:1.5rem;margin-bottom:4px}
  .sub{color:#666;font-size:.85rem;margin-bottom:12px}
  .status{padding:6px 14px;border-radius:6px;font-size:.9rem;font-weight:600;margin-bottom:12px;display:inline-block}
  .status.on{background:#0d3d0d;color:#4caf50}
  .status.off{background:#3d0d0d;color:#f44336}
  #log{flex:1;overflow-y:auto;background:#151528;border-radius:8px;padding:14px;
       margin-bottom:12px;border:1px solid #1e1e3a;font-size:.92rem;line-height:1.6}
  .m{padding:3px 0;border-bottom:1px solid #1a1a30}
  .m .t{color:#555;font-size:.8rem;margin-right:6px}
  .m .esp{color:#00d4ff;font-weight:700}
  .m .srv{color:#ff6b6b;font-weight:700}
  .m .sys{color:#aaa;font-style:italic}
  .bar{display:flex;gap:8px}
  .bar input{flex:1;padding:10px 14px;border-radius:6px;border:1px solid #1e1e3a;
             background:#151528;color:#d4d4d4;font-size:1rem}
  .bar input:focus{outline:none;border-color:#00d4ff}
  .bar button{padding:10px 22px;border-radius:6px;border:none;background:#00d4ff;
              color:#0f0f1a;font-weight:700;cursor:pointer;font-size:1rem;white-space:nowrap}
  .bar button:hover{background:#00b8d4}
  .bar button:disabled{background:#333;color:#666;cursor:not-allowed}
</style>
</head>
<body>
  <h1>&#128274; StreamCipher Dashboard</h1>
  <div class="sub">Node.js Express &bull; TCP port ${TCP_PORT}</div>
  <div id="st" class="status off">&#11044; No ESP32 connected</div>
  <div id="log"></div>
  <div class="bar">
    <input id="in" placeholder="Type a message to send to ESP32 ..."
           onkeydown="if(event.key==='Enter')send()">
    <button onclick="send()">Send</button>
  </div>
<script>
let n=0;
async function poll(){
  try{
    const r=await fetch('/api/messages?since='+n);
    const d=await r.json();
    const s=document.getElementById('st');
    s.className='status '+(d.connected?'on':'off');
    s.innerHTML=d.connected?'&#11044; ESP32 connected':'&#11044; No ESP32 connected';
    const log=document.getElementById('log');
    d.messages.forEach(m=>{
      const e=document.createElement('div');e.className='m';
      const fc=m.from==='ESP32'?'esp':m.from==='Server'?'srv':'sys';
      e.innerHTML='<span class="t">'+m.time+'</span><span class="'+fc+'">['+m.from+']</span> '+esc(m.text);
      log.appendChild(e);n++;
    });
    if(d.messages.length) log.scrollTop=log.scrollHeight;
  }catch(e){}
  setTimeout(poll,1000);
}
async function send(){
  const i=document.getElementById('in');
  const t=i.value.trim();if(!t)return;i.value='';
  await fetch('/api/send',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:t})});
}
function esc(s){const d=document.createElement('span');d.textContent=s;return d.innerHTML;}
poll();
</script>
</body>
</html>`;

// ===== Start =====
tcpServer.listen(TCP_PORT, '0.0.0.0', () => {
  console.log(`[TCP]  Listening on port ${TCP_PORT}`);
});

app.listen(HTTP_PORT, '0.0.0.0', () => {
  console.log(`[HTTP] Dashboard at http://localhost:${HTTP_PORT}`);
  console.log(`[KEY]  Shared secret: "${SHARED_SECRET}"`);
  console.log('Waiting for ESP32 connection...\n');
});
