"""
StreamCipher — Python Flask + TCP Demo Server

Receives encrypted messages from ESP32 over TCP,
displays them on a web dashboard, and lets you
send encrypted replies back to the device.

Usage:
    pip install -r requirements.txt
    python server.py

Then open http://localhost:3000
"""

import os
import socket
import struct
import threading
import time
import json

from flask import Flask, request, jsonify
from streamcipher import StreamCipher

# ===== Configuration (must match ESP32 sketch) =====
SHARED_SECRET = "mY_$ecret_keY"
TCP_PORT      = 2096
HTTP_PORT     = 3000

# ===== Shared state =====
messages      = []
messages_lock = threading.Lock()
active_conn   = None          # current ESP32 socket
active_cipher = None          # cipher bound to that connection
conn_lock     = threading.Lock()

app = Flask(__name__)


# ---- helpers ----
def add_message(from_who, text):
    with messages_lock:
        messages.append({
            "time": time.strftime("%H:%M:%S"),
            "from": from_who,
            "text": text,
        })
        if len(messages) > 500:
            messages.pop(0)


# Format string with non-ASCII / non-printable bytes shown as hex
def format_non_ascii(s):
    result = []
    for ch in s:
        code = ord(ch)
        if 32 <= code <= 126:
            result.append(ch)
        else:
            result.append(f"[0x{code:02X}]")
    return "".join(result)


# Send a nonce (random encrypted data) to advance the cipher state
def send_nonce(conn, cipher):
    nonce = os.urandom(8)
    encrypted = bytearray()
    for b in nonce:
        encrypted.append(cipher.enc_char(b))
    frame = struct.pack(">H", len(encrypted)) + bytes(encrypted)
    conn.sendall(frame)
    nonce_hex = " ".join(f"0x{b:02X}" for b in nonce)
    add_message("Nonce", f"Server nonce sent: [{nonce_hex}]")
    print(f"[TCP] Server nonce sent: [{nonce_hex}]")


# Blocking receive: read exactly n bytes from socket
def recv_exact(conn, n, timeout=5.0):
    conn.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    conn.settimeout(None)
    return buf


SYNC_MARKER = bytes([0x08, 0x08, 0x08])


def send_to_esp32(text):
    global active_conn, active_cipher
    with conn_lock:
        if active_conn is None or active_cipher is None:
            return False
        try:
            payload = bytearray()
            for ch in text:
                payload.append(active_cipher.enc_char(ch))
            frame = struct.pack(">H", len(payload)) + bytes(payload)
            active_conn.sendall(frame)
            add_message("Server", text)
            print(f"[Server  -> ESP32] {text}")
            return True
        except Exception as exc:
            print(f"[TCP] Send error: {exc}")
            return False


# ===== TCP client handler (one per connection) =====
def handle_tcp_client(conn, addr):
    global active_conn, active_cipher
    print(f"[TCP] ESP32 connected from {addr[0]}:{addr[1]}")

    cipher = StreamCipher(SHARED_SECRET)
    add_message("System", f"ESP32 connected from {addr[0]}:{addr[1]}")

    # --- Sync handshake: send \b\b\b and wait for \b\b\b ---
    try:
        conn.sendall(SYNC_MARKER)
        print(f"[TCP] Sync marker sent to {addr[0]}:{addr[1]}")

        # Wait for sync marker from ESP32
        sync_buf = b""
        conn.settimeout(5.0)
        while True:
            chunk = conn.recv(64)
            if not chunk:
                print(f"[TCP] Connection lost during sync ({addr[0]}:{addr[1]})")
                conn.close()
                return
            sync_buf += chunk
            idx = sync_buf.find(SYNC_MARKER)
            if idx >= 0:
                leftover = sync_buf[idx + 3:]
                break
            if len(sync_buf) > 64:
                print(f"[TCP] Sync failed from {addr[0]}:{addr[1]} — closing")
                conn.close()
                return
        conn.settimeout(None)
        print(f"[TCP] Sync marker received from {addr[0]}:{addr[1]}")
        add_message("System", "Sync OK \u2014 encryption active")

        # Reset cipher state (both sides do this after sync)
        cipher.enc_start()
        cipher.dec_start()

        # Send server nonce
        send_nonce(conn, cipher)

    except Exception as exc:
        print(f"[TCP] Sync/nonce error: {exc}")
        conn.close()
        return

    buf = leftover
    is_first_frame = True
    try:
        while True:
            # Process any complete frames already in buf
            while len(buf) >= 2:
                msg_len = struct.unpack(">H", buf[:2])[0]
                if msg_len == 0 or msg_len > 512:
                    buf = b""
                    break
                if len(buf) < 2 + msg_len:
                    break

                decrypted = cipher.dec_string(buf[2 : 2 + msg_len])
                buf = buf[2 + msg_len :]

                display = format_non_ascii(decrypted)
                if is_first_frame:
                    add_message("Nonce", f"ESP32 nonce: {display}")
                    print(f"[ESP32  Nonce    ] {display}")
                    is_first_frame = False

                    # Activate connection only after both nonces exchanged
                    with conn_lock:
                        active_conn   = conn
                        active_cipher = cipher
                else:
                    add_message("ESP32", display)
                    print(f"[ESP32  -> Server] {display}")

            data = conn.recv(1024)
            if not data:
                break
            buf += data

    except Exception as exc:
        print(f"[TCP] Error: {exc}")
    finally:
        print(f"[TCP] ESP32 disconnected ({addr[0]}:{addr[1]})")
        add_message("System", "ESP32 disconnected")
        with conn_lock:
            if active_conn is conn:
                active_conn   = None
                active_cipher = None
        conn.close()


def tcp_server_loop():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", TCP_PORT))
    srv.listen(1)
    print(f"[TCP]  Listening on port {TCP_PORT}")
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle_tcp_client, args=(conn, addr), daemon=True).start()


# ===== Flask routes =====
@app.route("/")
def index():
    return HTML_PAGE


@app.route("/api/messages")
def get_messages():
    since = int(request.args.get("since", 0))
    with messages_lock:
        return jsonify({
            "connected": active_conn is not None,
            "messages":  messages[since:],
        })


@app.route("/api/send", methods=["POST"])
def post_send():
    body = request.get_json(force=True)
    text = (body.get("message") or "").strip()
    if not text:
        return jsonify({"ok": False, "error": "Empty message"})
    if send_to_esp32(text):
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "No ESP32 connected"})


# ===== Embedded web dashboard =====
HTML_PAGE = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>StreamCipher Dashboard</title>
<style>
  *{{margin:0;padding:0;box-sizing:border-box}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0f0f1a;color:#d4d4d4;
       display:flex;flex-direction:column;height:100vh;padding:16px 20px}}
  h1{{color:#00d4ff;font-size:1.5rem;margin-bottom:4px}}
  .sub{{color:#666;font-size:.85rem;margin-bottom:12px}}
  .status{{padding:6px 14px;border-radius:6px;font-size:.9rem;font-weight:600;margin-bottom:12px;display:inline-block}}
  .status.on{{background:#0d3d0d;color:#4caf50}}
  .status.off{{background:#3d0d0d;color:#f44336}}
  #log{{flex:1;overflow-y:auto;background:#151528;border-radius:8px;padding:14px;
       margin-bottom:12px;border:1px solid #1e1e3a;font-size:.92rem;line-height:1.6}}
  .m{{padding:3px 0;border-bottom:1px solid #1a1a30}}
  .m .t{{color:#555;font-size:.8rem;margin-right:6px}}
  .m .esp{{color:#00d4ff;font-weight:700}}
  .m .srv{{color:#ff6b6b;font-weight:700}}
  .m .sys{{color:#aaa;font-style:italic}}
  .m .non{{color:#ffa726;font-weight:700}}
  .bar{{display:flex;gap:8px}}
  .bar input{{flex:1;padding:10px 14px;border-radius:6px;border:1px solid #1e1e3a;
             background:#151528;color:#d4d4d4;font-size:1rem}}
  .bar input:focus{{outline:none;border-color:#00d4ff}}
  .bar button{{padding:10px 22px;border-radius:6px;border:none;background:#00d4ff;
              color:#0f0f1a;font-weight:700;cursor:pointer;font-size:1rem;white-space:nowrap}}
  .bar button:hover{{background:#00b8d4}}
  .bar button:disabled{{background:#333;color:#666;cursor:not-allowed}}
</style>
</head>
<body>
  <h1>&#128274; StreamCipher Dashboard</h1>
  <div class="sub">Python Flask &bull; TCP port {TCP_PORT}</div>
  <div id="st" class="status off">&#11044; No ESP32 connected</div>
  <div id="log"></div>
  <div class="bar">
    <input id="in" placeholder="Type a message to send to ESP32 ..."
           onkeydown="if(event.key==='Enter')send()">
    <button onclick="send()">Send</button>
  </div>
<script>
let n=0;
async function poll(){{
  try{{
    const r=await fetch('/api/messages?since='+n);
    const d=await r.json();
    const s=document.getElementById('st');
    s.className='status '+(d.connected?'on':'off');
    s.innerHTML=d.connected?'&#11044; ESP32 connected':'&#11044; No ESP32 connected';
    const log=document.getElementById('log');
    d.messages.forEach(m=>{{
      const e=document.createElement('div');e.className='m';
      const fc=m.from==='ESP32'?'esp':m.from==='Server'?'srv':m.from==='Nonce'?'non':'sys';
      e.innerHTML='<span class="t">'+m.time+'</span><span class="'+fc+'">['+m.from+']</span> '+esc(m.text);
      log.appendChild(e);n++;
    }});
    if(d.messages.length) log.scrollTop=log.scrollHeight;
  }}catch(e){{}}
  setTimeout(poll,1000);
}}
async function send(){{
  const i=document.getElementById('in');
  const t=i.value.trim();if(!t)return;i.value='';
  await fetch('/api/send',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{message:t}})}});
}}
function esc(s){{const d=document.createElement('span');d.textContent=s;return d.innerHTML;}}
poll();
</script>
</body>
</html>"""


# ===== Entry point =====
if __name__ == "__main__":
    threading.Thread(target=tcp_server_loop, daemon=True).start()
    print(f"[HTTP] Dashboard at http://localhost:{HTTP_PORT}")
    print(f'[KEY]  Shared secret: "{SHARED_SECRET}"')
    print("Waiting for ESP32 connection...\n")
    app.run(host="0.0.0.0", port=HTTP_PORT, debug=False)
