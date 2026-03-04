# StreamCipher

Lightweight stream cipher library for Arduino / ESP32 with matching server-side implementations in **Node.js** and **Python**. Designed for easy encrypted TCP communication between microcontrollers and web servers. Use this if you want to avoid heavy TLS overhead and not too nitpicking about security. It's crackable, but it would take someone a huge effort to crack it.

- Byte-at-a-time encryption — no block size, no padding, no buffering
- Tiny footprint — runs on ATmega328P or ESP32
- Cross-platform — identical output on C++, JavaScript, and Python
- Independent encrypt / decrypt streams (full-duplex)

## Installation

### Arduino IDE

1. Download or clone this repository into your Arduino libraries folder:
   ```
   Documents/Arduino/libraries/StreamCipher/
   ```
2. Restart the Arduino IDE. The library appears under **Sketch → Include Library → StreamCipher**.

### PlatformIO

```ini
lib_deps = StreamCipher
```

## Quick Start (Arduino)

```cpp
#include <StreamCipher.h>

StreamCipher cipher;

void setup() {
  Serial.begin(115200);
  cipher.setKey("MySecretKey");

  // Encrypt
  cipher.encStart();
  byte enc = cipher.encChar('A');

  // Decrypt
  cipher.decStart();
  char dec = cipher.decChar(enc); // 'A'
}
```

## API Reference

### `StreamCipher()`
Constructor. Creates an instance with a zeroed key. Call `setKey()` before encrypting.

### `void setKey(const char *secret)`
Derives the internal 16-byte key from a passphrase (2–15 characters). Automatically calls `encStart()` and `decStart()`.

### `void encStart()` / `void decStart()`
Reset the encrypt or decrypt state machine to the beginning of the keystream. Call these when you start a new message or a new TCP connection so both sides are in sync.

### `byte encChar(char c)`
Encrypt one plaintext byte. Returns the ciphertext byte. Advances internal encrypt state.

### `char decChar(byte c)`
Decrypt one ciphertext byte. Returns the plaintext character. Advances internal decrypt state.

### `byte* encString(char *str)`
Encrypt a null-terminated string. Returns a `malloc`'d byte array (caller must `free()` it). The returned array is null-terminated for convenience but the encrypted bytes may contain `0x00`.

### `char* decString(byte *data, uint8_t len)`
Decrypt an array of `len` ciphertext bytes. Returns a `malloc`'d null-terminated string (caller must `free()` it).

## TCP Communication Protocol

The included examples and servers use a simple **length-prefixed binary frame** protocol:

```
┌──────────────────┬──────────────────────────┐
│  2 bytes (BE)    │  N encrypted bytes       │
│  message length  │  (encrypt each byte)     │
└──────────────────┴──────────────────────────┘
```

1. The sender writes a 2-byte big-endian length, then N encrypted bytes.
2. The receiver reads the 2-byte header to know how many bytes to expect, then decrypts them.
3. Both sides must call `encStart()` / `decStart()` (or create a fresh cipher) at the start of each TCP connection.

This keeps framing simple and works reliably over TCP's byte-stream model.

## Examples

### BasicUsage

Standalone encryption/decryption demo — no network required. Encrypts a string, decrypts it, and prints the results to Serial.

**Location:** `examples/BasicUsage/BasicUsage.ino`

### ESP32 TCP Demo

Full bidirectional encrypted TCP communication between an ESP32 and a server. Sends periodic telemetry (uptime, heap, RSSI) and forwards Serial Monitor input to the server. Receives and displays encrypted replies.

**Location:** `examples/TCP_secure_connection/TCP_secure_connection.ino`

**Configuration:**
```cpp
const char*    ssid         = "WiFi_Name";
const char*    wifiPassword = "WiFi_Pass";
const char*    serverIP     = "192.168.137.1"; // default windows hotspot IP
const uint16_t serverPort   = 2096;   // make sure that the firewall allows it
const char*    sharedSecret = "mY_$ecret_keY";
```

## Server-Side Implementations

Both servers provide the same functionality:
- **TCP server** on port 2096: receives and decrypts ESP32 messages, allow firewall policy.
- **HTTP dashboard** on port 3000: live message log + send messages back to ESP32. No need to allow via firewall if you can open the webpage locally.

### Node.js (Express)

```bash
cd server_side/node_express_server
npm install
node server.js
```

Open `http://localhost:3000` to view the dashboard.

**Files:**
| File | Description |
|------|-------------|
| `server.js` | Express HTTP + TCP server with web dashboard |
| `streamcipher.js` | JavaScript StreamCipher implementation |
| `package.json` | npm dependencies |

### Python (Flask)

```bash
cd server_side/python_flask_server
pip install -r requirements.txt
python server.py
```

Open `http://localhost:3000` to view the dashboard.

**Files:**
| File | Description |
|------|-------------|
| `server.py` | Flask HTTP + TCP server with web dashboard |
| `streamcipher.py` | Python StreamCipher implementation |
| `requirements.txt` | pip dependencies |

## Cross-Platform Verification

All three implementations produce **identical** ciphertext for the same key and plaintext. The built-in test uses key `mY_$ecret_keY` and plaintext `Hello123`:

```
Expected bytes: [202, 210, 1, 16, 20, 39, 199, 252]
```

Run the self-tests:
```bash
# JavaScript
node -e "require('./streamcipher').StreamCipher; /* see test() in file */"

# Python
python streamcipher.py
# Output: All StreamCipher tests passed!
```

## Project Structure

```
StreamCipher/
├── StreamCipher.h            # Library header
├── StreamCipher.cpp          # Library implementation
├── library.properties        # Arduino library metadata
├── keywords.txt              # IDE syntax highlighting
├── LICENSE                   # GPLv3
├── README.md
├── examples/
│   ├── BasicUsage/
│   │   └── BasicUsage.ino    # Standalone encrypt/decrypt demo
│   └── TCP_secure_connection/
│       └── TCP_secure_connection.ino  # ESP32 TCP demo
└── server_side/
    ├── node_express_server/
    │   ├── server.js         # Node.js Express + TCP server
    │   ├── streamcipher.js   # JS cipher implementation
    │   └── package.json
    └── python_flask_server/
        ├── server.py         # Python Flask + TCP server
        ├── streamcipher.py   # Python cipher implementation
        └── requirements.txt
```

## Security Notes

- This is a **lightweight stream cipher** — it is not AES, ChaCha20, or any standardized algorithm. It is designed for resource-constrained environments where standard TLS is impractical.
- The cipher uses an 8-byte constant, 4-pass key derivation, and an internal state accumulator to generate the keystream.
- **The shared secret must be kept private.** Anyone with the key can decrypt the traffic.
- Both sides must reset cipher state (`encStart()` / `decStart()`) at the same point — typically at the start of each TCP connection.
- Avoid using generic/predictable preambles in the beginning after `encStart()`. For example, don't start with "hello" or "GET / HTTP/1.1". The more unpredictable the beginning, the better the security for the whole session as it accumulates.
- For applications requiring certified security, consider hardware-accelerated AES or TLS where supported.

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).
