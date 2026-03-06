/*
 * StreamCipher ESP32 TCP Demo
 *
 * Encrypted TCP communication between ESP32 and a server.
 * Works with both the Node.js Express and Python Flask demo servers.
 *
 * Protocol: Length-prefixed binary frames
 *   [2 bytes big-endian length][N encrypted bytes]
 *
 * Setup:
 *   1. Set your WiFi credentials below
 *   2. Set the server IP and port
 *   3. Set the shared secret (must match server config)
 *   4. Start the server:  node server.js  OR  python server.py
 *   5. Flash this sketch, open Serial Monitor at 115200 baud
 *   6. Open http://<server-ip>:3000 in a browser to see messages
 *   7. Type in Serial Monitor to send custom messages to the server

  The server side code for either node.js or Python can be found at: https://github.com/tabahi/StreamCipher/tree/main/server_side

 https://github.com/tabahi/StreamCipher
 */

#include <WiFi.h>
#include <StreamCipher.h>

// ===== Configuration — edit these to match your setup =====
const char*    ssid         = "WiFi SSID";      // Your WiFi SSID
const char*    wifiPassword = "WiFi password";      // Your WiFi password
const char*    serverIP     = "192.168.137.1";  // Server IP address (default Windows hotspot)
const uint16_t serverPort   = 2096;             // TCP port (match server)
const char*    sharedSecret = "mY_$ecret_keY"; // Encryption key (match server)

const unsigned long SEND_INTERVAL = 10000; // Auto-send every 10 seconds
// ==========================================================

StreamCipher cipher;
WiFiClient   tcpClient; // could also be an ethernet or gprs client - it's not a dependency

unsigned long lastSendTime  = 0;
uint32_t      messageCount  = 0;

// --- Receive state machine (handles partial TCP reads) ---
uint16_t rxExpectedLen  = 0;
uint16_t rxBytesRead    = 0;
bool     rxReadingHeader = true;
uint8_t  rxHeader[2];
String   rxMessage;




// --------------------------------------------------------
void setup()
{
  Serial.begin(115200);
  delay(500);

  Serial.println(F("\n============================="));
  Serial.println(F("  StreamCipher TCP Demo"));
  Serial.println(F("============================="));

  cipher.setKey(sharedSecret);

  Serial.printf("Connecting to WiFi: %s", ssid);
  WiFi.disconnect(true);
  delay(100);
  WiFi.begin(ssid, wifiPassword);

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print('.');
  }

  Serial.println(F("\nWiFi connected!"));
  Serial.print(F("IP : ")); Serial.println(WiFi.localIP());
  Serial.print(F("MAC: ")); Serial.println(WiFi.macAddress());
  Serial.println(F("-----------------------------"));
  Serial.println(F("Type in Serial Monitor to send a message to the server."));
  Serial.println(F("-----------------------------\n"));
}

// ---- Send a length-prefixed encrypted message -----------
void sendEncrypted(const char* msg)
{
  uint16_t len = strlen(msg);
  if (len == 0 || len > 512) return;

  // 2-byte big-endian length header
  tcpClient.write((uint8_t)(len >> 8));
  tcpClient.write((uint8_t)(len & 0xFF));

  // Encrypted payload
  for (uint16_t i = 0; i < len; i++)
    tcpClient.write(cipher.encChar(msg[i]));

  tcpClient.flush();
}




// ---- Non-blocking receive (call each loop iteration) ----
void receiveMessages()
{
  while (tcpClient.available()) {
    uint8_t b = tcpClient.read();

    if (rxReadingHeader) {
      rxHeader[rxBytesRead++] = b;
      if (rxBytesRead == 2) {
        rxExpectedLen = ((uint16_t)rxHeader[0] << 8) | rxHeader[1];
        rxBytesRead   = 0;
        rxReadingHeader = false;
        rxMessage = "";
        if (rxExpectedLen == 0 || rxExpectedLen > 512) {
          rxReadingHeader = true; // bad frame — reset
          return;
        }
      }
    } else {
      rxMessage += cipher.decChar(b);
      rxBytesRead++;
      if (rxBytesRead >= rxExpectedLen) {
        Serial.print(F("[Server] "));
        Serial.println(rxMessage);
        rxReadingHeader = true;
        rxBytesRead = 0;
      }
    }
  }
}

// ---- Read a line from Serial Monitor (non-blocking) ----
String readSerialLine()
{
  static String buf;
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      if (buf.length() > 0) {
        String line = buf;
        buf = "";
        return line;
      }
    } else {
      buf += c;
    }
  }
  return "";
}




// ---- Sync handshake: send and wait for \b\b\b ----------
bool waitForSync(WiFiClient *client, unsigned long timeoutMs = 5000)
{
  // Send sync marker (plain text, not encrypted)
  const uint8_t syncMarker[3] = {0x08, 0x08, 0x08};
  client->write(syncMarker, 3);
  client->flush();
  Serial.print(F("Sync sent, waiting... "));

  // Wait for 3 consecutive 0x08 bytes from server
  unsigned long start = millis();
  uint8_t syncCount = 0;
  while (syncCount < 3) {
    if (millis() - start > timeoutMs) {
      Serial.println(F("Sync timeout!"));
      return false;
    }
    if (client->available()) {
      uint8_t b = client->read();
      if (b == 0x08) syncCount++;
      else           syncCount = 0; // reset on unexpected byte
    }
    delay(1);
  }
  Serial.println(F("Sync OK!"));
  return true;
}





// ---- Blocking receive: wait for and consume the server's nonce frame ---
bool receiveServerNonce(WiFiClient *client, unsigned long timeoutMs = 5000)
{
  // The server sends an 8-byte nonce as a length-prefixed frame:
  //   [0x00, 0x08, E0, E1, E2, E3, E4, E5, E6, E7]
  // We must read and decrypt it here to advance dec state by 8,
  // matching the server's enc state.

  Serial.print(F("Waiting for server nonce... "));
  unsigned long start = millis();

  // 1. Read 2-byte header
  while (client->available() < 2) {
    if (millis() - start > timeoutMs) { Serial.println(F("timeout (header)")); return false; }
    delay(1);
  }
  uint8_t h0 = client->read();
  uint8_t h1 = client->read();
  uint16_t nonceLen = ((uint16_t)h0 << 8) | h1;

  if (nonceLen == 0 || nonceLen > 64) {
    Serial.printf("bad nonce length: %u\n", nonceLen);
    return false;
  }

  // 2. Read and decrypt payload
  while (client->available() < (int)nonceLen) {
    if (millis() - start > timeoutMs) { Serial.println(F("timeout (payload)")); return false; }
    delay(1);
  }
  Serial.printf("OK (%u bytes dec)\n", nonceLen);
  for (uint16_t i = 0; i < nonceLen; i++) {
    cipher.decChar(client->read());   // decrypt & discard — advances dec state
  }
  return true;
}






// ---- Connect (or reconnect) to the TCP server -----------
bool connectToServer()
{
  Serial.printf("Connecting to %s:%d ... ", serverIP, serverPort);

  if (tcpClient.connect(serverIP, serverPort)) {
    Serial.println(F("Connected!"));

    // Sync handshake — both sides send/receive \b\b\b before encryption
    if (!waitForSync(&tcpClient)) {
      tcpClient.stop();
      return false;
    }

    // Reset cipher & receive state for the new connection
    cipher.encStart();
    cipher.decStart();

    // Receive the server's nonce first (blocking) — aligns dec with server's enc
    if (!receiveServerNonce(&tcpClient)) {
      Serial.println(F("Server nonce failed — disconnecting."));
      tcpClient.stop();
      return false;
    }

    // Now send our nonce + greeting
    sendNonce(&tcpClient);  // send Nonce just after the encStart() to secure stream
    rxReadingHeader = true;
    rxBytesRead     = 0;
    rxMessage       = "";
    messageCount    = 0;

    // Send a greeting so the server knows we are alive
    String greeting = "ESP32 online! MAC: " + WiFi.macAddress();
    Serial.print(F("[Sending] ")); Serial.println(greeting);
    sendEncrypted(greeting.c_str());

    lastSendTime = millis();
    return true;
  }

  Serial.println(F("Failed."));
  return false;
}




// ---- send Nonce (random data). It helps accumulate randomness for security -----------
void sendNonce(WiFiClient *TCPClientObj)
{
  unsigned long m1 = millis();
  uint8_t nonce[8];
  // Byte-split millis() with MSB first so the least-predictable bits
  // (low bytes, which change fastest) land at the end of each half.
  // Since the cipher's state accumulates, the unpredictable tail
  // poisons the keystream position for all subsequent bytes.
  nonce[0] = (uint8_t)(m1 >> 24); nonce[1] = (uint8_t)(m1 >> 16);
  nonce[2] = (uint8_t)(m1 >> 8);  nonce[3] = (uint8_t)(m1);
  
  unsigned long m2 = millis();
  nonce[4] = (uint8_t)(m2 >> 24); nonce[5] = (uint8_t)(m2 >> 16);
  nonce[6] = (uint8_t)(m2 >> 8);  nonce[7] = (uint8_t)(m2);

  // Send as length-prefixed encrypted frame
  TCPClientObj->write((uint8_t)0);
  TCPClientObj->write((uint8_t)8);
  for (uint8_t i = 0; i < 8; i++)
    TCPClientObj->write(cipher.encChar(nonce[i]));
  TCPClientObj->flush();
}









// ---- Main loop ------------------------------------------
void loop()
{
  // ---- WiFi check ----
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println(F("WiFi lost — reconnecting..."));
    WiFi.disconnect(true);
    WiFi.begin(ssid, wifiPassword);
    delay(5000);
    return;
  }

  // ---- TCP check ----
  if (!tcpClient.connected()) {
    tcpClient.stop();
    if (!connectToServer()) {
      delay(5000);
      return;
    }
  }

  // ---- Receive from server (non-blocking) ----
  receiveMessages();

  // ---- Periodic auto-send ----
  if (millis() - lastSendTime >= SEND_INTERVAL) {
    messageCount++;
    char msg[128];
    snprintf(msg, sizeof(msg),
             "Msg #%lu | Uptime: %lus | Heap: %lu | RSSI: %ddBm",
             (unsigned long)messageCount,
             (unsigned long)(millis() / 1000),
             (unsigned long)ESP.getFreeHeap(),
             WiFi.RSSI());

    Serial.print(F("[Sending] ")); Serial.println(msg);
    sendEncrypted(msg);
    lastSendTime = millis();
  }

  // ---- Forward Serial Monitor input to server ----
  String userInput = readSerialLine();
  if (userInput.length() > 0 && tcpClient.connected()) {
    Serial.print(F("[Sending] ")); Serial.println(userInput);
    sendEncrypted(userInput.c_str());
  }

  delay(10);
}

