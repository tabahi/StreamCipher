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
 */

#include <WiFi.h>
#include <StreamCipher.h>

// ===== Configuration — edit these to match your setup =====
const char*    ssid         = "WiFi_Name";      // Your WiFi SSID
const char*    wifiPassword = "WiFi_Pass";      // Your WiFi password
const char*    serverIP     = "192.168.137.1";  // Server IP address (default Windows hotspot)
const uint16_t serverPort   = 2096;             // TCP port (match server)
const char*    sharedSecret = "mY_$ecret_keY"; // Encryption key (match server)

const unsigned long SEND_INTERVAL = 10000; // Auto-send every 10 seconds
// ==========================================================

StreamCipher cipher;
WiFiClient   tcpClient;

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

// ---- Connect (or reconnect) to the TCP server -----------
bool connectToServer()
{
  Serial.printf("Connecting to %s:%d ... ", serverIP, serverPort);

  if (tcpClient.connect(serverIP, serverPort)) {
    Serial.println(F("Connected!"));

    // Reset cipher & receive state for the new connection
    cipher.encStart();
    cipher.decStart();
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

