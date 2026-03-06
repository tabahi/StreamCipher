/*
Basic internal encrypt and decrypt example using StreamCipher.
This demonstrates how to use the library for simple byte-by-byte encryption and decryption of strings, as well as streaming encryption of serial input.

https://github.com/tabahi/StreamCipher
*/


#include <StreamCipher.h>

StreamCipher cipher;

void setup() {
  Serial.begin(9600);
  cipher.setKey("mY_$ecret_keY");

  // Encrypt a string
  char msg[] = "Hello Arduino!";
  Serial.print("Original: ");
  Serial.println(msg);

  // Encrypt byte-by-byte
  cipher.encStart();
  Serial.print("Encrypted bytes: ");
  byte encrypted[sizeof(msg)];
  for (uint8_t i = 0; i < strlen(msg); i++) {
    encrypted[i] = cipher.encChar(msg[i]);
    Serial.print(encrypted[i]);
    Serial.print(" ");
  }
  Serial.println();

  // Decrypt byte-by-byte
  cipher.decStart();
  Serial.print("Decrypted: ");
  for (uint8_t i = 0; i < strlen(msg); i++) {
    char d = cipher.decChar(encrypted[i]);
    Serial.print(d);
  }
  Serial.println();
}

void loop() {
  // Streaming example: encrypt serial input char-by-char
  if (Serial.available()) {
    char c = Serial.read();
    byte enc = cipher.encChar(c);
    Serial.print("In: ");
    Serial.print(c);
    Serial.print(" -> Enc: ");
    Serial.println(enc);
  }
}
