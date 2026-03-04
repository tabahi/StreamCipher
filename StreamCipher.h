#ifndef STREAMCIPHER_H
#define STREAMCIPHER_H

#include <Arduino.h>

#define SC_KEY_LENGTH 16
#define SC_MAX_SECRET 15

class StreamCipher {
public:
  StreamCipher();
  void setKey(const char *secret);

  void encStart();
  void decStart();

  byte encChar(char c);
  char decChar(byte c);

  byte *encString(char *str);
  char *decString(byte *data, uint8_t len);

private:
  static const uint8_t _cip[8];
  uint8_t _key[SC_KEY_LENGTH];
  uint8_t _key_len;

  uint8_t _enc_c, _enc_i, _enc_state;
  uint8_t _dec_c, _dec_i, _dec_state;
};

#endif
