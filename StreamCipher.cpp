#include "StreamCipher.h"

// _cip is a secondary constant used in key mixing and keystream generation. It is not secret, but should be non-obvious to make attacks harder if the key is weak.
// For stronger security, _cip values can be changed if desired, but must be the same for both encryption and decryption. 
const uint8_t StreamCipher::_cip[8] = {211, 146, 235, 31, 245, 93, 129, 23};

StreamCipher::StreamCipher()
{
  _key_len = SC_KEY_LENGTH;
  _enc_c = 0;
  _enc_i = 0;
  _enc_state = 0;
  _dec_c = 0;
  _dec_i = 0;
  _dec_state = 0;
  memset(_key, 0, SC_KEY_LENGTH);
}

void StreamCipher::setKey(const char *secret)
{
  // Measure secret length (capped at SC_MAX_SECRET)
  uint8_t secret_len = 0;
  for (uint8_t i = 0; i < SC_MAX_SECRET; i++)
  {
    if (secret[i] == '\0')
      break;
    secret_len++;
  }
  if (secret_len < 2)
    return; // Key too short

  // Initialize key buffer with cip values
  for (uint8_t i = 0; i < SC_KEY_LENGTH; i++)
    _key[i] = _cip[i % 8];

  // Mix password in multiple passes for better diffusion
  for (uint8_t pass = 0; pass < 4; pass++)
  {
    for (uint8_t i = 0; i < SC_KEY_LENGTH; i++)
    {
      uint8_t s = (uint8_t)secret[i % secret_len];
      _key[i] ^= s;
      _key[i] += _key[(i + 1) % SC_KEY_LENGTH];
      _key[i] = (_key[i] << 3) | (_key[i] >> 5); // rotate left 3
    }
  }

  _key_len = SC_KEY_LENGTH;
  encStart();
  decStart();
}

void StreamCipher::encStart()
{
  _enc_c = _key[0] % _key_len;
  _enc_i = _key[1];
  _enc_state = 0;
}



void StreamCipher::decStart()
{
  _dec_c = _key[0] % _key_len;
  _dec_i = _key[1];
  _dec_state = 0;
}

byte StreamCipher::encChar(char c)
{
  _enc_c = (_enc_c + 1) % _key_len;
  _enc_i++;

  // Generate keystream byte from key + internal state only
  uint8_t ks = _key[_enc_c] + _enc_i + _enc_state;
  ks ^= (ks << 3) | (ks >> 5);
  ks += _cip[_enc_i % 8];

  // Update state from keystream, NOT plaintext
  _enc_state += ks;

  return (byte)(c ^ ks);
}

char StreamCipher::decChar(byte c)
{
  _dec_c = (_dec_c + 1) % _key_len;
  _dec_i++;

  // Generate identical keystream byte
  uint8_t ks = _key[_dec_c] + _dec_i + _dec_state;
  ks ^= (ks << 3) | (ks >> 5);
  ks += _cip[_dec_i % 8];

  // Update state from keystream (same as enc)
  _dec_state += ks;

  return (char)(c ^ ks);
}

byte *StreamCipher::encString(char *str)
{
  uint8_t len = 0;
  for (uint8_t i = 0; i < 255; i++)
  {
    if (str[i] == '\0')
      break;
    len++;
  }

  byte *ret = (byte *)malloc((len * sizeof(byte)) + 1);
  for (uint8_t i = 0; i < len; i++)
  {
    ret[i] = encChar(str[i]);
  }
  ret[len] = '\0';
  return ret;
}

char *StreamCipher::decString(byte *data, uint8_t len)
{
  char *ret = (char *)malloc(len + 1);
  for (uint8_t i = 0; i < len; i++)
  {
    ret[i] = decChar(data[i]);
  }
  ret[len] = '\0';
  return ret;
}
