var Buffer = require('buffer');

const cip = [211, 146, 235, 31, 245, 93, 129, 23];
const SC_KEY_LENGTH = 16;
const SC_MAX_SECRET = 15;

function StreamCipher(crypt_secret = null) {

  this.key = new Uint8Array(SC_KEY_LENGTH);
  this.key_len = SC_KEY_LENGTH;
  this.enc_c = 0;
  this.enc_i = 0;
  this.enc_state = 0;
  this.dec_c = 0;
  this.dec_i = 0;
  this.dec_state = 0;

  this.setKey = function (secret) {
    let secret_len = Math.min(secret.length, SC_MAX_SECRET);
    if (secret_len < 2) throw new Error("Secret length should be more than 2");

    // Initialize key with cip values
    for (let i = 0; i < SC_KEY_LENGTH; i++)
      this.key[i] = cip[i % 8];

    // Mix password in multiple passes for better diffusion
    for (let pass = 0; pass < 4; pass++) {
      for (let i = 0; i < SC_KEY_LENGTH; i++) {
        let s = secret.charCodeAt(i % secret_len) & 0xFF;
        this.key[i] = (this.key[i] ^ s) & 0xFF;
        this.key[i] = (this.key[i] + this.key[(i + 1) % SC_KEY_LENGTH]) & 0xFF;
        this.key[i] = (((this.key[i] << 3) | (this.key[i] >>> 5)) & 0xFF);
      }
    }

    this.key_len = SC_KEY_LENGTH;
    this.encStart();
    this.decStart();
  };

  this.encStart = function () {
    this.enc_c = this.key[0] % this.key_len;
    this.enc_i = this.key[1];
    this.enc_state = 0;
  };

  this.decStart = function () {
    this.dec_c = this.key[0] % this.key_len;
    this.dec_i = this.key[1];
    this.dec_state = 0;
  };

  this.encChar = function (inChar) {
    let char_c = (typeof inChar === 'string') ? inChar.charCodeAt(0) & 0xFF : inChar & 0xFF;

    this.enc_c = (this.enc_c + 1) % this.key_len;
    this.enc_i = (this.enc_i + 1) & 0xFF;

    // Generate keystream byte from key + internal state only
    let ks = (this.key[this.enc_c] + this.enc_i + this.enc_state) & 0xFF;
    ks = (ks ^ (((ks << 3) | (ks >>> 5)) & 0xFF)) & 0xFF;
    ks = (ks + cip[this.enc_i % 8]) & 0xFF;

    // Update state from keystream, NOT plaintext
    this.enc_state = (this.enc_state + ks) & 0xFF;

    let val = (char_c ^ ks) & 0xFF;
    let buf = Buffer.Buffer.allocUnsafe(1);
    buf.writeUInt8(val, 0);
    return buf;
  };

  this.decChar = function (bin_c) {
    if ((bin_c >= 0) && (bin_c <= 255)) {
      this.dec_c = (this.dec_c + 1) % this.key_len;
      this.dec_i = (this.dec_i + 1) & 0xFF;

      // Generate identical keystream byte
      let ks = (this.key[this.dec_c] + this.dec_i + this.dec_state) & 0xFF;
      ks = (ks ^ (((ks << 3) | (ks >>> 5)) & 0xFF)) & 0xFF;
      ks = (ks + cip[this.dec_i % 8]) & 0xFF;

      // Update state from keystream (same as enc)
      this.dec_state = (this.dec_state + ks) & 0xFF;

      return String.fromCharCode((bin_c ^ ks) & 0xFF);
    }
    return '';
  };

  this.encString = function (data_out) {
    let enc = Buffer.Buffer.allocUnsafe(data_out.length);
    for (let i = 0; i < data_out.length; i++)
      enc.writeUInt8(this.encChar(data_out[i]).readUInt8(0), i);
    return enc;
  };

  this.decString = function (data_in) {
    let dec = "";
    for (let i = 0; i < data_in.length; i++)
      dec += this.decChar(data_in[i]);
    return dec;
  };

  // Backward compatibility alias
  this.SetKey = this.setKey;

  if (crypt_secret) this.setKey(crypt_secret);
}


function test() {
  let crypt1 = new StreamCipher("mY_$ecret_keY");
  console.log(crypt1.decString(crypt1.encString('enc_abc123de%$!fg_test')));

  let crypt2 = new StreamCipher("aJ$uiYb98&#dIOD");
  console.log(crypt2.decString(crypt2.encString('enc_abc123de%$!fg_test')));

  console.log(crypt1.decString(crypt1.encString('enc_abc123de%$!fg_test1')));
  console.log(crypt2.decString(crypt2.encString('enc_abc123de%$!fg_test2')));

  // Cross-platform verification bytes
  let c = new StreamCipher("mY_$ecret_keY");
  let enc = c.encString("Hello123");
  console.log("Verify bytes:", Array.from(enc));
  // Expected: [202, 210, 1, 16, 20, 39, 199, 252]
}
//test();

module.exports = {
  StreamCipher
};
