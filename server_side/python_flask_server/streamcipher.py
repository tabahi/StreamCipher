"""
StreamCipher — Python implementation
Matches the C++ (Arduino) and JavaScript versions byte-for-byte.
"""

_CIP = [211, 146, 235, 31, 245, 93, 129, 23]
SC_KEY_LENGTH = 16
SC_MAX_SECRET = 15


class StreamCipher:
    def __init__(self, secret=None):
        self.key = [0] * SC_KEY_LENGTH
        self.key_len = SC_KEY_LENGTH
        self.enc_c = 0
        self.enc_i = 0
        self.enc_state = 0
        self.dec_c = 0
        self.dec_i = 0
        self.dec_state = 0
        if secret:
            self.set_key(secret)

    # ---- key schedule ----
    def set_key(self, secret):
        secret_len = min(len(secret), SC_MAX_SECRET)
        if secret_len < 2:
            raise ValueError("Secret must be at least 2 characters")

        for i in range(SC_KEY_LENGTH):
            self.key[i] = _CIP[i % 8]

        for _ in range(4):
            for i in range(SC_KEY_LENGTH):
                s = ord(secret[i % secret_len]) & 0xFF
                self.key[i] = (self.key[i] ^ s) & 0xFF
                self.key[i] = (self.key[i] + self.key[(i + 1) % SC_KEY_LENGTH]) & 0xFF
                self.key[i] = ((self.key[i] << 3) | (self.key[i] >> 5)) & 0xFF

        self.key_len = SC_KEY_LENGTH
        self.enc_start()
        self.dec_start()

    # ---- state reset ----
    def enc_start(self):
        self.enc_c = self.key[0] % self.key_len
        self.enc_i = self.key[1]
        self.enc_state = 0

    def dec_start(self):
        self.dec_c = self.key[0] % self.key_len
        self.dec_i = self.key[1]
        self.dec_state = 0

    # ---- single-byte encrypt / decrypt ----
    def enc_char(self, c):
        if isinstance(c, str):
            c = ord(c) & 0xFF
        else:
            c = c & 0xFF

        self.enc_c = (self.enc_c + 1) % self.key_len
        self.enc_i = (self.enc_i + 1) & 0xFF

        ks = (self.key[self.enc_c] + self.enc_i + self.enc_state) & 0xFF
        ks = (ks ^ (((ks << 3) | (ks >> 5)) & 0xFF)) & 0xFF
        ks = (ks + _CIP[self.enc_i % 8]) & 0xFF

        self.enc_state = (self.enc_state + ks) & 0xFF
        return (c ^ ks) & 0xFF

    def dec_char(self, c):
        c = c & 0xFF

        self.dec_c = (self.dec_c + 1) % self.key_len
        self.dec_i = (self.dec_i + 1) & 0xFF

        ks = (self.key[self.dec_c] + self.dec_i + self.dec_state) & 0xFF
        ks = (ks ^ (((ks << 3) | (ks >> 5)) & 0xFF)) & 0xFF
        ks = (ks + _CIP[self.dec_i % 8]) & 0xFF

        self.dec_state = (self.dec_state + ks) & 0xFF
        return chr((c ^ ks) & 0xFF)

    # ---- string helpers ----
    def enc_string(self, text):
        return bytes(self.enc_char(ch) for ch in text)

    def dec_string(self, data):
        return "".join(self.dec_char(b) for b in data)


# ---- Self-test (matches JS expected output) ----
def _test():
    # Round-trip
    c1 = StreamCipher("mY_$ecret_keY")
    assert c1.dec_string(c1.enc_string("enc_abc123de%$!fg_test")) == "enc_abc123de%$!fg_test"

    c2 = StreamCipher("aJ$uiYb98&#dIOD")
    assert c2.dec_string(c2.enc_string("enc_abc123de%$!fg_test")) == "enc_abc123de%$!fg_test"

    # Cross-platform verification (must match JS & C++ output)
    cv = StreamCipher("mY_$ecret_keY")
    enc = cv.enc_string("Hello123")
    expected = [202, 210, 1, 16, 20, 39, 199, 252]
    assert list(enc) == expected, f"Got {list(enc)}, expected {expected}"

    print("All StreamCipher tests passed!")


if __name__ == "__main__":
    _test()
