#!/usr/bin/env python3
"""diffie_hellman - Diffie-Hellman key exchange simulation."""
import sys, random, hashlib

PRIMES = [
    (23, 5), (97, 5), (7919, 7), (104729, 6),
]

def mod_pow(base, exp, mod):
    result = 1
    base %= mod
    while exp > 0:
        if exp % 2 == 1:
            result = (result * base) % mod
        exp >>= 1
        base = (base * base) % mod
    return result

class DHKeyExchange:
    def __init__(self, p=None, g=None):
        if p is None:
            p, g = PRIMES[-1]
        self.p = p
        self.g = g

    def generate_private(self, rng=None):
        if rng is None:
            rng = random.SystemRandom()
        return rng.randint(2, self.p - 2)

    def public_key(self, private):
        return mod_pow(self.g, private, self.p)

    def shared_secret(self, their_public, my_private):
        return mod_pow(their_public, my_private, self.p)

    def derive_key(self, shared_secret):
        return hashlib.sha256(str(shared_secret).encode()).hexdigest()

def test():
    dh = DHKeyExchange(p=7919, g=7)
    rng = random.Random(42)
    a_priv = dh.generate_private(rng)
    b_priv = dh.generate_private(rng)
    a_pub = dh.public_key(a_priv)
    b_pub = dh.public_key(b_priv)
    assert a_pub != a_priv
    assert b_pub != b_priv
    secret_a = dh.shared_secret(b_pub, a_priv)
    secret_b = dh.shared_secret(a_pub, b_priv)
    assert secret_a == secret_b
    key_a = dh.derive_key(secret_a)
    key_b = dh.derive_key(secret_b)
    assert key_a == key_b
    assert len(key_a) == 64
    c_priv = dh.generate_private(rng)
    c_pub = dh.public_key(c_priv)
    secret_c = dh.shared_secret(a_pub, c_priv)
    assert secret_c != secret_a
    assert mod_pow(2, 10, 1000) == 24
    assert mod_pow(3, 13, 100) == 3**13 % 100
    print("All tests passed!")

if __name__ == "__main__":
    test() if "--test" in sys.argv else print("diffie_hellman: DH key exchange. Use --test")
