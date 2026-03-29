#!/usr/bin/env python3
"""diffie_hellman - Diffie-Hellman key exchange simulation."""
import sys, random

# Small safe prime for testing (real usage needs 2048+ bit)
P = 0xFFFFFFFFFFFFFFC5  # large-ish prime
G = 2

def gen_private(bits=64):
    return random.getrandbits(bits)

def gen_public(private, p=P, g=G):
    return pow(g, private, p)

def compute_shared(their_public, my_private, p=P):
    return pow(their_public, my_private, p)

def key_exchange(bits=64):
    a = gen_private(bits)
    b = gen_private(bits)
    A = gen_public(a)
    B = gen_public(b)
    sa = compute_shared(B, a)
    sb = compute_shared(A, b)
    return sa, sb, a, b, A, B

def test():
    random.seed(42)
    sa, sb, a, b, A, B = key_exchange()
    assert sa == sb  # shared secret matches
    assert A != a and B != b  # public != private
    # Different private keys give different publics
    c = gen_private()
    C = gen_public(c)
    assert C != A  # (almost certainly)
    # Verify manually
    assert pow(G, a, P) == A
    assert pow(A, b, P) == sa
    print("diffie_hellman: all tests passed")

if __name__ == "__main__":
    test() if "--test" in sys.argv else print("Usage: diffie_hellman.py --test")
