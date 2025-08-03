"""
Utility functions for Zero Knowledge Proof demonstrations.
This module provides cryptographic primitives and helper functions.
"""

import hashlib
import secrets
from typing import Tuple

class CryptoUtils:
    """Cryptographic utilities for ZKP operations."""
    
    def __init__(self):
        # Using a smaller safe prime p where p = 2q + 1 and q is also prime
        # This is a well-known 1024-bit safe prime for educational purposes
        # RFC 3526 - 1024-bit MODP Group
        self.p = int("""
        FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74
        020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437
        4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
        EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05
        98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB
        9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF
        """.replace('\n', '').replace(' ', ''), 16)
        
        # Generator g (primitive root modulo p)
        self.g = 2
        
        # Order of the subgroup (q = (p-1)/2)
        self.q = (self.p - 1) // 2
    
    def generate_private_key(self) -> int:
        """Generate a random private key in the range [1, q-1]."""
        return secrets.randbelow(self.q - 1) + 1
    
    def compute_public_key(self, private_key: int) -> int:
        """Compute public key from private key: g^x mod p."""
        return pow(self.g, private_key, self.p)
    
    def generate_random_nonce(self) -> int:
        """Generate a random nonce for the protocol."""
        return secrets.randbelow(self.q - 1) + 1
    
    def hash_to_challenge(self, *values) -> int:
        """
        Hash multiple values to create a challenge.
        This is the Fiat-Shamir transform for non-interactive proofs.
        """
        hasher = hashlib.sha256()
        for value in values:
            hasher.update(str(value).encode('utf-8'))
        hash_bytes = hasher.digest()
        # Convert to integer and reduce modulo q
        hash_int = int.from_bytes(hash_bytes, byteorder='big')
        return hash_int % self.q
    
    def modular_inverse(self, a: int, m: int) -> int:
        """Compute modular inverse using extended Euclidean algorithm."""
        def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y
        
        gcd, x, _ = extended_gcd(a % m, m)
        if gcd != 1:
            raise ValueError(f"Modular inverse of {a} mod {m} does not exist")
        return (x % m + m) % m

def format_large_number(n: int, max_digits: int = 20) -> str:
    """Format large numbers for display, showing first and last digits."""
    s = str(n)
    if len(s) <= max_digits:
        return s
    mid = max_digits // 2 - 2
    return f"{s[:mid]}...{s[-mid:]}"

def print_separator(title: str = ""):
    """Print a decorative separator with optional title."""
    width = 80
    if title:
        padding = (width - len(title) - 2) // 2
        print("=" * padding + f" {title} " + "=" * padding)
    else:
        print("=" * width)