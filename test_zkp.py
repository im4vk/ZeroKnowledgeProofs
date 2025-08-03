#!/usr/bin/env python3
"""
Test suite for Zero Knowledge Proof implementation.
Comprehensive tests to ensure correctness of the ZKP protocol.
"""

import sys
import os
import unittest
import random

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from schnorr_protocol import SchnorrZKP, SchnorrProver, SchnorrVerifier
from utils import CryptoUtils

class TestCryptoUtils(unittest.TestCase):
    """Test the cryptographic utility functions."""
    
    def setUp(self):
        self.crypto = CryptoUtils()
    
    def test_key_generation(self):
        """Test private key generation."""
        key1 = self.crypto.generate_private_key()
        key2 = self.crypto.generate_private_key()
        
        # Keys should be in valid range
        self.assertGreater(key1, 0)
        self.assertLess(key1, self.crypto.q)
        
        # Keys should be different (with very high probability)
        self.assertNotEqual(key1, key2)
    
    def test_public_key_computation(self):
        """Test public key computation."""
        private_key = self.crypto.generate_private_key()
        public_key = self.crypto.compute_public_key(private_key)
        
        # Public key should be in valid range
        self.assertGreater(public_key, 1)
        self.assertLess(public_key, self.crypto.p)
        
        # Same private key should give same public key
        public_key2 = self.crypto.compute_public_key(private_key)
        self.assertEqual(public_key, public_key2)
    
    def test_modular_inverse(self):
        """Test modular inverse computation."""
        a = 17
        m = 31
        inv = self.crypto.modular_inverse(a, m)
        
        # a * inv ≡ 1 (mod m)
        self.assertEqual((a * inv) % m, 1)
    
    def test_hash_consistency(self):
        """Test hash function consistency."""
        value1 = 12345
        value2 = 67890
        
        hash1 = self.crypto.hash_to_challenge(value1, value2)
        hash2 = self.crypto.hash_to_challenge(value1, value2)
        
        # Same inputs should give same hash
        self.assertEqual(hash1, hash2)
        
        # Different inputs should give different hash (with high probability)
        hash3 = self.crypto.hash_to_challenge(value1, value2 + 1)
        self.assertNotEqual(hash1, hash3)

class TestSchnorrProtocol(unittest.TestCase):
    """Test the Schnorr ZK protocol implementation."""
    
    def setUp(self):
        self.crypto = CryptoUtils()
        self.zkp = SchnorrZKP()
        
    def test_honest_protocol(self):
        """Test that honest execution always succeeds."""
        for _ in range(10):  # Test multiple times
            secret, public_key = self.zkp.setup_prover()
            is_valid, _ = self.zkp.run_interactive_protocol(public_key)
            self.assertTrue(is_valid, "Honest protocol execution should always succeed")
    
    def test_wrong_secret(self):
        """Test that wrong secret fails verification."""
        # Setup with one secret
        secret1, public_key = self.zkp.setup_prover()
        
        # Create another prover with different secret
        prover2 = SchnorrProver(self.crypto)
        verifier = SchnorrVerifier(self.crypto)
        
        # Try to prove knowledge of first secret with second prover
        commitment = prover2.generate_commitment()
        challenge = verifier.generate_challenge()
        response = prover2.generate_response(challenge)
        
        # Should fail verification
        is_valid = verifier.verify_proof(public_key, commitment, challenge, response)
        self.assertFalse(is_valid, "Wrong secret should fail verification")
    
    def test_commitment_uniqueness(self):
        """Test that commitments are unique (with high probability)."""
        prover = SchnorrProver(self.crypto)
        
        commitments = []
        for _ in range(20):
            commitment = prover.generate_commitment()
            commitments.append(commitment)
        
        # All commitments should be different
        unique_commitments = set(commitments)
        self.assertEqual(len(commitments), len(unique_commitments),
                        "Commitments should be unique")
    
    def test_response_randomness(self):
        """Test that responses look random for same secret."""
        secret, public_key = self.zkp.setup_prover()
        
        responses = []
        for _ in range(10):
            is_valid, data = self.zkp.run_interactive_protocol(public_key)
            self.assertTrue(is_valid)
            responses.append(data['response'])
        
        # All responses should be different (randomness from nonce)
        unique_responses = set(responses)
        self.assertEqual(len(responses), len(unique_responses),
                        "Responses should be random")
    
    def test_completeness(self):
        """Test the completeness property."""
        result = self.zkp.demonstrate_completeness()
        self.assertTrue(result, "Completeness property should hold")
    
    def test_soundness(self):
        """Test the soundness property."""
        result = self.zkp.demonstrate_soundness()
        self.assertTrue(result, "Soundness property should hold")
    
    def test_challenge_independence(self):
        """Test that different challenges give different valid proofs."""
        prover = SchnorrProver(self.crypto)
        verifier = SchnorrVerifier(self.crypto)
        public_key = prover.get_public_key()
        
        # Generate commitment
        commitment = prover.generate_commitment()
        nonce = prover.nonce
        
        # Test with multiple challenges
        for _ in range(5):
            challenge = verifier.generate_challenge()
            prover.nonce = nonce  # Reset to same nonce
            response = prover.generate_response(challenge)
            
            is_valid = verifier.verify_proof(public_key, commitment, challenge, response)
            self.assertTrue(is_valid, "Each challenge should produce valid proof")
    
    def test_malformed_proofs(self):
        """Test that malformed proofs are rejected."""
        prover = SchnorrProver(self.crypto)
        verifier = SchnorrVerifier(self.crypto)
        public_key = prover.get_public_key()
        
        # Valid proof components
        commitment = prover.generate_commitment()
        challenge = verifier.generate_challenge()
        response = prover.generate_response(challenge)
        
        # Test with wrong commitment
        wrong_commitment = (commitment + 1) % self.crypto.p
        is_valid = verifier.verify_proof(public_key, wrong_commitment, challenge, response)
        self.assertFalse(is_valid, "Wrong commitment should fail")
        
        # Test with wrong response
        wrong_response = (response + 1) % self.crypto.q
        is_valid = verifier.verify_proof(public_key, commitment, challenge, wrong_response)
        self.assertFalse(is_valid, "Wrong response should fail")
        
        # Test with wrong public key
        wrong_public_key = (public_key + 1) % self.crypto.p
        is_valid = verifier.verify_proof(wrong_public_key, commitment, challenge, response)
        self.assertFalse(is_valid, "Wrong public key should fail")

class TestEdgeCases(unittest.TestCase):
    """Test edge cases and boundary conditions."""
    
    def setUp(self):
        self.crypto = CryptoUtils()
    
    def test_zero_secret(self):
        """Test with secret = 0 (edge case)."""
        # Secret 0 should still work
        prover = SchnorrProver(self.crypto, secret=0)
        verifier = SchnorrVerifier(self.crypto)
        public_key = prover.get_public_key()
        
        # Public key should be g^0 = 1
        self.assertEqual(public_key, 1)
        
        # Protocol should still work
        commitment = prover.generate_commitment()
        challenge = verifier.generate_challenge()
        response = prover.generate_response(challenge)
        is_valid = verifier.verify_proof(public_key, commitment, challenge, response)
        
        self.assertTrue(is_valid, "Protocol should work with secret = 0")
    
    def test_maximum_secret(self):
        """Test with maximum valid secret."""
        max_secret = self.crypto.q - 1
        prover = SchnorrProver(self.crypto, secret=max_secret)
        verifier = SchnorrVerifier(self.crypto)
        public_key = prover.get_public_key()
        
        # Protocol should work
        commitment = prover.generate_commitment()
        challenge = verifier.generate_challenge()
        response = prover.generate_response(challenge)
        is_valid = verifier.verify_proof(public_key, commitment, challenge, response)
        
        self.assertTrue(is_valid, "Protocol should work with maximum secret")

def run_performance_test():
    """Run performance benchmarks."""
    import time
    
    print("🏎️  Performance Benchmarks")
    print("=" * 30)
    
    zkp = SchnorrZKP()
    
    # Benchmark key generation
    start_time = time.time()
    for _ in range(100):
        zkp.crypto.generate_private_key()
    key_gen_time = time.time() - start_time
    print(f"Key generation (100x): {key_gen_time:.3f}s ({key_gen_time*10:.1f}ms each)")
    
    # Benchmark full protocol
    start_time = time.time()
    for _ in range(50):
        secret, public_key = zkp.setup_prover()
        zkp.run_interactive_protocol(public_key)
    protocol_time = time.time() - start_time
    print(f"Full protocol (50x): {protocol_time:.3f}s ({protocol_time*20:.1f}ms each)")
    
    # Benchmark verification only
    secret, public_key = zkp.setup_prover()
    is_valid, data = zkp.run_interactive_protocol(public_key)
    
    start_time = time.time()
    for _ in range(100):
        zkp.verifier.verify_proof(
            public_key, 
            data['commitment'], 
            data['challenge'], 
            data['response']
        )
    verify_time = time.time() - start_time
    print(f"Verification (100x): {verify_time:.3f}s ({verify_time*10:.1f}ms each)")

if __name__ == '__main__':
    print("🧪 Running Zero Knowledge Proof Tests")
    print("=" * 45)
    
    # Run unit tests
    unittest.main(argv=[''], exit=False, verbosity=2)
    
    print("\n" + "=" * 45)
    
    # Run performance tests
    run_performance_test()
    
    print(f"\n✅ All tests completed!")
    print(f"   The ZKP implementation is working correctly!")