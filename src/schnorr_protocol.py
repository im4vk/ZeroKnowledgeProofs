"""
Schnorr Zero-Knowledge Proof Protocol Implementation

This module implements the Schnorr protocol, which allows a prover to demonstrate
knowledge of a discrete logarithm without revealing it.

The protocol proves: "I know x such that g^x = y (mod p)" without revealing x.

Protocol Steps:
1. Setup: Public parameters (p, g, y) where y = g^x mod p
2. Commitment: Prover sends r = g^k mod p for random k
3. Challenge: Verifier sends random challenge c
4. Response: Prover sends s = k + cx mod q
5. Verification: Verifier checks if g^s = r * y^c mod p
"""

from typing import Tuple, Optional
try:
    from .utils import CryptoUtils, format_large_number
except ImportError:
    from utils import CryptoUtils, format_large_number

class SchnorrProver:
    """The prover in the Schnorr protocol who knows the secret."""
    
    def __init__(self, crypto_utils: CryptoUtils, secret: Optional[int] = None):
        self.crypto = crypto_utils
        self.secret = secret if secret is not None else self.crypto.generate_private_key()
        self.public_key = self.crypto.compute_public_key(self.secret)
        self.nonce = None
        self.commitment = None
    
    def generate_commitment(self) -> int:
        """
        Step 1: Generate commitment r = g^k mod p
        This hides the secret while committing to a value.
        """
        self.nonce = self.crypto.generate_random_nonce()
        self.commitment = pow(self.crypto.g, self.nonce, self.crypto.p)
        return self.commitment
    
    def generate_response(self, challenge: int) -> int:
        """
        Step 3: Generate response s = k + cx mod q
        This allows verification without revealing the secret.
        """
        if self.nonce is None:
            raise ValueError("Must generate commitment first")
        
        # s = k + c*x mod q
        response = (self.nonce + challenge * self.secret) % self.crypto.q
        return response
    
    def get_public_key(self) -> int:
        """Return the public key y = g^x mod p."""
        return self.public_key

class SchnorrVerifier:
    """The verifier in the Schnorr protocol who checks the proof."""
    
    def __init__(self, crypto_utils: CryptoUtils):
        self.crypto = crypto_utils
    
    def generate_challenge(self) -> int:
        """
        Step 2: Generate random challenge c
        This ensures the prover cannot pre-compute responses.
        """
        return self.crypto.generate_random_nonce()
    
    def verify_proof(self, public_key: int, commitment: int, challenge: int, response: int) -> bool:
        """
        Step 4: Verify the proof by checking g^s = r * y^c mod p
        
        If the prover knows x such that y = g^x, then:
        - s = k + cx
        - g^s = g^(k + cx) = g^k * g^(cx) = r * (g^x)^c = r * y^c
        """
        # Calculate left side: g^s mod p
        left_side = pow(self.crypto.g, response, self.crypto.p)
        
        # Calculate right side: r * y^c mod p
        y_to_c = pow(public_key, challenge, self.crypto.p)
        right_side = (commitment * y_to_c) % self.crypto.p
        
        return left_side == right_side

class SchnorrZKP:
    """Complete Schnorr Zero-Knowledge Proof system."""
    
    def __init__(self):
        self.crypto = CryptoUtils()
        self.prover = None
        self.verifier = SchnorrVerifier(self.crypto)
    
    def setup_prover(self, secret: Optional[int] = None) -> Tuple[int, int]:
        """Setup prover with optional secret. Returns (secret, public_key)."""
        self.prover = SchnorrProver(self.crypto, secret)
        return self.prover.secret, self.prover.get_public_key()
    
    def run_interactive_protocol(self, public_key: int) -> Tuple[bool, dict]:
        """
        Run the complete interactive Schnorr protocol.
        Returns (verification_result, protocol_data).
        """
        if self.prover is None:
            raise ValueError("Prover must be setup first")
        
        # Step 1: Prover generates commitment
        commitment = self.prover.generate_commitment()
        
        # Step 2: Verifier generates challenge
        challenge = self.verifier.generate_challenge()
        
        # Step 3: Prover generates response
        response = self.prover.generate_response(challenge)
        
        # Step 4: Verifier checks proof
        is_valid = self.verifier.verify_proof(public_key, commitment, challenge, response)
        
        protocol_data = {
            'commitment': commitment,
            'challenge': challenge,
            'response': response,
            'public_key': public_key,
            'is_valid': is_valid
        }
        
        return is_valid, protocol_data
    
    def demonstrate_completeness(self) -> bool:
        """
        Demonstrate COMPLETENESS: If the statement is true and both parties
        follow the protocol honestly, the verifier will always accept.
        """
        print("\n🔍 DEMONSTRATING COMPLETENESS")
        print("   If Alice knows the secret, Bob will always accept her proof...")
        
        # Honest prover with the real secret
        secret, public_key = self.setup_prover()
        is_valid, data = self.run_interactive_protocol(public_key)
        
        print(f"   ✅ Honest proof verification: {'ACCEPTED' if is_valid else 'REJECTED'}")
        return is_valid
    
    def demonstrate_soundness(self) -> bool:
        """
        Demonstrate SOUNDNESS: If the statement is false, no cheating prover
        can convince the verifier except with negligible probability.
        """
        print("\n🛡️  DEMONSTRATING SOUNDNESS")
        print("   If Alice doesn't know the secret, she cannot convince Bob...")
        
        # Setup prover with correct secret first
        secret, public_key = self.setup_prover()
        
        # Now create a fake prover who doesn't know the secret but tries to cheat
        fake_prover = SchnorrProver(self.crypto, secret=None)  # Different secret
        
        # Try to prove knowledge of the original secret (which fake prover doesn't know)
        commitment = fake_prover.generate_commitment()
        challenge = self.verifier.generate_challenge()
        
        # Fake prover generates response with wrong secret
        fake_response = fake_prover.generate_response(challenge)
        
        # Verification should fail
        is_valid = self.verifier.verify_proof(public_key, commitment, challenge, fake_response)
        
        print(f"   ❌ Cheating proof verification: {'ACCEPTED' if is_valid else 'REJECTED'}")
        return not is_valid  # We want this to be False (rejected)
    
    def demonstrate_zero_knowledge(self) -> dict:
        """
        Demonstrate ZERO-KNOWLEDGE: The verifier learns nothing about the secret
        beyond the fact that the prover knows it.
        """
        print("\n🕵️  DEMONSTRATING ZERO-KNOWLEDGE")
        print("   Bob learns nothing about Alice's secret, only that she knows it...")
        
        secret, public_key = self.setup_prover()
        
        # Run protocol multiple times - responses should look random
        executions = []
        for i in range(3):
            is_valid, data = self.run_interactive_protocol(public_key)
            executions.append({
                'round': i + 1,
                'commitment': data['commitment'],
                'challenge': data['challenge'],
                'response': data['response'],
                'valid': is_valid
            })
        
        print("   Multiple protocol executions with same secret:")
        for exec_data in executions:
            print(f"   Round {exec_data['round']}: "
                  f"response = {format_large_number(exec_data['response'], 10)} "
                  f"({'✅' if exec_data['valid'] else '❌'})")
        
        print("   🔒 The responses look random - no information about the secret is leaked!")
        
        return {
            'secret': secret,
            'public_key': public_key,
            'executions': executions
        }