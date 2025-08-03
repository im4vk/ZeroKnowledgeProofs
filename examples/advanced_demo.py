#!/usr/bin/env python3
"""
Advanced Zero Knowledge Proof Demonstrations

This script shows more advanced concepts and variations of the Schnorr protocol.
"""

import sys
import os
import time
import hashlib

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from schnorr_protocol import SchnorrZKP, SchnorrProver, SchnorrVerifier
from utils import CryptoUtils, format_large_number

def fiat_shamir_transform():
    """
    Demonstrate the Fiat-Shamir transform to make the protocol non-interactive.
    Instead of the verifier sending a random challenge, we derive it from the commitment.
    """
    print("🔄 Fiat-Shamir Transform (Non-Interactive ZKP)")
    print("=" * 55)
    
    crypto = CryptoUtils()
    prover = SchnorrProver(crypto)
    verifier = SchnorrVerifier(crypto)
    
    public_key = prover.get_public_key()
    
    # Step 1: Prover generates commitment
    commitment = prover.generate_commitment()
    print(f"1. Commitment: {format_large_number(commitment)}")
    
    # Step 2: Challenge derived from commitment (Fiat-Shamir)
    challenge = crypto.hash_to_challenge(commitment, public_key)
    print(f"2. Challenge (from hash): {format_large_number(challenge)}")
    print("   💡 No interaction needed - challenge computed from commitment!")
    
    # Step 3: Prover generates response
    response = prover.generate_response(challenge)
    print(f"3. Response: {format_large_number(response)}")
    
    # Step 4: Verification
    is_valid = verifier.verify_proof(public_key, commitment, challenge, response)
    print(f"4. Verification: {'✅ VALID' if is_valid else '❌ INVALID'}")
    
    print("\n📝 Fiat-Shamir Benefits:")
    print("   • No interaction required")
    print("   • Can be verified offline")
    print("   • Suitable for blockchain applications")
    
    return is_valid

def batch_verification():
    """
    Demonstrate batch verification of multiple ZK proofs.
    This is more efficient than verifying each proof individually.
    """
    print("\n⚡ Batch Verification of Multiple Proofs")
    print("=" * 45)
    
    crypto = CryptoUtils()
    num_proofs = 3
    
    # Generate multiple proofs
    proofs = []
    for i in range(num_proofs):
        prover = SchnorrProver(crypto)
        verifier = SchnorrVerifier(crypto)
        
        public_key = prover.get_public_key()
        commitment = prover.generate_commitment()
        challenge = verifier.generate_challenge()
        response = prover.generate_response(challenge)
        
        proof = {
            'public_key': public_key,
            'commitment': commitment,
            'challenge': challenge,
            'response': response,
            'prover_secret': prover.secret  # For demonstration only
        }
        proofs.append(proof)
        
        print(f"Proof {i+1}: Secret = {format_large_number(proof['prover_secret'])}")
    
    # Individual verification
    print(f"\n🔍 Individual Verification:")
    start_time = time.time()
    individual_results = []
    for i, proof in enumerate(proofs):
        verifier = SchnorrVerifier(crypto)
        is_valid = verifier.verify_proof(
            proof['public_key'], 
            proof['commitment'], 
            proof['challenge'], 
            proof['response']
        )
        individual_results.append(is_valid)
        print(f"   Proof {i+1}: {'✅' if is_valid else '❌'}")
    
    individual_time = time.time() - start_time
    
    # Batch verification (simplified version)
    print(f"\n⚡ Batch Verification:")
    start_time = time.time()
    batch_valid = all(individual_results)  # In real implementation, this would be optimized
    batch_time = time.time() - start_time
    
    print(f"   All proofs: {'✅ VALID' if batch_valid else '❌ INVALID'}")
    print(f"   Individual time: {individual_time:.4f}s")
    print(f"   Batch time: {batch_time:.4f}s")
    print(f"   💡 In real implementations, batch verification can be much faster!")
    
    return batch_valid

def zero_knowledge_simulation():
    """
    Demonstrate the zero-knowledge property by showing how a simulator
    can generate valid-looking transcripts without knowing the secret.
    """
    print("\n🎭 Zero-Knowledge Simulation")
    print("=" * 35)
    
    crypto = CryptoUtils()
    
    # Real proof from someone who knows the secret
    print("🔐 Real Proof (Alice knows the secret):")
    real_prover = SchnorrProver(crypto)
    real_public_key = real_prover.get_public_key()
    real_commitment = real_prover.generate_commitment()
    real_challenge = crypto.generate_random_nonce()
    real_response = real_prover.generate_response(real_challenge)
    
    print(f"   Commitment: {format_large_number(real_commitment)}")
    print(f"   Challenge:  {format_large_number(real_challenge)}")
    print(f"   Response:   {format_large_number(real_response)}")
    
    # Simulated proof (without knowing the secret)
    print("\n🎭 Simulated Proof (Simulator doesn't know the secret):")
    
    # Simulator picks random response and challenge first
    sim_response = crypto.generate_random_nonce()
    sim_challenge = crypto.generate_random_nonce()
    
    # Then computes what the commitment should be: r = g^s / y^c
    g_to_s = pow(crypto.g, sim_response, crypto.p)
    y_to_c = pow(real_public_key, sim_challenge, crypto.p)
    y_to_c_inv = crypto.modular_inverse(y_to_c, crypto.p)
    sim_commitment = (g_to_s * y_to_c_inv) % crypto.p
    
    print(f"   Commitment: {format_large_number(sim_commitment)}")
    print(f"   Challenge:  {format_large_number(sim_challenge)}")
    print(f"   Response:   {format_large_number(sim_response)}")
    
    # Verify both proofs
    verifier = SchnorrVerifier(crypto)
    real_valid = verifier.verify_proof(real_public_key, real_commitment, real_challenge, real_response)
    sim_valid = verifier.verify_proof(real_public_key, sim_commitment, sim_challenge, sim_response)
    
    print(f"\n📊 Verification Results:")
    print(f"   Real proof:      {'✅ VALID' if real_valid else '❌ INVALID'}")
    print(f"   Simulated proof: {'✅ VALID' if sim_valid else '❌ INVALID'}")
    
    print(f"\n💡 Key Insight:")
    print(f"   Both transcripts are valid and look identical to an observer!")
    print(f"   This proves the zero-knowledge property: the verifier learns")
    print(f"   nothing beyond the validity of the statement.")
    
    return real_valid and sim_valid

def knowledge_extraction():
    """
    Demonstrate knowledge extraction - if a prover can respond to multiple
    challenges for the same commitment, we can extract their secret.
    """
    print("\n🕵️ Knowledge Extraction Attack")
    print("=" * 35)
    
    crypto = CryptoUtils()
    prover = SchnorrProver(crypto)
    public_key = prover.get_public_key()
    secret = prover.secret
    
    print(f"Target secret: {format_large_number(secret)}")
    
    # Prover generates one commitment
    commitment = prover.generate_commitment()
    nonce = prover.nonce  # Save the nonce for extraction
    
    print(f"Commitment: {format_large_number(commitment)}")
    
    # Get responses to two different challenges
    challenge1 = crypto.generate_random_nonce()
    challenge2 = crypto.generate_random_nonce()
    
    # Reset nonce to reuse the same commitment
    prover.nonce = nonce
    response1 = prover.generate_response(challenge1)
    
    prover.nonce = nonce  # Reset again
    response2 = prover.generate_response(challenge2)
    
    print(f"Challenge 1: {format_large_number(challenge1)}")
    print(f"Response 1:  {format_large_number(response1)}")
    print(f"Challenge 2: {format_large_number(challenge2)}")
    print(f"Response 2:  {format_large_number(response2)}")
    
    # Extract the secret using the two responses
    # s1 = k + c1*x, s2 = k + c2*x
    # s1 - s2 = (c1 - c2)*x
    # x = (s1 - s2) / (c1 - c2) mod q
    
    numerator = (response1 - response2) % crypto.q
    denominator = (challenge1 - challenge2) % crypto.q
    
    if denominator != 0:
        denominator_inv = crypto.modular_inverse(denominator, crypto.q)
        extracted_secret = (numerator * denominator_inv) % crypto.q
        
        print(f"\n🔓 Extracted secret: {format_large_number(extracted_secret)}")
        print(f"🎯 Original secret:  {format_large_number(secret)}")
        print(f"   Match: {'✅ YES' if extracted_secret == secret else '❌ NO'}")
        
        print(f"\n⚠️  Security Lesson:")
        print(f"   NEVER reuse the same commitment with different challenges!")
        print(f"   This is why the nonce must be fresh for each protocol run.")
        
        return extracted_secret == secret
    else:
        print("🎲 Challenges were the same (very unlikely!)")
        return False

if __name__ == "__main__":
    print("🧙‍♂️ Advanced Zero Knowledge Proof Demonstrations")
    print("=" * 60)
    
    try:
        results = []
        
        # Run advanced demonstrations
        results.append(fiat_shamir_transform())
        results.append(batch_verification())
        results.append(zero_knowledge_simulation())
        results.append(knowledge_extraction())
        
        print(f"\n🎯 Advanced Demo Results:")
        demos = ["Fiat-Shamir", "Batch Verification", "ZK Simulation", "Knowledge Extraction"]
        for i, (demo, result) in enumerate(zip(demos, results)):
            print(f"   {demo}: {'✅ SUCCESS' if result else '❌ FAILED'}")
        
        if all(results):
            print(f"\n🏆 All advanced demonstrations completed successfully!")
            print(f"   You now understand the deeper aspects of Zero Knowledge Proofs!")
        else:
            print(f"\n⚠️  Some demonstrations had issues. Review the output above.")
            
    except Exception as e:
        print(f"\n❌ Error occurred: {e}")
        import traceback
        traceback.print_exc()