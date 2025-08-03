#!/usr/bin/env python3
"""
Basic Usage Example for Zero Knowledge Proof Demo

This script shows how to use the ZKP components programmatically
without the interactive interface.
"""

import sys
import os

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from schnorr_protocol import SchnorrZKP
from utils import format_large_number

def basic_zkp_example():
    """Demonstrate basic ZKP usage."""
    print("🔬 Basic Zero Knowledge Proof Example")
    print("=" * 50)
    
    # Create ZKP instance
    zkp = SchnorrZKP()
    
    # Setup prover with a secret
    secret, public_key = zkp.setup_prover()
    
    print(f"Secret (kept private): {format_large_number(secret)}")
    print(f"Public key: {format_large_number(public_key)}")
    
    # Run the protocol
    is_valid, protocol_data = zkp.run_interactive_protocol(public_key)
    
    print(f"\nProtocol execution:")
    print(f"  Commitment: {format_large_number(protocol_data['commitment'])}")
    print(f"  Challenge:  {format_large_number(protocol_data['challenge'])}")
    print(f"  Response:   {format_large_number(protocol_data['response'])}")
    print(f"  Result:     {'✅ VERIFIED' if is_valid else '❌ FAILED'}")
    
    return is_valid

def demonstrate_properties():
    """Demonstrate the three ZKP properties."""
    print("\n🧪 Testing ZKP Properties")
    print("=" * 50)
    
    zkp = SchnorrZKP()
    
    # Test completeness
    print("Testing Completeness...")
    completeness = zkp.demonstrate_completeness()
    
    # Test soundness  
    print("Testing Soundness...")
    soundness = zkp.demonstrate_soundness()
    
    # Test zero-knowledge
    print("Testing Zero-Knowledge...")
    zk_data = zkp.demonstrate_zero_knowledge()
    
    print(f"\nResults:")
    print(f"  Completeness: {'✅ PASSED' if completeness else '❌ FAILED'}")
    print(f"  Soundness:    {'✅ PASSED' if soundness else '❌ FAILED'}")
    print(f"  Zero-Knowledge: ✅ DEMONSTRATED")
    
    return completeness and soundness

def multiple_executions():
    """Show multiple protocol executions with the same secret."""
    print("\n🔄 Multiple Protocol Executions")
    print("=" * 50)
    
    zkp = SchnorrZKP()
    secret, public_key = zkp.setup_prover()
    
    print(f"Using same secret: {format_large_number(secret)}")
    print(f"Public key: {format_large_number(public_key)}")
    
    results = []
    for i in range(5):
        is_valid, data = zkp.run_interactive_protocol(public_key)
        results.append((is_valid, data['response']))
        print(f"  Execution {i+1}: Response = {format_large_number(data['response'])} "
              f"({'✅' if is_valid else '❌'})")
    
    print(f"\nAll executions valid: {all(r[0] for r in results)}")
    print("Notice: Responses are different each time (randomized) but all verify!")
    
    return all(r[0] for r in results)

if __name__ == "__main__":
    print("🧙‍♀️ Zero Knowledge Proof - Basic Usage Examples")
    print("=" * 60)
    
    try:
        # Run examples
        basic_valid = basic_zkp_example()
        properties_valid = demonstrate_properties() 
        multiple_valid = multiple_executions()
        
        print(f"\n🎯 Overall Results:")
        print(f"  Basic usage: {'✅ SUCCESS' if basic_valid else '❌ FAILED'}")
        print(f"  Properties:  {'✅ SUCCESS' if properties_valid else '❌ FAILED'}")
        print(f"  Multiple:    {'✅ SUCCESS' if multiple_valid else '❌ FAILED'}")
        
        if all([basic_valid, properties_valid, multiple_valid]):
            print(f"\n🎉 All tests passed! The ZKP implementation is working correctly.")
        else:
            print(f"\n⚠️  Some tests failed. Check the implementation.")
            
    except Exception as e:
        print(f"\n❌ Error occurred: {e}")
        import traceback
        traceback.print_exc()