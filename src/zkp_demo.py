"""
Interactive Zero Knowledge Proof Demo

This demo illustrates the Schnorr Zero-Knowledge Proof protocol in an educational way.
It demonstrates how Alice can prove to Bob that she knows a secret without revealing it.

The demo covers:
1. What Zero Knowledge Proofs are
2. The three essential properties (Completeness, Soundness, Zero-Knowledge)  
3. Step-by-step protocol execution
4. Real-world applications
"""

import sys
import time
from typing import Dict, Any
from colorama import init, Fore, Back, Style

# Initialize colorama for cross-platform colored output
init(autoreset=True)

try:
    from .schnorr_protocol import SchnorrZKP
    from .utils import format_large_number, print_separator
except ImportError:
    from schnorr_protocol import SchnorrZKP
    from utils import format_large_number, print_separator

class ZKPDemo:
    """Interactive demonstration of Zero Knowledge Proofs."""
    
    def __init__(self):
        self.zkp = SchnorrZKP()
    
    def print_intro(self):
        """Print an engaging introduction to Zero Knowledge Proofs."""
        print(f"\n{Fore.CYAN}{Style.BRIGHT}🧙‍♀️ WELCOME TO THE ZERO KNOWLEDGE PROOF DEMO! 🧙‍♂️{Style.RESET_ALL}")
        print_separator()
        
        print(f"{Fore.YELLOW}What is a Zero Knowledge Proof?{Style.RESET_ALL}")
        print("A Zero Knowledge Proof (ZKP) is a cryptographic method where one party")
        print("(the Prover) can prove to another party (the Verifier) that they know")
        print("a secret without revealing the secret itself!")
        
        print(f"\n{Fore.YELLOW}The Classic Example - Ali Baba's Cave:{Style.RESET_ALL}")
        print("🏰 Alice knows the magic word to open a secret door in a circular cave.")
        print("🔮 She wants to prove to Bob that she knows it without telling him the word.")
        print("🚪 She can do this by entering one side and exiting from the other!")
        
        print(f"\n{Fore.YELLOW}In Our Demo:{Style.RESET_ALL}")
        print("🤓 Alice knows a secret number 'x'")
        print("📢 She published y = g^x mod p (where g and p are public)")
        print("🎯 She wants to prove she knows 'x' without revealing it")
        
        print(f"\n{Fore.GREEN}The Three Essential Properties:{Style.RESET_ALL}")
        print("1. 🔍 COMPLETENESS: If Alice knows the secret, Bob will always accept")
        print("2. 🛡️  SOUNDNESS: If Alice doesn't know the secret, she can't fool Bob")  
        print("3. 🕵️  ZERO-KNOWLEDGE: Bob learns nothing about the secret itself")
        
        input(f"\n{Fore.MAGENTA}Press Enter to start the demonstration...{Style.RESET_ALL}")
    
    def explain_protocol_setup(self) -> Dict[str, Any]:
        """Explain and demonstrate the protocol setup."""
        print_separator("PROTOCOL SETUP")
        
        print(f"{Fore.YELLOW}Setting up the Schnorr Protocol:{Style.RESET_ALL}")
        print("1. 🌍 Public parameters: large prime p, generator g")
        print("2. 🔐 Alice generates secret x and computes y = g^x mod p")
        print("3. 📢 Alice publishes y, keeps x secret")
        
        # Setup the protocol
        secret, public_key = self.zkp.setup_prover()
        
        print(f"\n{Fore.GREEN}Generated Parameters:{Style.RESET_ALL}")
        print(f"Prime p: {format_large_number(self.zkp.crypto.p)}")
        print(f"Generator g: {self.zkp.crypto.g}")
        print(f"Alice's secret x: {format_large_number(secret)}")
        print(f"Alice's public key y: {format_large_number(public_key)}")
        
        print(f"\n{Fore.CYAN}🔒 Alice keeps 'x' secret but everyone can see 'y'{Style.RESET_ALL}")
        print(f"💡 The challenge: Prove knowledge of x without revealing it!")
        
        return {'secret': secret, 'public_key': public_key}
    
    def demonstrate_protocol_steps(self, public_key: int):
        """Walk through each step of the protocol interactively."""
        print_separator("PROTOCOL EXECUTION")
        
        print(f"{Fore.YELLOW}The Schnorr Protocol - Step by Step:{Style.RESET_ALL}")
        
        # Step 1: Commitment
        print(f"\n{Fore.BLUE}Step 1 - COMMITMENT:{Style.RESET_ALL}")
        print("🎲 Alice picks a random number k")
        print("📤 Alice sends r = g^k mod p to Bob")
        
        commitment = self.zkp.prover.generate_commitment()
        print(f"Commitment r: {format_large_number(commitment)}")
        
        input(f"\n{Fore.MAGENTA}   Press Enter to continue to challenge...{Style.RESET_ALL}")
        
        # Step 2: Challenge  
        print(f"\n{Fore.BLUE}Step 2 - CHALLENGE:{Style.RESET_ALL}")
        print("🎯 Bob sends a random challenge c to Alice")
        print("⚡ This prevents Alice from pre-computing her response!")
        
        challenge = self.zkp.verifier.generate_challenge()
        print(f"Challenge c: {format_large_number(challenge)}")
        
        input(f"\n{Fore.MAGENTA}   Press Enter to continue to response...{Style.RESET_ALL}")
        
        # Step 3: Response
        print(f"\n{Fore.BLUE}Step 3 - RESPONSE:{Style.RESET_ALL}")
        print("🧮 Alice computes s = k + c*x mod q")
        print("📤 Alice sends s to Bob")
        print("🤔 This combines her random nonce with her secret!")
        
        response = self.zkp.prover.generate_response(challenge)
        print(f"Response s: {format_large_number(response)}")
        
        input(f"\n{Fore.MAGENTA}   Press Enter to continue to verification...{Style.RESET_ALL}")
        
        # Step 4: Verification
        print(f"\n{Fore.BLUE}Step 4 - VERIFICATION:{Style.RESET_ALL}")
        print("🔍 Bob checks if g^s = r * y^c mod p")
        print("✨ If Alice knows x, this equation will hold!")
        print("🔒 If Alice doesn't know x, this will fail!")
        
        is_valid = self.zkp.verifier.verify_proof(public_key, commitment, challenge, response)
        
        # Show the verification calculation
        left_side = pow(self.zkp.crypto.g, response, self.zkp.crypto.p)
        y_to_c = pow(public_key, challenge, self.zkp.crypto.p)
        right_side = (commitment * y_to_c) % self.zkp.crypto.p
        
        print(f"\nVerification calculation:")
        print(f"g^s mod p = {format_large_number(left_side)}")
        print(f"r * y^c mod p = {format_large_number(right_side)}")
        print(f"Equal? {left_side == right_side}")
        
        result_color = Fore.GREEN if is_valid else Fore.RED
        result_text = "PROOF ACCEPTED! ✅" if is_valid else "PROOF REJECTED! ❌"
        print(f"\n{result_color}{Style.BRIGHT}{result_text}{Style.RESET_ALL}")
        
        return is_valid
    
    def demonstrate_properties(self):
        """Demonstrate the three essential ZKP properties."""
        print_separator("ZKP PROPERTIES DEMONSTRATION")
        
        # Completeness
        completeness_passed = self.zkp.demonstrate_completeness()
        
        # Soundness  
        soundness_passed = self.zkp.demonstrate_soundness()
        
        # Zero-Knowledge
        zk_data = self.zkp.demonstrate_zero_knowledge()
        
        print(f"\n{Fore.GREEN}{Style.BRIGHT}PROPERTY VERIFICATION SUMMARY:{Style.RESET_ALL}")
        print(f"✅ Completeness: {'PASSED' if completeness_passed else 'FAILED'}")
        print(f"✅ Soundness: {'PASSED' if soundness_passed else 'FAILED'}")
        print(f"✅ Zero-Knowledge: DEMONSTRATED")
        
        return all([completeness_passed, soundness_passed])
    
    def explain_applications(self):
        """Explain real-world applications of Zero Knowledge Proofs."""
        print_separator("REAL-WORLD APPLICATIONS")
        
        print(f"{Fore.YELLOW}Where are Zero Knowledge Proofs used today?{Style.RESET_ALL}")
        
        applications = [
            ("🔐 Authentication", "Prove you know a password without sending it"),
            ("🏦 Blockchain Privacy", "Prove transaction validity without revealing amounts"),
            ("🆔 Identity Verification", "Prove age/citizenship without revealing personal data"), 
            ("🗳️  Voting Systems", "Prove your vote is valid without revealing your choice"),
            ("🔒 Secure Multiparty Computation", "Compute on private data without revealing it"),
            ("🎯 zk-SNARKs/STARKs", "Efficient blockchain scalability solutions"),
            ("🌐 Web3 Privacy", "Private smart contracts and confidential transactions")
        ]
        
        for icon_title, description in applications:
            print(f"{Fore.CYAN}{icon_title}:{Style.RESET_ALL} {description}")
        
        print(f"\n{Fore.GREEN}🚀 The Future:{Style.RESET_ALL}")
        print("Zero Knowledge Proofs are revolutionizing privacy and trust in the digital world!")
        print("They enable 'privacy by design' in everything from finance to social media.")
    
    def interactive_menu(self):
        """Provide an interactive menu for exploring different aspects."""
        while True:
            print_separator("INTERACTIVE MENU")
            print(f"{Fore.YELLOW}What would you like to explore?{Style.RESET_ALL}")
            print("1. 🔄 Run complete protocol demonstration")
            print("2. 🔍 Deep dive into protocol properties")
            print("3. 🌍 Explore real-world applications")
            print("4. 🧮 Technical details and mathematics")
            print("5. 🎯 Quick protocol execution")
            print("6. 🚪 Exit")
            
            try:
                choice = input(f"\n{Fore.MAGENTA}Enter your choice (1-6): {Style.RESET_ALL}").strip()
                
                if choice == '1':
                    self.run_complete_demo()
                elif choice == '2':
                    self.demonstrate_properties()
                elif choice == '3':
                    self.explain_applications()
                elif choice == '4':
                    self.show_technical_details()
                elif choice == '5':
                    self.quick_execution()
                elif choice == '6':
                    print(f"\n{Fore.GREEN}Thanks for exploring Zero Knowledge Proofs! 🚀{Style.RESET_ALL}")
                    break
                else:
                    print(f"{Fore.RED}Invalid choice. Please enter 1-6.{Style.RESET_ALL}")
                    
                input(f"\n{Fore.MAGENTA}Press Enter to return to menu...{Style.RESET_ALL}")
                    
            except KeyboardInterrupt:
                print(f"\n\n{Fore.GREEN}Goodbye! 👋{Style.RESET_ALL}")
                break
    
    def show_technical_details(self):
        """Show technical and mathematical details."""
        print_separator("TECHNICAL DETAILS")
        
        print(f"{Fore.YELLOW}Mathematical Foundation:{Style.RESET_ALL}")
        print("The Schnorr protocol is based on the discrete logarithm problem:")
        print("Given g, p, and y = g^x mod p, it's hard to find x")
        
        print(f"\n{Fore.YELLOW}Security Parameters:{Style.RESET_ALL}")
        print(f"Prime p: {len(str(self.zkp.crypto.p))} bits")
        print(f"Subgroup order q: {len(str(self.zkp.crypto.q))} bits")
        print(f"Generator g: {self.zkp.crypto.g}")
        
        print(f"\n{Fore.YELLOW}Protocol Equations:{Style.RESET_ALL}")
        print("Setup: y = g^x mod p")
        print("Commitment: r = g^k mod p") 
        print("Response: s = k + cx mod q")
        print("Verification: g^s ≟ r · y^c mod p")
        
        print(f"\n{Fore.YELLOW}Why it works:{Style.RESET_ALL}")
        print("If Alice knows x, then:")
        print("g^s = g^(k + cx) = g^k · g^(cx) = r · (g^x)^c = r · y^c")
        print("So the verification equation holds!")
    
    def quick_execution(self):
        """Quick protocol execution without detailed explanations."""
        print_separator("QUICK EXECUTION")
        
        secret, public_key = self.zkp.setup_prover()
        is_valid, data = self.zkp.run_interactive_protocol(public_key)
        
        print(f"{Fore.GREEN}Protocol Results:{Style.RESET_ALL}")
        print(f"Secret: {format_large_number(secret)}")
        print(f"Public Key: {format_large_number(public_key)}")
        print(f"Commitment: {format_large_number(data['commitment'])}")
        print(f"Challenge: {format_large_number(data['challenge'])}")
        print(f"Response: {format_large_number(data['response'])}")
        
        result_color = Fore.GREEN if is_valid else Fore.RED
        result_text = "VERIFIED ✅" if is_valid else "FAILED ❌"
        print(f"\nResult: {result_color}{result_text}{Style.RESET_ALL}")
    
    def run_complete_demo(self):
        """Run the complete demonstration."""
        setup_data = self.explain_protocol_setup()
        
        input(f"\n{Fore.MAGENTA}Press Enter to start the protocol execution...{Style.RESET_ALL}")
        
        self.demonstrate_protocol_steps(setup_data['public_key'])
        
        input(f"\n{Fore.MAGENTA}Press Enter to see property demonstrations...{Style.RESET_ALL}")
        
        self.demonstrate_properties()
    
    def run(self):
        """Main demo execution."""
        try:
            self.print_intro()
            self.interactive_menu()
        except KeyboardInterrupt:
            print(f"\n\n{Fore.GREEN}Demo interrupted. Goodbye! 👋{Style.RESET_ALL}")

def main():
    """Entry point for the ZKP demonstration."""
    demo = ZKPDemo()
    demo.run()

if __name__ == "__main__":
    main()