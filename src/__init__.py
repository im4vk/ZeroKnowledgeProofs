"""
Zero Knowledge Proof Demo Package

A comprehensive educational demonstration of Zero Knowledge Proofs using the Schnorr protocol.
This package provides an interactive way to understand ZKP concepts and see them in action.
"""

try:
    from .zkp_demo import ZKPDemo, main
    from .schnorr_protocol import SchnorrZKP, SchnorrProver, SchnorrVerifier
    from .utils import CryptoUtils
except ImportError:
    from zkp_demo import ZKPDemo, main
    from schnorr_protocol import SchnorrZKP, SchnorrProver, SchnorrVerifier
    from utils import CryptoUtils

__version__ = "1.0.0"
__author__ = "ZKP Educational Demo"

__all__ = [
    "ZKPDemo",
    "SchnorrZKP", 
    "SchnorrProver",
    "SchnorrVerifier",
    "CryptoUtils",
    "main"
]