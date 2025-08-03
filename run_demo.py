#!/usr/bin/env python3
"""
Zero Knowledge Proof Demo Runner

Run this script to start the interactive ZKP demonstration.
"""

import sys
import os

# Add the src directory to the path so we can import our modules
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from zkp_demo import main

if __name__ == "__main__":
    main()