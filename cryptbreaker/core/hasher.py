"""
Hash identification and verification engine.

This module:
    - Identifies hash types from raw strings
    - Verifies if a plaintext matches a hash
    - Handles multiple hash formats
"""
import re
import hashlib
from typing import Optional, List, Dict
from passlib.hash import bcrypt, md5_crypt, sha256_crypt, sha512_crypt

from cryptbreaker.config import HASH_TYPES

class HashIdentifier:
    """
    Identifies hash types using pattern matching and length analysis.

    Example:
        Identifier = HashIdentifier()
        hash_type = Identifier.identify ("5f4dcc3b5aa765d61d8327deb882cf99")
        Returns: ["md5", "ntlm"] (both are 32 hex chars)
    """
    def __init__(self):
        self.hash_types = HASH_TYPES

    def identify(self, hash_string: str) -> List[str]:
        """
        Identify possible hash types for a given hash string
        Args:
            hash_string: The hash to identify
        Returns:
            List of possible hash type names (e.g., ["md5", "ntlm"])
        """
        hash_string = hash_string.strip()
        possible_types = []

        for hash_name, hash_info in self.hash_types.items():
            # Check if pattern matches
            if re.match(hash_info["pattern"], hash_string, re.IGNORECASE):
                possible_types.append(hash_name)

        return possible_types if possible_types else ["unknown"]

    def identify_best(self, hash_string: str) -> str:
        """
        Return the most likely hash type.
        Uses heuristics to pick the best match when multiple are possible.
        Example:
            32 hex chars could be MD5 or NTLM, but MD5 is more common
        """
        possible = self.identify(hash_string)

        if len(possible) == 1:
            return possible[0]

        # Priority order when ambiguous
        priority = ["md5", "sha1", "sha256", "sha512", "ntlm", "bcrypt"]

        for hash_type in priority:
            if hash_type in possible:
                return hash_type

        return possible[0] if possible else "unknown"

    def get_hashcat_mode(self, hash_type: str) -> Optional[int]:
        """Get the hashcat mode number for hash type."""
        if hash_type in self.hash_types:
            return self.hash_types[hash_type].get("hashcat_mode")
        return None

class HashVerifier:
    """
    Verifies if a plaintext password matches a hash.
    Example:
        Verifier = HashVerifier()
        if verifier.verify("password","5f4dcc3b5aa765d61d8327deb882cf99", "md5" )
            print("Match!")
    """
    @staticmethod
    def verify(plaintext: str, hash_string: str, hash_type: str) -> bool:
        """
        Check if plaintext matches the hash.
        Args:
            plaintext: The password to test
            hash_string: The hash to compare against
            hash_type: Type of hash (md5, sha1, etc)
        Returns:
            True if plaintext produces the hash
        """
        try:
            hash_type = hash_type.strip().lower()
            hash_string = hash_string.strip()

            # Simple hashes (MD5, SHA family)
            if hash_type == "md5":
                computed = hashlib.md5(plaintext.encode()).hexdigest()

                return computed == hash_string

            elif hash_type == "sha1":
                computed = hashlib.sha1(plaintext.encode()).hexdigest()
                return computed.lower() == hash_string.lower()
            elif hash_type == "sha256":
                computed = hashlib.sha256(plaintext.encode()).hexdigest()
                return computed.lower() == hash_string.lower()
            elif hash_type == "sha512":
                computed = hashlib.sha512(plaintext.encode()).hexdigest()
                return computed.lower() == hash_string.lower()

            elif hash_type == "ntlm":
                #NTLM is MD4 of UTF-16LE
                computed = hashlib.new('md4', plaintext.encode('utf-16le')).hexdigest()
                return computed.lower() == hash_string.lower()

            # Salted/complex hashes (use passlib)
            elif hash_type == "bcrypt":
                return bcrypt.verify(plaintext, hash_string)

            elif hash_type == "md5_crypt":
                return md5_crypt.verify(plaintext, hash_string)

            elif hash_type == "sha256_crypt":
                return sha256_crypt.verify(plaintext, hash_string)

            elif hash_type == "sha512_crypt":
                return sha512_crypt.verify(plaintext, hash_string)

            else:
                return False

        except Exception as e:
            #if verification fails for any reason, its not a match
            return False

    @staticmethod
    def hash_password(plaintext: str, hash_type: str) -> Optional[str]:
        """
        Generate a hash from plaintext (useful for testing).
        Example:
            hash_str = HashVerifier.hash_password("admin","md5")
            # Returns: "21232f297a57a5a743894a0e4a801fc3"
        """
        try:
            if hash_type == "md5":
                return hashlib.md5(plaintext.encode()).hexdigest()
            elif hash_type == "sha1":
                return hashlib.sha1(plaintext.encode()).hexdigest()
            elif hash_type == "sha256":
                return hashlib.sha256(plaintext.encode()).hexdigest()
            elif hash_type == "sha512":
                return hashlib.sha512(plaintext.encode()).hexdigest()
            elif hash_type == "ntlm":
                return hashlib.new('md4', plaintext.encode('utf-16le')).hexdigest()
            elif hash_type == "bcrypt":
                return bcrypt.hash(plaintext)
            else:
                return None
        except Exception:
            return None

# Convenience functions
def identify_hash(hash_string: str) -> List[str]:
    """Quick hash identification."""
    return HashIdentifier().identify(hash_string)

def verify_hash(plaintext: str, hash_string: str, hash_type: str) -> bool:
    """Quick hash verification."""
    return HashVerifier.verify(plaintext, hash_string, hash_type)

# Test if module is run directly
if __name__ == "__main__":
    # Test the identifier
    test_hashes = {
        "5f4dcc3b5aa765d61d8327deb882cf99": "md5", # "password"
        "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8": "sha1", # "password"
        "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy": "bcrypt"
    }

    identifier = HashIdentifier()
    verifier = HashVerifier()

    print("Testing Hash Identification:\n")
    for hash_str, expected_type in test_hashes.items():
        identified = identifier.identify_best(hash_str)
        print(f"Hash: {hash_str[:40]}...")
        print(f"Expected: {expected_type}")
        print(f"Identified: {identified}")

        # Test verification
        is_match = verifier.verify("password", hash_str, identified)
        print(f"Verifies 'password': {is_match}\n")






