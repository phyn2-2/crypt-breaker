"""
Dictionary attack implementation.
Reads a wordlist and tests each password against the target hash(es).
Supports:
    - Single and multi-hash cracking
    - Progress tracking
    - Resume capability
    - Rule-based mutations
"""
from pathlib import Path
from typing import List, Dict, Optional, Iterator
import time

from cryptbreaker.core.hasher import HashVerifier
from cryptbreaker.utils.progress import CrackProgress

class DictionaryAttack:
    """
    Dictionary-based password cracking.
    How it works:
    1. Load wordlist (line by line for memory efficiency)
    2. For each word:
        - Apply mutations (optional)
        - Hash the word
        - Compare with target hash(es)
    3. Return all cracked passwords
    """
    def __init__(
        self,
        hashes: List[str],
        hash_type: str,
        wordlist: Optional[Path] = None,
        rules: bool = False,
        resume_from: int = 0
    ):
        self.hashes = {h: None for h in hashes}  # hash -> password mapping
        self.hash_type = hash_type
        self.wordlist = wordlist or self._get_default_wordlist()
        self.rules = rules
        self.resume_from = resume_from
        self.verifier = HashVerifier()

        # Track uncracked hashes for efficiency
        self.uncracked = set(hashes)

    def _get_default_wordlist(self) -> Path:
        """Get default wordlist path."""
        # Look for common wordlists
        candidates = [
            Path(__file__).parent.parent.parent / "wordlists" / "small.txt",
            Path(__file__).parent.parent.parent / "wordlist" / "rockyou.txt",
            Path("/usr/share/wordlists/rockyou.txt"),  # Kali Linux
        ]

        for candidate in candidates:
            if candidate.exists():
                return candidate

        # No wordlist found, create a minimal one
        default = Path(__file__).parent.parent.parent / "wordlist" / "small.txt"
        default.parent.mkdir(parents=True, exists_ok=True)

        # Create basic wordlist with common passwords
        basic_passwords = [
            "password", "123456", "12345678", "qwerty", "abc123",
            "monkey", "letmein", "trustno1", "dragon", "baseball",
            "iloveyou", "master", "sunshine", "ashley", "bailey",
            "passw0rd","shadow", "123123", "654321","superman",
            "qazwsx", "michael", "football", "admin", "root"
        ]

        with open(default, 'w') as f:
            f.write('\n'.join(basic_passwords))

        return default

    def _count_lines(self) -> int:
        """Count total lines in a wordlist for progress bar."""
        try:
            with open(self.wordlist, 'rb') as f:
                return sum(1 for _ in f)
        except Exception:
            return 0

    def _generate_candidates(self, word: str) -> Iterator[str]:
        """
        Generate password candidates from base word.
        Yields:
            - Original word
            - Capitalized variants (if rules enabled)
            - Leetspeak variants (if rules enabled)
            - Year suffixes (if rules enabled)
        """
        # Always yield the original
        yield word

        if not self.rules:
            return

        # Capitalization variants
        yield word.capitalize()
        yield word.upper()

        # Leetspeak mutations
        leet_map = {
            'a': ['@', '4'],
            'e': ['3'],
            'i': ['1', '!'],
            'o':['0'],
            's':['$', '5'],
            't':['7'],
            'l':['1']
        }

        leet_word = word.lower()
        for char, replacements in leet_map.items():
            if char in leet_word:
                for replacement in replacements:
                    yield leet_word.replace(char, replacement, 1)

        # Common suffixes
        for suffix in ['123', '!', '1', '2024', '2025', '!@#']:
            yield word + suffix
            yield word.capitalize() + suffix

    def run(self) -> Dict[str, str]:
        """
        Excute the dictionary attack.
        Returns:
            Dictionary mapping hash -> cracked password
        """
        if not self.wordlist.exists():
            raise FileNotFoundError(f"Wordlist not found: {self.wordlist}")

        total_lines = self._count_lines()

        with CrackProgress(
            total=total_lines,
            hash_type=self.hash_type,
            attack_mode="dictionary"
        ) as progress:

            start_time = time.time()
            tested = 0

            with open(self.wordlist, "r", encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f,1):
                    # Skip until resume point
                    if line_num < self.resume_from:
                        continue
                    word = line.strip()
                    if not word:
                        continue

                    # Test all candidates from this word
                    for candidate in self._generate_candidates(word):
                        tested += 1

                        # Check against all uncracked hashes
                        for hash_val in list(self.uncracked):
                            if self.verifier.verify(candidate, hash_val, self.hash_type):
                                # Found it!
                                self.hashes[hash_val] = candidate
                                self.uncracked.remove(hash_val)
                                progress.add_cracked(hash_val, candidate)

                                # Stop if all hashes cracked
                                if not self.uncracked:
                                    progress.update(total_lines)
                                    return self.hashes

                    # Update progress every 1000 lines
                    if line_num % 1000 == 0:
                        elapsed = time.time() - start_time
                        hashrate = tested / elapsed if elapsed > 0 else 0
                        progress.update(line_num, hashrate=hashrate)

            # Final update
            progress.update(total_lines)

        return self.hashes

    def crack_single(self, hash_value: str) -> Optional[str]:
        """
        Convenience method to crack a single hash.
        Returns:
            The cracked password or None
        """
        results = self.run()
        return results.get(hash_value)

# Convenience function
def dictionary_attack(
    hash_value: str,
    hash_type: str,
    wordlist: Optional[Path] = None,
    rules: bool = False
) -> Optional[str]:
    """
    Quick dictionary attack on a single hash
    """
    attack = DictionaryAttack(
        hashes=[hash_value],
        hash_type=hash_type,
        wordlist=wordlist,
        rules=rules
    )
    return attack.crack_single(hash_value)

if __name__ == "__main__":
    # Test the attack
    from cryptbreaker.utils.progress import print_banner, print_info, print_success

    print_banner()

    # Create a test hash
    test_hash = "5f4dcc3b5aa765d61d8327deb882cf99"  # MD5 of "password"

    print_info("Testing Dictionary Attack", {
        "Hash": test_hash,
        "Type": "MD5",
        "Expected": "password"
    })

    result = dictionary_attack(test_hash, "md5", rules=True)

    if result:
        print_success(f"Cracked: {result}")
    else:
        print("Not found in wordlist")







