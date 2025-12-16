"""
Main password cracking engine.
Unified interface that:
- Dispatches to appropriate attack module
- Manages session state
- Handles resume capability
- Coordinates progress tracking
"""

from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime

from cryptbreaker.attacks.dictionary import DictionaryAttack
from cryptbreaker.utils.progress import print_info, print_warning

class PasswordCracker:
    """
    Main cracking engine that coordinates all attack methods.
    This is the central hub that:
    - Validates input
    - Selects the right attack module
    - Tracks sessions for resume
    - Manages results
    """
    def __init__(
        self,
        hashes: List[str],
        hash_type: str,
        attack_mode: str = "dict",
        wordlist: Optional[Path] = None,
        session_name: Optional[str] = None
    ):
        """
        Args:
            hashes: List of hashes to crack
            hash_type: Hash type (md5, sha1 etc)
            attack_mode: Attack method (dict, brute, prince, etc)
            wordlist: Path to wordlist (for dict attack)
            session_name: Name for session (for resume)
        """
        self.hashes = hashes
        self.hash_type = hash_type
        self.attack_mode = attack_mode
        self.wordlist = wordlist
        self.session_name = session_name or self._generate_session_name()

        self.results = {}

    def _generate_session_name(self) -> str:
        """Generate a session name based on timestamp."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return f"crack_{timestamp}"

    def crack(self) -> Dict[str, str]:
        """
        Execute the cracking attack.

        Returns:
            Dictionary mapping hash -> password
        """
        if self.attack_mode == "dict" or self.attack_mode == "dictionary":
            return self._dictionary_attack()

        elif self.attack_mode == "brute":
            print_warning("Brute force attack coming in Phase 2!")
            return {}

        elif self.attack_mode == "prince":
            print_warning("PRINCE attack coming in Phase 2!")
            return {}

        elif self.attack_mode == "mask":
            print_warning("Mask attack coming in Phase 2!")

        else:
            raise ValueError(f"Uknown attack mode: {self.attack_mode}")

    def _dictionary_attack(self) -> Dict[str, str]:
        """Execute dictionary attack."""
        from cryptbreaker.utils.progress import print_info

        attack = DictionaryAttack(
            hashes=self.hashes,
            hash_type=self.hash_type,
            wordlist=self.wordlist,
            rules=True  # Enable mutations by default
        )

        # Show which wordlist is being used
        print_info("Wordlist info",{
            "File": str(attack.wordlist),
            "Exists": "Yes" if attack.wordlist.exists() else "No",
            "Rules": "Enabled" if attack.rules else "Disabled"
        })


        self.results = attack.run()
        return self.results

    def save_session(self):
        """Save current session for resume (Phase %)."""
        pass

    def load_session(self, session_name: str):
        """Load a previous session (Phase 5)."""
        pass

class CrackingSession:
    """
    Manages persistent session data for resume capability.
    Will be implemented in Phase 5.

    Stores:
    - Current progress (line number in wordlist)
    - Cracked hashes so far
    - Attack parameters
    - Start time, elapsed time
    """
    pass

if __name__ == "__main__":
    # Quick test
    from cryptbreaker.utils.progress import print_banner, print_success

    print_banner()

    cracker = PasswordCracker(
        hashes=["5f4dcc3b5aa765d61d8327deb882cf99"],  # "password"
        hash_type="md5",
        attack_mode="dict"
    )

    results = cracker.crack()

    for hash_val, password in results.items():
        if password:
            print_success(f"{hash_val[:16]}...-> {password}")

