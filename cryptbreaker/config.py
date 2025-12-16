"""
Global configuration and paths for CryptBreaker.
This module handles:
  - Default paths for wordlists, sessions, benchmarks
  - Hash type definitions and mappings
  - Performance settings
"""
from pathlib import Path
from typing import Dict, List
import json

# Base directories
HOME_DIR = Path.home()
APP_DIR = HOME_DIR / ".cryptbreaker"
SESSIONS_DIR = APP_DIR / "sessions"
WORDLISTS_DIR = Path(__file__).parent.parent / "wordlists"
DATA_DIR = Path(__file__).parent.parent / "data"
BENCHMARK_FILE = DATA_DIR / "benchmarks.json"

# Create directories if they don't exist
for directory in [APP_DIR, SESSIONS_DIR, WORDLISTS_DIR, DATA_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Hash type definitions
# Format: "name": {"length": X, "pattern": "regex", "hashcat_mode": Y}
HASH_TYPES = {
    "md5": {
        "length": 32,
        "pattern": r"^[a-f0-9]{32}$",
        "hashcat_mode": 0,
        "example": "5f4dcc3b5aa765d61d8327deb882cf99"
    },
    "sha1": {
        "length": 40,
        "pattern": r"^[a-f0-9]{40}$",
        "hashcat_mode": 100,
        "example": "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
    },
    "sha256": {
        "length": 64,
        "pattern": r"^[a-f0-9]{64}$",
        "hashcat_mode": 1400,
        "example": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
    },
    "sha512": {
        "length":128,
        "pattern": r"^[a-f0-9]{128}$",
        "hashcat_mode": 1700,
        "example":"b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86"
    },
    "ntlm": {
        "length": 32,
        "pattern": r"^[a-f0-9]{32}$",
        "hashcat_mode": 1000,
        "example":"8846f7eaee8fb117ad06bdd830b7586c"
    },
    "bcrypt": {
        "length": 60,
        "pattern": r"^\$2[ayb]\$.{56}$",
        "hashcat_mode": 3200,
        "example":"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
    }
}

# Attack modes
ATTACK_MODES = {
    "dict": "Dictionary attack",
    "brute": "Brute force",
    "mask": "Mask attack",
    "hybrid": "Hybrid (wordlist + mask)",
    "prince": "PRINCE algorithm",
    "markov": "Markov chains"
}

# Default settings
DEFAULT_SETTINGS = {
    "threads": 4,
    "chunk_size": 10000,
    "session_autosave": True,
    "dashboard_port": 1337,
    "benchmark_on_first_run": True
}

class Config:
    """
    Configuration manager with dynamic loading/saving.

    Usage:
        config = Config()
        config.get("threads")  # Returns 4 (default)
        config.set("threads", 8)
        config.save()
    """
    def __init__(self):
        self.config_file = APP_DIR / "config.json"
        self.settings = DEFAULT_SETTINGS.copy()
        self.load()

    def load(self):
        """Load configuration from disk."""
        if self.config_file.exists():
            try:
                with open(self.config_file, 'r') as f:
                    loaded = json.load(f)
                    self.settings.update(loaded)
            except Exception as e:
                print(f"Warning: Could not load config: {e}")

    def save(self):
        """Save configuration to disk."""
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.settings, f, indent=2)
        except Exception as e:
            print(f"Warning: Could not save config: {e}")

    def get(self, key: str, default=None):
        """Get a config value."""
        return self.settings.get(key, default)

    def set(self, key: str, value):
        """Set a config value."""
        self.settings[key] = value

    def reset(self):
        """Reset to default settings."""
        self.settings = DEFAULT_SETTINGS.copy()
        self.save()

# Global config instance
config = Config()


