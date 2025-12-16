"""
Full end-to-end test of CryptBreaker.

Run this to test the complete workflow:
1. Hash identification
2. Dictionary attack
3. Progress display
4. Results

Usage:
    poetry run python test_workflow.py
"""

from cryptbreaker.utils.progress import print_banner, print_info, print_success, print_error
from cryptbreaker.core.hasher import HashIdentifier, HashVerifier
from cryptbreaker.core.cracker import PasswordCracker
from cryptbreaker.attacks.dictionary import dictionary_attack


def test_hash_identification():
    """Test hash identification."""
    print("\n" + "="*60)
    print("TEST 1: Hash Identification")
    print("="*60)

    test_cases = {
        "5f4dcc3b5aa765d61d8327deb882cf99": "md5",
        "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8": "sha1",
        "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8": "sha256"
    }

    identifier = HashIdentifier()

    for hash_val, expected in test_cases.items():
        identified = identifier.identify_best(hash_val)
        status = "✓" if identified == expected else "✗"
        print(f"{status} {hash_val[:32]}... → {identified} (expected: {expected})")


def test_hash_verification():
    """Test hash verification."""
    print("\n" + "="*60)
    print("TEST 2: Hash Verification")
    print("="*60)

    test_cases = [
        ("password", "5f4dcc3b5aa765d61d8327deb882cf99", "md5", True),
        ("wrong", "5f4dcc3b5aa765d61d8327deb882cf99", "md5", False),
        ("password", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", "sha1", True),
    ]

    verifier = HashVerifier()

    for plaintext, hash_val, hash_type, expected in test_cases:
        result = verifier.verify(plaintext, hash_val, hash_type)
        status = "✓" if result == expected else "✗"
        match_str = "MATCH" if result else "NO MATCH"
        print(f"{status} '{plaintext}' vs {hash_val[:24]}... → {match_str}")


def test_dictionary_attack():
    """Test dictionary attack."""
    print("\n" + "="*60)
    print("TEST 3: Dictionary Attack")
    print("="*60)

    # Test hash: MD5 of "password"
    test_hash = "5f4dcc3b5aa765d61d8327deb882cf99"

    print_info("Target", {
        "Hash": test_hash,
        "Type": "MD5",
        "Expected": "password",
        "Attack": "Dictionary with rules"
    })

    result = dictionary_attack(test_hash, "md5", rules=True)

    if result:
        print_success(f"CRACKED: {result}")
        return True
    else:
        print_error("Failed to crack")
        return False


def test_multi_hash():
    """Test cracking multiple hashes simultaneously."""
    print("\n" + "="*60)
    print("TEST 4: Multi-Hash Cracking")
    print("="*60)

    # Multiple hashes
    test_hashes = [
        "5f4dcc3b5aa765d61d8327deb882cf99",  # password
        "e99a18c428cb38d5f260853678922e03",  # abc123
        "21232f297a57a5a743894a0e4a801fc3",  # admin
    ]

    print_info("Targets", {
        "Count": len(test_hashes),
        "Type": "MD5",
        "Mode": "Dictionary"
    })

    cracker = PasswordCracker(
        hashes=test_hashes,
        hash_type="md5",
        attack_mode="dict"
    )

    results = cracker.crack()

    cracked = sum(1 for v in results.values() if v is not None)
    print(f"\nCracked {cracked}/{len(test_hashes)} hashes")

    for hash_val, password in results.items():
        if password:
            print_success(f"{hash_val[:16]}... → {password}")

    return cracked > 0


def main():
    """Run all tests."""
    print_banner()

    print("\n🧪 Running CryptBreaker Test Suite")
    print("This will test all core functionality\n")

    tests = [
        ("Hash Identification", test_hash_identification),
        ("Hash Verification", test_hash_verification),
        ("Dictionary Attack", test_dictionary_attack),
        ("Multi-Hash Cracking", test_multi_hash),
    ]

    results = []
    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result if result is not None else True))
        except Exception as e:
            print_error(f"Test failed: {e}")
            results.append((test_name, False))

    # Summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)

    for test_name, passed in results:
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"{status}: {test_name}")

    total_passed = sum(1 for _, passed in results if passed)
    print(f"\nPassed: {total_passed}/{len(results)}")


if __name__ == "__main__":
    main()
