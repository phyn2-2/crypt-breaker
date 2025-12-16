"""
Main CLI interface using Typer.
commands:
    - crack: Crack a password hash
    - identify: Identify hash type
    - benchmark: Test your hardware
    - wordlist: Generate custom wordlists
    - config: Manage settings
"""
import typer
from pathlib import Path
from typing import Optional
from rich.prompt import Confirm

from cryptbreaker.utils.progress import(
    print_banner,
    print_info,
    print_success,
    print_error,
    print_warning,
    console
)
from cryptbreaker.core.hasher import HashIdentifier, HashVerifier
from cryptbreaker.config import config, HASH_TYPES, ATTACK_MODES

# Create Typer app
app = typer.Typer(
    name="crypt-breaker",
    help="Most dangerous-looking but ethical password analysis toolkit",
    add_completion=False
)

@app.command()
def crack(
    hash_value: str = typer.Argument(..., help="Hash to crack or @file containing hashes"),
    hash_type: Optional[str] = typer.Option(
        None,
        "--type",
        "-t",
        help="Hash type (md5, sha1, sha256, sha512, etc)"
    ),
    rules: bool = typer.Option(False, help="Enable dictionary rules"),
    attack: str = typer.Option(
        "dict",
        "--attack",
        "-a",
        help="Attack mode: dict, brute, mask, prince"
    ),
    wordlist: Optional[Path] = typer.Option(
        None,
        "--wordlist",
        "-w",
        help="Path to wordlist file"
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Save cracked password to file"
    ),
):
    """
    Crack a password hash using various attack methods.
    Examples:
        crypt-breaker crack 5f4dcc3b5aa765d61d8327deb882cf99
        crypt-breaker crack @hashes.txt -t md5 -a dict -w rockyou.txt
        crypt-breaker crack $2a$10$... --type bcrypt
    """
    print_banner()

    # Handle file input
    if hash_value.startswith("@"):
        filepath = Path(hash_value[1:])
        if not filepath.exists():
            print_error(f"File not found: {filepath}")
            raise typer.Exit(1)

        with open(filepath) as f:
            hashes = [line.strip() for line in f if line.strip()]

        print_info("Target", {
            "Source": str(filepath),
            "Hashes": len(hashes),
            "Attack": ATTACK_MODES.get(attack, attack)
        })
    else:
        hashes = [hash_value]

        # Identify hash type if not provided
        if not hash_type:
            identifier = HashIdentifier()
            possible_types = identifier.identify(hash_value)
            hash_type = identifier.identify_best(hash_value)

            if len(possible_types) > 1:
                print_warning(f"Multiple possible types: {', '.join(possible_types)}")
                print_warning(f"Using: {hash_type} (use --type to specify)")

        print_info("Target", {
            "Hash": hash_value[:48] + "..." if len(hash_value) > 48 else hash_value,
            "Type": hash_type.upper(),
            "Attack": ATTACK_MODES.get(attack, attack)
        })

    # Validate attack mode
    if attack not in ATTACK_MODES:
        print_error(f"Uknown attack mode: {attack}")
        print_warning(f"Available: {', '.join(ATTACK_MODES.keys())}")
        raise typer.Exit(1)

    # Import the cracker
    try:
        from cryptbreaker.core.cracker import PasswordCracker

        cracker = PasswordCracker(
            hashes=hashes,
            hash_type=hash_type,
            attack_mode=attack,
            wordlist=wordlist
        )

        results = cracker.crack()

        # Display results
        cracked_count = sum(1 for password in results.values() if password is not None)

        if cracked_count > 0:
            print_success(f"Cracked {cracked_count} password(s)!")

            if output:
                with open(output, 'w') as f:
                    for hash_val, password in results.items():
                        if password:
                            f.write(f"{hash_val}:{password}\n")
                print_success(f"Results saved to {output}")
        else:
            print_warning("No passwords cracked")

    except ImportError:
        print_error("Cracker module not yet implemented")
        print_warning("This will be available after Phase 2")
        raise typer.Exit(1)

@app.command()
def identify(
    hash_value:str = typer.Argument(..., help="Hash to identify")
):
    """
    Identify the type of a password hash.
    Examples:
        crypt-breaker identify 5f4dcc3b5aa765d61d8327deb882cf99
        crypt-breaker identify '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'
    """
    print_banner()

    identifier = HashIdentifier()
    possible_types = identifier.identify(hash_value)
    best_guess = identifier.identify_best(hash_value)

    info = {
        "Hash": hash_value[:48] + "..." if len(hash_value) > 48 else hash_value,
        "Length": str(len(hash_value)),
        "Best Match": best_guess.upper()
    }

    if len(possible_types) > 1:
        info["Other Possibilities"] = ", ".join([t.upper() for t in possible_types if t != best_guess])

    if best_guess in HASH_TYPES:
        info["Hashcat Mode"] = str(HASH_TYPES[best_guess].get("hashcat_mode", "N/A"))
        info["Example"] = HASH_TYPES[best_guess].get("example", "N/A")

    print_info("Hash Analysis", info)

@app.command()
def test(
    password: str = typer.Argument(..., help="Password to test"),
    hash_value: str = typer.Argument(..., help="Hash to verify against"),
    hash_type: Optional[str] = typer.Option(
        None,
        "--type",
        "-t",
        help="Hash type"
    ),
):
    """
    Test if a password matches a hash.
    Examples:
        crypt-breaker test password 5f4dcc3b5aa765d61d8327deb882cf99 --type md5
        crypt-breaker test admin123 e10adc3949ba59abbe56e057f20f883e -t md5
    """
    print_banner()

    # Auto-detect hash type if not provided
    if not hash_type:
        identifier = HashIdentifier()
        hash_type = identifier.identify_best(hash_value)
        print_warning(f"Auto-detected type: {hash_type.upper()}")

    verifier = HashVerifier()
    is_match = verifier.verify(password, hash_value, hash_type)

    if is_match:
        print_success("✓ PASSWORD MATCHES!")
        console.print(f"[bold green]{password}[/bold green] -> [cyan]{hash_value[:32]}...[/cyan]")
    else:
        print_error("✗ Password does not match")

@app.command()
def benchmark():
    """
    Benchmark your hardware to estimate cracking speeds.
    This test various hash types and saves results for ETA calculations.
    """
    print_banner()
    print_warning("Benchmark feature coming in Phase 5!")
    print_info("What it will test", {
        "CPU": "Pure Python hash rates",
        "GPU": "Hashcat performance (if available)",
        "Algorithms": "MD5, SHA1, SHA256, bcrypt",
        "Output": "~/.cryptbreaker/data/benchmarks.json"
    })

@app.command()
def wordlist(
    output: Path = typer.Argument(..., help="Output wordlist file"),
    keywords: Optional[str] = typer.Option(
        None,
        "--keywords",
        "-k",
        help="Comma-separated keywords"
    ),
    years: bool = typer.Option(True, "--years/--no-years", help="Add year variations"),
    leet: bool = typer.Option(True, "--leet/--no-leet", help="Add leetspeak variations"),
):
    """
    Generate a custom targeted wordlist.
    Examples:
        crypt-breaker wordlist custom.txt --keywords "john,smith,acme"
        crypt-breaker wordlist passwords.txt -k "admin, root, password"
    """
    print_banner()
    print_warning("Wordlist generator coming in Phase 3!")

    if keywords:
        words = keywords.split(",")
        print_info("Configuration", {
            "Keywords": ", ".join(words),
            "Years": "Yes" if years else "No",
            "Leetspeak": "Yes" if leet else "No",
            "Output": str(output)
        })

@app.command()
def config_cmd(
    show: bool = typer.Option(False, "--show", help="Show current configuration"),
    reset: bool = typer.Option(False, "--reset", help="Reset to defaults"),
    set_key: Optional[str] = typer.Option(
        None,
        "--set",
        "-s",
        help="Set a config value (format: key=value)"
    ),
):
    """
    Manage CryptBreaker configuration.
    Examples:
    crypt-breaker config --show
    crypt-breaker config --set threads=8
    crypt-breaker config --reset
    """
    print_banner()

    if reset:
        if Confirm.ask("Reset all settings to defaults"):
            config.reset()
            print_success("Configuration reset")
        return

    if set_key:
        try:
            key, value = set_key.split("=")
            # Try to convert to int if possible
            try:
                value = int(value)
            except ValueError:
                pass

            config.set(key.strip(), value)
            config.save()
            print_success(f"Set {key} = {value}")
        except ValueError:
            print_error("Invalid format. Use: key=value")
        return

    # Show config
    print_info("Current Configuration", config.settings)

@app.callback()
def callback():
    """
    CryptBreaker v2.0 - Password Analysis Toolkit

    "We are fsociety. We are finally awake."
    """
    pass

if __name__ == "__main__":
    app()





