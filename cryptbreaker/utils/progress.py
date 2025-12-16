"""
Progress display utilities using Rich library.
Provides:
    - Beautiful progress bar
    - Live status updates
    - Speed/ETA calculations
    - Console formatting
"""
from rich.console import Console
from rich.progress import (
    Progress,
    SpinnerColumn,
    BarColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
    MofNCompleteColumn
)
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich import box
from datetime import datetime
import time

# Global console instance for all output
console = Console()

class CrackProgress:
    """
    Manages progress display for password cracking operations.
    Features:
        - Real-timw hash rate (passwords/second)
        - ETA calculation
        - Cracked password display
        - Beautiful formatting
    """
    def __init__(self, total: int, hash_type: str = "unknown", attack_mode: str = "dict"):
        self.total = total
        self.hash_type = hash_type
        self.attack_mode = attack_mode
        self.start_time = None
        self.cracked_passwords = []

        # Create progress bar
        self.progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(bar_width=40),
            MofNCompleteColumn(),
            TextColumn("."),
            TimeElapsedColumn(),
            TextColumn("."),
            TimeRemainingColumn(),
            console=console,
            expand=False
        )

        self.task_id = None

    def __enter__(self):
        """Start progress tracking."""
        self.start_time = time.time()
        self.progress.start()

        description = f"[cyan]Cracking {self.hash_type.upper()} ({self.attack_mode})"
        self.task_id = self.progress.add_task(description, total=self.total)

        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Stop progress tracking"""
        self.progress.stop()

        # show summary
        elapsed = time.time() - self.start_time
        self.show_summary(elapsed)

    def update(self, completed: int, hashrate: float = None):
        """
        Update progress.
        Args:
            completed: Number of passwords tried so far
            hashrate: Current hashes per second (optional)
        """
        extra = ""
        if hashrate:
            if hashrate > 1_000_000:
                extra = f" . {hashrate/1_000_000:.2f} KH/s"
            elif hashrate > 1_000:
                extra = f" . {hashrate/1_000:.2f} KH/s"
            else:
                extra = f" . {hashrate:.0f} H/s"

        self.progress.update(self.task_id, completed=completed, description=f"[cyan]Cracking {self.hash_type.upper()}{extra}")

    def add_cracked(self, hash_value: str, password: str):
        """Record a cracked password."""
        self.cracked_passwords.append({
            "hash": hash_value,
            "password": password,
            "time": datetime.now().strftime("%H:%M:%S")
        })

        # Show immediate feedback
        console.print(f"[bold green]✓ CRACKED:[/bold green] {hash_value[:16]}... -> [bold yellow]{password}[/bold yellow]")

    def show_summary(self, elapsed_time: float):
        """Display final summary."""
        console.print()

        if self.cracked_passwords:
            # Create results table
            table = Table(title="[bold green]🎯 Cracked Passwords", box=box.ROUNDED)
            table.add_column("Hash", style="cyan", no_wrap=True)
            table.add_column("Password", style="yellow")
            table.add_column("Time", style="dim")

            for item in self.cracked_passwords:
                table.add_row(
                    item["hash"][:32] + "...",
                    item["password"],
                    item["time"]
                )
            console.print(table)
        else:
            console.print("[bold red]No passwords cracked[/bold red]")

        # Stats
        avg_rate = self.total / elapsed_time if elapsed_time > 0 else 0
        console.print(f"\n[dim]Total time: {elapsed_time:.2f}s | Avg rate: {avg_rate:.0f} H/s[/dim]")

def print_banner():
    """Display the CryptBreaker ASCII banner."""
    banner = """
[bold red]
  ▄████▄   ██▀███ ▓██   ██▓ ██▓███  ▄▄▄█████▓    ▄▄▄▄    ██▀███  ▓█████ ▄▄▄       ██ ▄█▀▓█████  ██▀███
 ▒██▀ ▀█  ▓██ ▒ ██▒▒██  ██▒▓██░  ██▒▓  ██▒ ▓▒   ▓█████▄ ▓██ ▒ ██▒▓█   ▀▒████▄     ██▄█▒ ▓█   ▀ ▓██ ▒ ██▒
 ▒▓█    ▄ ▓██ ░▄█ ▒ ▒██ ██░▓██░ ██▓▒▒ ▓██░ ▒░   ▒██▒ ▄██▓██ ░▄█ ▒▒███  ▒██  ▀█▄  ▓███▄░ ▒███   ▓██ ░▄█ ▒
 ▒▓▓▄ ▄██▒▒██▀▀█▄   ░ ▐██▓░▒██▄█▓▒ ▒░ ▓██▓ ░    ▒██░█▀  ▒██▀▀█▄  ▒▓█  ▄░██▄▄▄▄██ ▓██ █▄ ▒▓█  ▄ ▒██▀▀█▄
 ▒ ▓███▀ ░░██▓ ▒██▒ ░ ██▒▓░▒██▒ ░  ░  ▒██▒ ░    ░▓█  ▀█▓░██▓ ▒██▒░▒████▒▓█   ▓██▒▒██▒ █▄░▒████▒░██▓ ▒██▒
 ░ ░▒ ▒  ░░ ▒▓ ░▒▓░  ██▒▒▒ ▒▓▒░ ░  ░  ▒ ░░      ░▒▓███▀▒░ ▒▓ ░▒▓░░░ ▒░ ░▒▒   ▓▒█░▒ ▒▒ ▓▒░░ ▒░ ░░ ▒▓ ░▒▓░
   ░  ▒     ░▒ ░ ▒░▓██ ░▒░ ░▒ ░         ░       ▒░▒   ░   ░▒ ░ ▒░ ░ ░  ░ ▒   ▒▒ ░░ ░▒ ▒░ ░ ░  ░  ░▒ ░ ▒░
[/bold red][bold white]                                                       v1.0.0
                      "We are fsociety. We are finally awake."[/bold white]
    """
    console.print(banner)

def print_info(title: str, data: dict):
    """
    Display information in a nice panel.
    """
    content = "\n".join([f"[cyan]{k}:[/cyan] {v}" for k, v in data.items()])
    panel = Panel(content, title=f"[bold]{title}[/bold]", border_style="blue")
    console.print(panel)

def print_success(message: str):
    """Print show_success message."""
    console.print(f"[bold green]✓[/bold green] {message}")

def print_error(message: str):
    """Print error message."""
    console.print(f"[bold red]✗[/bold red] {message}")

def print_warning(message: str):
    """Print warning message."""
    console.print(f"[bold yellow]⚠[/bold yellow] {message}")

# Test the Progress bar
if __name__ == "__main__":
    print_banner()

    print_info("Test Target", {
        "Hash":"5f4dcc3b5aa765d61d8327deb882cf99",
        "Type": "MD5",
        "Attack": "Dictionary",
        "Wordlist": "rockyou.txt (14M words)"
    })

    # Simulate cracking
    with CrackProgress(total=1000, hash_type="md5", attack_mode="dict") as progress:
        for i in range(1000):
            time.sleep(0.001)  # Simulate work
            progress.update(i + 1, hashrate=1000 / (time.time() - progress.start_time))

            # Simulate finding password at 50%
            if i == 500:
                progress.add_cracked("5f4dcc3b5aa765d61d8327deb882cf99", "password")








