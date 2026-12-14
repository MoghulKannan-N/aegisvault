"""Rich CLI for AegisVault — password generation, encrypted vault ops, and security audit."""

from __future__ import annotations

import os
import threading
import time
import webbrowser
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from aegisvault import __version__
from aegisvault.api import create_app
from aegisvault.generator import (
    GeneratorConfigError,
    analyze_password_strength,
    generate_passphrase,
    generate_password,
    generate_pin,
    generate_token,
)
from aegisvault.models import (
    EntryCategory,
    PassphraseOptions,
    PasswordOptions,
    PinOptions,
    SecurityProfile,
    TokenOptions,
    VaultEntryCreate,
)
from aegisvault.storage import (
    DEFAULT_VAULT_PATH,
    EntryNotFoundError,
    VaultAlreadyExistsError,
    VaultAuthenticationError,
    VaultError,
    VaultManager,
    VaultNotFoundError,
)
from aegisvault.totp import InvalidTotpSecretError, generate_totp

app = typer.Typer(
    name="aegis",
    help="AegisVault — Zero-Knowledge Password Generator & Encrypted Local Vault.",
    no_args_is_help=True,
)
console = Console()


def _prompt_master_password(confirm: bool = False, prompt_text: str = "Master password") -> str:
    pw = Prompt.ask(prompt_text, password=True)
    if confirm:
        pw2 = Prompt.ask("Confirm master password", password=True)
        if pw != pw2:
            console.print("[red]Error:[/red] Master passwords do not match.")
            raise typer.Exit(code=1)
    return pw


def _open_unlocked_vault(vault: Path) -> VaultManager:
    vm = VaultManager(vault)
    if not vm.exists():
        console.print(f"[red]Vault not found:[/red] {vault}")
        console.print("Run [bold]aegis init[/bold] to create a new encrypted vault.")
        raise typer.Exit(code=1)
    pw = _prompt_master_password()
    try:
        vm.unlock_vault(pw)
    except (VaultAuthenticationError, VaultNotFoundError, VaultError) as exc:
        console.print(f"[red]Unlock failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    return vm


@app.command()
def version() -> None:
    """Show AegisVault version."""
    console.print(f"AegisVault v{__version__} (Argon2id + HKDF-SHA256 + AES-256-GCM)")


@app.command()
def gen(
    length: int = typer.Option(20, "--length", "-l", min=8, max=128, help="Password length"),
    uppercase: bool = typer.Option(True, "--upper/--no-upper", help="Include uppercase A-Z"),
    lowercase: bool = typer.Option(True, "--lower/--no-lower", help="Include lowercase a-z"),
    digits: bool = typer.Option(True, "--digits/--no-digits", help="Include digits 0-9"),
    symbols: bool = typer.Option(True, "--symbols/--no-symbols", help="Include symbols"),
    exclude_ambiguous: bool = typer.Option(
        False, "--exclude-ambiguous", "-a", help="Exclude 0, O, o, 1, l, I, |"
    ),
    avoid_sequential: bool = typer.Option(False, "--no-seq", help="Avoid sequential characters"),
    avoid_repeating: bool = typer.Option(False, "--no-rep", help="Avoid adjacent repeating chars"),
    count: int = typer.Option(1, "--count", "-c", min=1, max=20, help="Number of passwords"),
) -> None:
    """Generate cryptographically secure random passwords."""
    opts = PasswordOptions(
        length=length,
        uppercase=uppercase,
        lowercase=lowercase,
        digits=digits,
        symbols=symbols,
        exclude_ambiguous=exclude_ambiguous,
        avoid_sequential=avoid_sequential,
        avoid_repeating=avoid_repeating,
    )
    try:
        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan")
        table.add_column("#", style="dim", width=3)
        table.add_column("Generated Password", style="bold green")
        table.add_column("Entropy", justify="right")
        table.add_column("Strength", justify="center")
        table.add_column("Crack Time (Argon2id)")

        for idx in range(1, count + 1):
            res = generate_password(opts)
            table.add_row(
                str(idx),
                res.value,
                f"{res.analysis.entropy_bits} bits",
                res.analysis.label,
                res.analysis.crack_time_argon2id,
            )
        console.print(table)
    except GeneratorConfigError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command()
def passphrase(
    words: int = typer.Option(5, "--words", "-w", min=3, max=12, help="Number of words"),
    separator: str = typer.Option("-", "--sep", "-s", help="Word separator (-, _, ., space, /)"),
    capitalize: str = typer.Option("title", "--cap", help="title | lower | upper | random"),
    include_number: bool = typer.Option(True, "--number/--no-number", help="Append random digit"),
    include_symbol: bool = typer.Option(False, "--symbol/--no-symbol", help="Append random symbol"),
) -> None:
    """Generate a memorable Diceware-style passphrase."""
    opts = PassphraseOptions(
        word_count=words,
        separator=separator,  # type: ignore[arg-type]
        capitalize=capitalize,  # type: ignore[arg-type]
        include_number=include_number,
        include_symbol=include_symbol,
    )
    res = generate_passphrase(opts)
    console.print(
        Panel(
            f"[bold green]{res.value}[/bold green]\n\n"
            f"[dim]Entropy:[/dim] {res.analysis.entropy_bits} bits  |  "
            f"[dim]Rating:[/dim] {res.analysis.label}  |  "
            f"[dim]Argon2id Crack Time:[/dim] {res.analysis.crack_time_argon2id}",
            title="Generated Passphrase",
            border_style="cyan",
        )
    )


@app.command()
def token(
    fmt: str = typer.Option("base64url", "--format", "-f", help="base64url | hex | uuid"),
    byte_length: int = typer.Option(32, "--bytes", "-b", min=16, max=64, help="Byte length"),
) -> None:
    """Generate a high-entropy developer API token or UUIDv4."""
    res = generate_token(TokenOptions(format=fmt, byte_length=byte_length))  # type: ignore[arg-type]
    console.print(f"[bold green]{res.value}[/bold green] [dim]({res.analysis.entropy_bits} bits)[/dim]")


@app.command()
def pin(
    length: int = typer.Option(6, "--length", "-l", min=4, max=16, help="PIN digits"),
) -> None:
    """Generate a secure numeric PIN avoiding repeating/sequential digits."""
    res = generate_pin(PinOptions(length=length))
    console.print(f"[bold green]{res.value}[/bold green] [dim]({res.analysis.entropy_bits} bits)[/dim]")


@app.command()
def analyze() -> None:
    """Analyze the cryptographic strength of a password without storing it."""
    pw = Prompt.ask("Password to analyze", password=True)
    res = analyze_password_strength(pw)
    console.print(
        Panel(
            f"[bold]Strength:[/bold] {res.label} ({res.score}/100)\n"
            f"[bold]Entropy:[/bold] {res.entropy_bits} bits  |  [bold]Length:[/bold] {res.length}\n"
            f"[bold]Fast GPU Crack Est.:[/bold] {res.crack_time_offline_fast}\n"
            f"[bold]Argon2id Crack Est.:[/bold] {res.crack_time_argon2id}"
            + (
                "\n[yellow]Warnings:[/yellow]\n  - " + "\n  - ".join(res.warnings)
                if res.warnings
                else "\n[green]No predictable pattern warnings detected.[/green]"
            ),
            title="Cryptographic Strength Analysis",
            border_style="cyan",
        )
    )


@app.command()
def init(
    vault: Path = typer.Option(DEFAULT_VAULT_PATH, "--vault", "-v", help="Path to .aegis vault file"),
    name: str = typer.Option("Personal Vault", "--name", "-n", help="Vault display name"),
    profile: SecurityProfile = typer.Option(
        SecurityProfile.STANDARD, "--profile", "-p", help="Argon2id profile: interactive | standard | high"
    ),
    overwrite: bool = typer.Option(False, "--overwrite", help="Overwrite existing vault file"),
) -> None:
    """Initialize a new Argon2id + AES-256-GCM encrypted local vault."""
    vm = VaultManager(vault)
    if vm.exists() and not overwrite:
        console.print(f"[red]Vault already exists:[/red] {vault}")
        raise typer.Exit(code=1)

    pw = _prompt_master_password(confirm=True, prompt_text="Create master password (min 8 chars)")
    try:
        payload = vm.create_vault(name, pw, profile=profile, overwrite=overwrite)
    except (VaultAlreadyExistsError, VaultError) as exc:
        console.print(f"[red]Failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        vm.lock()

    console.print(
        Panel(
            f"[green]Encrypted vault initialized![/green]\n\n"
            f"[bold]Path:[/bold] {vault}\n"
            f"[bold]Vault ID:[/bold] {payload.vault_id}\n"
            f"[bold]KDF Profile:[/bold] Argon2id ({profile.value})\n"
            f"[bold]Cipher:[/bold] AES-256-GCM",
            title="AegisVault Created",
            border_style="green",
        )
    )


@app.command()
def add(
    title: str = typer.Option(..., "--title", "-t", prompt="Title"),
    username: str = typer.Option("", "--username", "-u", prompt="Username / Email"),
    url: str = typer.Option("", "--url", help="Website URL"),
    category: EntryCategory = typer.Option(EntryCategory.LOGIN, "--category", "-c"),
    gen_password: bool = typer.Option(False, "--generate", "-g", help="Auto-generate strong password"),
    length: int = typer.Option(20, "--length", "-l", min=8, max=128),
    vault: Path = typer.Option(DEFAULT_VAULT_PATH, "--vault", "-v"),
) -> None:
    """Add a new encrypted credential entry to the vault."""
    vm = _open_unlocked_vault(vault)
    try:
        if gen_password:
            password = generate_password(PasswordOptions(length=length)).value
            console.print(f"[cyan]Generated strong {length}-char password.[/cyan]")
        else:
            password = Prompt.ask("Entry password (leave blank to auto-generate)", password=True, default="")
            if not password:
                password = generate_password(PasswordOptions(length=length)).value
                console.print(f"[cyan]Auto-generated strong {length}-char password.[/cyan]")

        entry = vm.add_entry(
            VaultEntryCreate(
                title=title,
                username=username,
                password=password,
                url=url,
                category=category,
            )
        )
        console.print(f"[green]Saved entry[/green] [bold]{entry.title}[/bold] (id: [dim]{entry.id}[/dim])")
    finally:
        vm.lock()


@app.command("list")
def list_entries(
    vault: Path = typer.Option(DEFAULT_VAULT_PATH, "--vault", "-v"),
    category: Optional[EntryCategory] = typer.Option(None, "--category", "-c"),
    search: Optional[str] = typer.Option(None, "--search", "-s"),
) -> None:
    """List vault entries (passwords masked)."""
    vm = _open_unlocked_vault(vault)
    try:
        entries = vm.list_entries()
        if category:
            entries = [e for e in entries if e.category == category]
        if search:
            q = search.lower()
            entries = [
                e for e in entries if q in e.title.lower() or q in e.username.lower() or q in e.url.lower()
            ]

        table = Table(title=f"Vault Entries ({len(entries)})", box=box.ROUNDED)
        table.add_column("ID (prefix)", style="dim", width=10)
        table.add_column("Title", style="bold white")
        table.add_column("Username", style="cyan")
        table.add_column("Category")
        table.add_column("2FA", justify="center")
        table.add_column("Strength")

        for e in entries:
            strength = analyze_password_strength(e.password).label if e.password else "-"
            table.add_row(
                e.id[:8],
                ("★ " if e.favorite else "") + e.title,
                e.username or "-",
                e.category.value,
                "TOTP" if e.totp_secret else "-",
                strength,
            )
        console.print(table)
    finally:
        vm.lock()


@app.command()
def get(
    entry_id: str = typer.Argument(..., help="Full or prefix UUID of the entry"),
    vault: Path = typer.Option(DEFAULT_VAULT_PATH, "--vault", "-v"),
    reveal: bool = typer.Option(False, "--reveal", "-r", help="Print plaintext password"),
) -> None:
    """Inspect a specific vault entry (and live TOTP if configured)."""
    vm = _open_unlocked_vault(vault)
    try:
        matches = [e for e in vm.list_entries() if e.id.startswith(entry_id)]
        if not matches:
            console.print(f"[red]No entry matching '{entry_id}'[/red]")
            raise typer.Exit(code=1)
        if len(matches) > 1:
            console.print(f"[yellow]Ambiguous prefix '{entry_id}' matched {len(matches)} entries.[/yellow]")
            raise typer.Exit(code=1)
        e = matches[0]
        pw_display = e.password if reveal else ("•" * min(16, max(8, len(e.password))))
        totp_line = ""
        if e.totp_secret:
            try:
                t = generate_totp(e.totp_secret)
                totp_line = f"\n[bold]TOTP 2FA:[/bold] [bold cyan]{t.code}[/bold cyan] ({t.remaining_seconds}s remaining)"
            except InvalidTotpSecretError:
                totp_line = "\n[bold]TOTP 2FA:[/bold] [red]Invalid secret[/red]"

        console.print(
            Panel(
                f"[bold]Title:[/bold] {e.title}\n"
                f"[bold]Username:[/bold] {e.username or '-'}\n"
                f"[bold]Password:[/bold] {pw_display}\n"
                f"[bold]URL:[/bold] {e.url or '-'}\n"
                f"[bold]Category:[/bold] {e.category.value}\n"
                f"[bold]Updated:[/bold] {e.password_updated_at}"
                + totp_line,
                title=f"Entry {e.id}",
                border_style="cyan",
            )
        )
    finally:
        vm.lock()


@app.command()
def audit(
    vault: Path = typer.Option(DEFAULT_VAULT_PATH, "--vault", "-v"),
) -> None:
    """Run a security health audit detecting reused, weak, and stale passwords."""
    vm = _open_unlocked_vault(vault)
    try:
        report = vm.get_health_report()
        color = "green" if report.overall_score >= 85 else ("yellow" if report.overall_score >= 60 else "red")
        console.print(
            Panel(
                f"[bold {color}]Security Score: {report.overall_score}/100 (Grade {report.grade})[/bold {color}]\n"
                f"Total Entries: {report.total_entries}  |  "
                f"Reused Accounts: [bold red]{report.reused_entries_count}[/bold red]  |  "
                f"Weak Passwords: [bold yellow]{len(report.weak_entries)}[/bold yellow]  |  "
                f"Stale: {len(report.stale_entries)}  |  "
                f"2FA Enabled: {report.totp_enabled_count}",
                title="AegisVault Security Audit",
                border_style=color,
            )
        )

        if report.reused_groups:
            t_reuse = Table(title="Reused Password Clusters (CRITICAL)", box=box.ROUNDED, border_style="red")
            t_reuse.add_column("Risk", style="bold red")
            t_reuse.add_column("Count", justify="right")
            t_reuse.add_column("Affected Accounts")
            for grp in report.reused_groups:
                t_reuse.add_row(grp.risk_level.upper(), str(grp.count), ", ".join(grp.entry_titles))
            console.print(t_reuse)

        if report.weak_entries:
            t_weak = Table(title="Weak Passwords", box=box.ROUNDED, border_style="yellow")
            t_weak.add_column("Title", style="bold")
            t_weak.add_column("Entropy")
            t_weak.add_column("Rating")
            t_weak.add_column("Warnings")
            for w in report.weak_entries:
                t_weak.add_row(w.title, f"{w.entropy_bits} bits", w.label, "; ".join(w.warnings) or "-")
            console.print(t_weak)

        if not report.reused_groups and not report.weak_entries and not report.stale_entries:
            console.print("[bold green]All passwords are unique, strong, and up to date![/bold green]")
    finally:
        vm.lock()


@app.command("rotate-master")
def rotate_master(
    vault: Path = typer.Option(DEFAULT_VAULT_PATH, "--vault", "-v"),
    profile: Optional[SecurityProfile] = typer.Option(None, "--profile", "-p"),
) -> None:
    """Change the vault's master password and rotate the underlying 256-bit Vault Key."""
    vm = VaultManager(vault)
    if not vm.exists():
        console.print(f"[red]Vault not found:[/red] {vault}")
        raise typer.Exit(code=1)
    current_pw = _prompt_master_password(prompt_text="Current master password")
    try:
        vm.unlock_vault(current_pw)
    except VaultError as exc:
        console.print(f"[red]Unlock failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    try:
        new_pw = _prompt_master_password(confirm=True, prompt_text="New master password (min 8 chars)")
        if Confirm.ask("Proceed with master password & Vault Key rotation?", default=True):
            vm.change_master_password(current_pw, new_pw, new_profile=profile)
            console.print("[bold green]Master password and 256-bit Vault Key rotated successfully.[/bold green]")
    finally:
        vm.lock()


@app.command()
def serve(
    vault: Path = typer.Option(DEFAULT_VAULT_PATH, "--vault", "-v", help="Default .aegis vault file"),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (localhost recommended)"),
    port: int = typer.Option(8420, "--port", "-p", help="HTTP port"),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not auto-open browser"),
) -> None:
    """Launch the local AegisVault web application server."""
    os.environ["AEGISVAULT_PATH"] = str(vault)
    fastapi_app = create_app(vault_path=vault)
    url = f"http://{host}:{port}"
    console.print(
        Panel(
            f"[bold green]AegisVault Local Server Running[/bold green]\n\n"
            f"[bold]URL:[/bold] [link={url}]{url}[/link]\n"
            f"[bold]Vault:[/bold] {vault}\n"
            f"[dim]Press Ctrl+C to stop and lock active sessions.[/dim]",
            title="AegisVault Web UI",
            border_style="cyan",
        )
    )
    if not no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(fastapi_app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    app()
