"""End-to-end API integration tests and Typer CLI tests."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aegisvault.api import create_app
from aegisvault.cli import app as cli_app


def test_api_end_to_end_workflow(tmp_path: Path) -> None:
    app = create_app(vault_path=tmp_path / "api_vault.aegis")
    client = TestClient(app)

    assert client.get("/api/healthz").status_code == 200
    status_res = client.get("/api/vault/status")
    assert status_res.status_code == 200
    assert status_res.json()["exists"] is False
    assert status_res.headers["cache-control"].startswith("no-store")

    # Generator works statelessly
    gen_res = client.post("/api/generator/password", json={"length": 24, "exclude_ambiguous": True})
    assert gen_res.status_code == 200
    generated_pw = gen_res.json()["value"]
    assert len(generated_pw) == 24

    # Protected endpoints reject unauthenticated calls
    assert client.get("/api/vault/entries").status_code == 401

    # Initialize vault
    init_res = client.post(
        "/api/vault/init",
        json={
            "vault_name": "API Vault",
            "master_password": "StrongMaster#2026",
            "profile": "interactive",
        },
    )
    assert init_res.status_code == 200
    token = init_res.json()["session_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Create two entries sharing the same password
    c1 = client.post(
        "/api/vault/entries",
        headers=headers,
        json={
            "title": "Portal A",
            "username": "alice",
            "password": "SharedBadPassword!1",
            "totp_secret": "JBSWY3DPEHPK3PXP",
        },
    )
    assert c1.status_code == 201
    id1 = c1.json()["id"]

    c2 = client.post(
        "/api/vault/entries",
        headers=headers,
        json={
            "title": "Portal B",
            "username": "alice",
            "password": "SharedBadPassword!1",
        },
    )
    assert c2.status_code == 201

    # TOTP endpoint works
    totp_res = client.get(f"/api/vault/entries/{id1}/totp", headers=headers)
    assert totp_res.status_code == 200
    assert len(totp_res.json()["code"]) == 6

    # Health audit flags the reuse
    health_res = client.get("/api/vault/health", headers=headers)
    assert health_res.status_code == 200
    assert health_res.json()["reused_entries_count"] == 2

    # Rotate Portal A to unique generated password -> reuse disappears
    patch_res = client.patch(
        f"/api/vault/entries/{id1}",
        headers=headers,
        json={"password": generated_pw},
    )
    assert patch_res.status_code == 200
    health_after = client.get("/api/vault/health", headers=headers).json()
    assert health_after["reused_entries_count"] == 0

    # Export encrypted backup
    exp_res = client.get("/api/vault/export/encrypted", headers=headers)
    assert exp_res.status_code == 200
    assert "encrypted_payload" in exp_res.text

    # Lock invalidates token
    assert client.post("/api/vault/lock", headers=headers).status_code == 200
    assert client.get("/api/vault/entries", headers=headers).status_code == 401


def test_cli_commands(tmp_path: Path) -> None:
    runner = CliRunner()
    vault_file = tmp_path / "cli_vault.aegis"

    res_ver = runner.invoke(cli_app, ["version"])
    assert res_ver.exit_code == 0
    assert "AegisVault" in res_ver.stdout

    res_gen = runner.invoke(cli_app, ["gen", "--length", "18", "--count", "2"])
    assert res_gen.exit_code == 0
    assert "bits" in res_gen.stdout

    res_pp = runner.invoke(cli_app, ["passphrase", "--words", "5"])
    assert res_pp.exit_code == 0
    assert "Generated Passphrase" in res_pp.stdout

    # Init vault interactively
    res_init = runner.invoke(
        cli_app,
        ["init", "--vault", str(vault_file), "--name", "CLI Vault", "--profile", "interactive"],
        input="CliMaster!2026\nCliMaster!2026\n",
    )
    assert res_init.exit_code == 0
    assert vault_file.is_file()

    # Add entry interactively
    res_add = runner.invoke(
        cli_app,
        ["add", "--vault", str(vault_file), "--title", "GitLab", "--username", "dev", "--generate"],
        input="CliMaster!2026\n",
    )
    assert res_add.exit_code == 0
    assert "Saved entry" in res_add.stdout

    # Audit vault
    res_audit = runner.invoke(
        cli_app,
        ["audit", "--vault", str(vault_file)],
        input="CliMaster!2026\n",
    )
    assert res_audit.exit_code == 0
    assert "Security Score" in res_audit.stdout
