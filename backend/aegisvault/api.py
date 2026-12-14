"""FastAPI local REST API and SPA server for AegisVault."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aegisvault import __version__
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
    GeneratedSecret,
    PassphraseOptions,
    PasswordOptions,
    PinOptions,
    SecurityProfile,
    StrengthAnalysis,
    TokenOptions,
    TotpCodeResponse,
    VaultEntry,
    VaultEntryCreate,
    VaultEntryUpdate,
    VaultHealthReport,
    VaultSettings,
)
from aegisvault.storage import (
    EntryNotFoundError,
    VaultAlreadyExistsError,
    VaultAuthenticationError,
    VaultError,
    VaultLockedError,
    VaultManager,
    VaultNotFoundError,
    VaultRateLimitError,
)
from aegisvault.totp import InvalidTotpSecretError, generate_totp


class InitVaultRequest(BaseModel):
    vault_name: str = Field(default="Personal Vault", min_length=1, max_length=80)
    master_password: str = Field(min_length=8, max_length=256)
    profile: SecurityProfile = SecurityProfile.STANDARD
    overwrite: bool = False


class UnlockVaultRequest(BaseModel):
    master_password: str = Field(min_length=1, max_length=256)


class SwitchVaultRequest(BaseModel):
    vault_path: str = Field(min_length=1, max_length=512)


class AnalyzeRequest(BaseModel):
    password: str = Field(default="", max_length=4096)


class SettingsUpdateRequest(BaseModel):
    vault_name: str | None = Field(default=None, min_length=1, max_length=80)
    settings: VaultSettings


class ChangeMasterPasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=8, max_length=256)
    new_profile: SecurityProfile | None = None


class ImportEntriesRequest(BaseModel):
    entries: list[VaultEntryCreate] = Field(min_length=1, max_length=2000)


def _extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def _resolve_static_dir(explicit_dir: Path | None) -> Path | None:
    if explicit_dir and explicit_dir.is_dir():
        return explicit_dir
    pkg_static = Path(__file__).with_name("static")
    if pkg_static.is_dir():
        return pkg_static
    repo_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if repo_dist.is_dir():
        return repo_dist
    return None


def create_app(
    vault_path: str | Path | None = None,
    static_dir: str | Path | None = None,
) -> FastAPI:
    """Create and configure the AegisVault FastAPI application."""
    env_vault = os.environ.get("AEGISVAULT_PATH")
    resolved_vault = Path(vault_path) if vault_path else (Path(env_vault) if env_vault else None)
    manager = VaultManager(resolved_vault)

    app = FastAPI(
        title="AegisVault API",
        description="Local-first zero-knowledge password generator and encrypted vault API.",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
    )
    app.state.vault_manager = manager

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8420",
            "http://127.0.0.1:8420",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    def require_session(authorization: str | None = Header(default=None)) -> VaultManager:
        token = _extract_bearer_token(authorization)
        if not manager.is_unlocked():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Vault is locked. Unlock with your master password.",
            )
        if not manager.verify_session_token(token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session token.",
            )
        return manager

    @app.get("/api/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    # --- Stateless CSPRNG Generator Endpoints ---

    @app.post("/api/generator/password", response_model=GeneratedSecret)
    def api_generate_password(options: PasswordOptions) -> GeneratedSecret:
        try:
            return generate_password(options)
        except GeneratorConfigError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.post("/api/generator/passphrase", response_model=GeneratedSecret)
    def api_generate_passphrase(options: PassphraseOptions) -> GeneratedSecret:
        return generate_passphrase(options)

    @app.post("/api/generator/token", response_model=GeneratedSecret)
    def api_generate_token(options: TokenOptions) -> GeneratedSecret:
        return generate_token(options)

    @app.post("/api/generator/pin", response_model=GeneratedSecret)
    def api_generate_pin(options: PinOptions) -> GeneratedSecret:
        return generate_pin(options)

    @app.post("/api/generator/analyze", response_model=StrengthAnalysis)
    def api_analyze_password(req: AnalyzeRequest) -> StrengthAnalysis:
        return analyze_password_strength(req.password)

    # --- Vault Lifecycle & Auth Endpoints ---

    @app.get("/api/vault/status")
    def api_vault_status() -> dict[str, object]:
        return manager.get_status()

    @app.post("/api/vault/switch")
    def api_switch_vault(req: SwitchVaultRequest) -> dict[str, object]:
        target = Path(req.vault_path).expanduser()
        if target.suffix != ".aegis":
            target = target.with_suffix(".aegis")
        manager.set_vault_path(target)
        return manager.get_status()

    @app.post("/api/vault/init")
    def api_init_vault(req: InitVaultRequest) -> dict[str, object]:
        try:
            manager.create_vault(
                vault_name=req.vault_name,
                master_password=req.master_password,
                profile=req.profile,
                overwrite=req.overwrite,
            )
        except VaultAlreadyExistsError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        return {
            "status": manager.get_status(),
            "session_token": manager.session_token(),
        }

    @app.post("/api/vault/unlock")
    def api_unlock_vault(req: UnlockVaultRequest) -> dict[str, object]:
        try:
            manager.unlock_vault(req.master_password)
        except VaultNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except VaultRateLimitError as exc:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=str(exc),
                headers={"Retry-After": str(int(exc.retry_after_seconds) + 1)},
            ) from exc
        except VaultAuthenticationError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        return {
            "status": manager.get_status(),
            "session_token": manager.session_token(),
        }

    @app.post("/api/vault/lock")
    def api_lock_vault(vm: VaultManager = Depends(require_session)) -> dict[str, object]:
        vm.lock()
        return {"locked": True, "status": vm.get_status()}

    # --- Authenticated Vault Operations ---

    @app.get("/api/vault/entries", response_model=list[VaultEntry])
    def api_list_entries(
        q: str | None = Query(default=None),
        category: EntryCategory | None = Query(default=None),
        favorite: bool | None = Query(default=None),
        tag: str | None = Query(default=None),
        vm: VaultManager = Depends(require_session),
    ) -> list[VaultEntry]:
        entries = vm.list_entries()
        if category is not None:
            entries = [e for e in entries if e.category == category]
        if favorite is not None:
            entries = [e for e in entries if e.favorite == favorite]
        if tag:
            norm_tag = tag.strip().lower()
            entries = [e for e in entries if norm_tag in e.tags]
        if q:
            needle = q.strip().lower()
            entries = [
                e
                for e in entries
                if needle in e.title.lower()
                or needle in e.username.lower()
                or needle in e.url.lower()
                or any(needle in t for t in e.tags)
            ]
        return entries

    @app.post("/api/vault/entries", response_model=VaultEntry, status_code=status.HTTP_201_CREATED)
    def api_create_entry(
        entry: VaultEntryCreate,
        vm: VaultManager = Depends(require_session),
    ) -> VaultEntry:
        return vm.add_entry(entry)

    @app.get("/api/vault/entries/{entry_id}", response_model=VaultEntry)
    def api_get_entry(
        entry_id: str,
        vm: VaultManager = Depends(require_session),
    ) -> VaultEntry:
        try:
            return vm.get_entry(entry_id)
        except EntryNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.patch("/api/vault/entries/{entry_id}", response_model=VaultEntry)
    def api_update_entry(
        entry_id: str,
        patch: VaultEntryUpdate,
        vm: VaultManager = Depends(require_session),
    ) -> VaultEntry:
        try:
            return vm.update_entry(entry_id, patch)
        except EntryNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.delete("/api/vault/entries/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
    def api_delete_entry(
        entry_id: str,
        vm: VaultManager = Depends(require_session),
    ) -> Response:
        try:
            vm.delete_entry(entry_id)
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        except EntryNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.get("/api/vault/entries/{entry_id}/totp", response_model=TotpCodeResponse)
    def api_entry_totp(
        entry_id: str,
        vm: VaultManager = Depends(require_session),
    ) -> TotpCodeResponse:
        try:
            entry = vm.get_entry(entry_id)
        except EntryNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        if not entry.totp_secret.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This entry does not have a TOTP secret configured.",
            )
        try:
            return generate_totp(entry.totp_secret)
        except InvalidTotpSecretError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.get("/api/vault/health", response_model=VaultHealthReport)
    def api_vault_health(vm: VaultManager = Depends(require_session)) -> VaultHealthReport:
        return vm.get_health_report()

    @app.put("/api/vault/settings", response_model=VaultSettings)
    def api_update_settings(
        req: SettingsUpdateRequest,
        vm: VaultManager = Depends(require_session),
    ) -> VaultSettings:
        return vm.update_settings(req.settings, vault_name=req.vault_name)

    @app.post("/api/vault/master-password")
    def api_change_master_password(
        req: ChangeMasterPasswordRequest,
        vm: VaultManager = Depends(require_session),
    ) -> dict[str, object]:
        try:
            vm.change_master_password(
                current_password=req.current_password,
                new_password=req.new_password,
                new_profile=req.new_profile,
            )
        except VaultAuthenticationError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return {"status": vm.get_status(), "rotated": True}

    @app.get("/api/vault/export/encrypted")
    def api_export_encrypted_vault(vm: VaultManager = Depends(require_session)) -> Response:
        bundle_json = vm.export_encrypted_vault_json()
        filename = vm.vault_path.name
        return Response(
            content=bundle_json,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.post("/api/vault/import")
    def api_import_entries(
        req: ImportEntriesRequest,
        vm: VaultManager = Depends(require_session),
    ) -> dict[str, int]:
        added = vm.import_entries(req.entries)
        return {"imported_count": added}

    # --- Serve Frontend Production Build (if available) ---
    resolved_static = _resolve_static_dir(Path(static_dir) if static_dir else None)
    if resolved_static is not None:
        assets_dir = resolved_static / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str):
            if full_path.startswith("api/"):
                return JSONResponse({"detail": "Not found"}, status_code=404)
            candidate = resolved_static / full_path
            if full_path and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(resolved_static / "index.html")

    return app


app = create_app()
