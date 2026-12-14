"""Vault security health audit: password reuse detection, strength & staleness scoring."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from aegisvault.crypto import keyed_password_fingerprint
from aegisvault.generator import analyze_password_strength
from aegisvault.models import (
    ReusedPasswordGroup,
    StalePasswordIssue,
    VaultHealthReport,
    VaultPayload,
    WeakPasswordIssue,
)


def _parse_iso_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp safely as timezone-aware UTC."""
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def audit_vault_health(
    payload: VaultPayload,
    vault_key: bytes | bytearray,
    now: datetime | None = None,
) -> VaultHealthReport:
    """Run a comprehensive security audit across all unlocked vault entries."""
    current_time = now or datetime.now(timezone.utc)
    stale_threshold = payload.settings.stale_password_days

    fp_groups: dict[str, list[tuple[str, str]]] = defaultdict(list)
    weak_entries: list[WeakPasswordIssue] = []
    stale_entries: list[StalePasswordIssue] = []

    entries_with_passwords = 0
    totp_enabled_count = 0
    strong_count = 0

    for entry in payload.entries:
        if entry.totp_secret.strip():
            totp_enabled_count += 1

        if not entry.password:
            continue

        entries_with_passwords += 1
        fp = keyed_password_fingerprint(vault_key, entry.password)
        fp_groups[fp].append((entry.id, entry.title))

        analysis = analyze_password_strength(entry.password)
        if analysis.label in ("Critical", "Weak") or analysis.entropy_bits < 55.0:
            weak_entries.append(
                WeakPasswordIssue(
                    entry_id=entry.id,
                    title=entry.title,
                    username=entry.username,
                    entropy_bits=analysis.entropy_bits,
                    label=analysis.label,
                    warnings=analysis.warnings,
                )
            )
        elif analysis.label in ("Strong", "Very Strong"):
            strong_count += 1

        try:
            pw_updated = _parse_iso_utc(entry.password_updated_at)
            days_old = max(0, (current_time - pw_updated).days)
            if days_old >= stale_threshold:
                stale_entries.append(
                    StalePasswordIssue(
                        entry_id=entry.id,
                        title=entry.title,
                        username=entry.username,
                        days_old=days_old,
                        password_updated_at=entry.password_updated_at,
                    )
                )
        except ValueError:
            pass

    reused_groups: list[ReusedPasswordGroup] = []
    reused_entries_count = 0
    for fp, members in fp_groups.items():
        if len(members) >= 2:
            reused_entries_count += len(members)
            reused_groups.append(
                ReusedPasswordGroup(
                    fingerprint_id=fp,
                    count=len(members),
                    entry_ids=[m[0] for m in members],
                    entry_titles=[m[1] for m in members],
                    risk_level="critical" if len(members) >= 3 else "high",
                )
            )

    reused_groups.sort(key=lambda g: g.count, reverse=True)
    weak_entries.sort(key=lambda w: w.entropy_bits)
    stale_entries.sort(key=lambda s: s.days_old, reverse=True)

    # Calculate overall security score (0-100)
    if entries_with_passwords == 0:
        score = 100
    else:
        reused_ratio = reused_entries_count / entries_with_passwords
        weak_ratio = len(weak_entries) / entries_with_passwords
        stale_ratio = len(stale_entries) / entries_with_passwords

        penalty = (reused_ratio * 50.0) + (weak_ratio * 35.0) + (stale_ratio * 15.0)
        # Extra penalty per duplicate cluster to emphasize eliminating password reuse
        penalty += min(20.0, len(reused_groups) * 4.0)
        score = int(max(0, min(100, round(100.0 - penalty))))

    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return VaultHealthReport(
        overall_score=score,
        grade=grade,
        total_entries=len(payload.entries),
        entries_with_passwords=entries_with_passwords,
        reused_groups=reused_groups,
        reused_entries_count=reused_entries_count,
        weak_entries=weak_entries,
        stale_entries=stale_entries,
        totp_enabled_count=totp_enabled_count,
        strong_count=strong_count,
    )
