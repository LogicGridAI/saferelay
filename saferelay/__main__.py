#!/usr/bin/env python3
"""
saferelay — SafeRelay CLI
Zero-trust local DLP for AI-era workflows.
8 shields incl. Gov/CUI + exfiltration, 50+ canonical threat patterns.

This CLI shares ONE pattern engine with the SafeRelay SDK (client.py):
patterns, validators, labels, and the engine semantics (definition-order
precedence, claimed-span suppression, NFKC normalisation, exfiltration
bulk-block, fail-closed) are imported from .client so the `saferelay`
command, the SafeRelayClient class, and the Docker image all redact
identically to the Browser Relay / Desktop engine. No drift.
"""
from __future__ import annotations
__version__ = "3.7.3"

import argparse
import contextlib
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

try:
    import redis  # type: ignore[import-untyped]
    HAS_REDIS = True
except ImportError:
    HAS_REDIS = False

# ── Canonical pattern engine (single source of truth) ───────────────────────
# _PATTERNS entries: (type_id, group, compiled_regex, validator|None, strategy|ctx)
# groups: "devsec" | "fintech" | "corporate" | "civic" | "gov_cui"
# protect_relay_text mirrors dlp.js protectRelayText (precedence, claimed-span
# suppression, NFKC normalisation, exfiltration bulk-block, fail-closed).
from .client import (  # noqa: E402
    _PATTERNS,
    PATTERN_TYPES,
    protect_relay_text,
    check_exfiltration,
)

_LEGACY_DIR = Path.home() / ".safepaste"
_CONFIG_DIR = Path.home() / ".saferelay"
if _LEGACY_DIR.exists() and not _CONFIG_DIR.exists():
    try:
        _LEGACY_DIR.rename(_CONFIG_DIR)
    except OSError:
        _CONFIG_DIR = _LEGACY_DIR
VAULT_PATH = _CONFIG_DIR / "vault.json"
CONFIG_PATH = _CONFIG_DIR / "config.json"
REDIS_ENV_VAR = "SAFEPASTE_REDIS_URL"
REDIS_HASH_KEY = "saferelay:vault"
COUNTERS_PATH = _CONFIG_DIR / "vault_counters.json"   # numbers only, no values
REDIS_COUNTERS_KEY = "saferelay:vault:counters"
REDIS_LOCK_KEY = "saferelay:vault:lock"
LOCK_TIMEOUT_S = 30

LICENSE_VERIFY_URL = "https://logicgrid-commerce-worker.admin-thequanthub.workers.dev/license/validate"

# Which groups are free vs Pro. devsec = free; everything else = Pro.
FREE_GROUPS = {"devsec"}

DEFAULT_CONFIG: dict = {
    "is_licensed":      False,
    "license_key":      "",
    "license_tier":     "",
    "devsec_mode":      True,
    "fintech_shield":   True,
    "corporate_shield": True,
    "civic_shield":     True,
    "gov_cui_shield":   True,
    "exfil_shield":     True,
    "custom_keywords":  [],
}


# ── Config ───────────────────────────────────────────────────────────────────
def _load_config() -> dict:
    # An unreadable file must stop the run: ignoring it would silently drop the
    # Pro shields and the protected terms it holds.
    return {**DEFAULT_CONFIG, **_read_json(CONFIG_PATH)}


def _save_config(cfg: dict) -> None:
    _write_private(CONFIG_PATH, json.dumps(cfg, indent=2))


def _get_device_id() -> str:
    import platform, hashlib
    raw = "|".join([platform.node(), platform.machine(), platform.system()])
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


# ── License verification ─────────────────────────────────────────────────────
def verify_license(license_key: str, timeout: float = 30.0) -> tuple[bool, str]:
    key = license_key.strip()
    if not key:
        return False, ""
    device_id = _get_device_id()
    payload = json.dumps({"license_key": key, "device_id": device_id}).encode()
    req = urllib.request.Request(
        LICENSE_VERIFY_URL,
        data=payload,
        headers={"Content-Type": "application/json",
                 "User-Agent": f"saferelay-cli/{__version__}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
            if data.get("success") is True or data.get("valid") is True:
                tier = str(data.get("tier", "pro")).lower().strip()
                return True, tier
            return False, ""
    except Exception as exc:
        print(f"saferelay: license check failed — {exc}", file=sys.stderr)
        return False, ""


# ── Vault ────────────────────────────────────────────────────────────────────
class VaultError(Exception):
    """SafeRelay's own files cannot be used safely. Nothing may be overwritten."""


def _get_redis():
    url = os.environ.get(REDIS_ENV_VAR, "")
    if not url:
        return None
    # Falling back to the local file here would restart numbering in another
    # vault and could later reveal the wrong value.
    if not HAS_REDIS:
        raise VaultError(f"{REDIS_ENV_VAR} is set but the redis package is not "
                         "installed (pip install saferelay[redis])")
    try:
        r = redis.Redis.from_url(url, socket_timeout=2)
        r.ping()
        return r
    except Exception as exc:
        raise VaultError(f"cannot reach the Redis vault ({type(exc).__name__})") from None


def _write_private(path: Path, text: str) -> None:
    """Replace ``path`` in one step, readable by the current user only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:      # mkstemp: mode 0600
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        hint = (" Run --clear-vault to start a new vault."
                if path in (VAULT_PATH, COUNTERS_PATH) else " Repair or remove it.")
        raise VaultError(f"{path} cannot be read.{hint}") from None
    if not isinstance(data, dict):
        raise VaultError(f"{path} is not a SafeRelay file")
    return data


@contextlib.contextmanager
def _vault_lock():
    """One process at a time, so two runs can never mint the same placeholder."""
    r = _get_redis()
    deadline = time.monotonic() + LOCK_TIMEOUT_S
    if r:
        lock = r.lock(REDIS_LOCK_KEY, timeout=LOCK_TIMEOUT_S * 4,
                      blocking_timeout=LOCK_TIMEOUT_S)
        if not lock.acquire():
            raise VaultError("the vault is busy")
        try:
            yield
        finally:
            with contextlib.suppress(Exception):
                lock.release()
        return
    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_DIR / "vault.lock", "a+b") as fh:       # freed if we crash
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise VaultError("the vault is busy") from None
                time.sleep(0.05)
        try:
            yield
        finally:
            if os.name == "nt":
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)


def _load_vault() -> dict:
    r = _get_redis()
    if r:
        raw = r.hgetall(REDIS_HASH_KEY)
        return {k.decode(): v.decode() for k, v in raw.items()} if raw else {}
    return _read_json(VAULT_PATH)


def _load_counters() -> dict:
    r = _get_redis()
    if r:
        return {k.decode(): int(v) for k, v in r.hgetall(REDIS_COUNTERS_KEY).items()}
    return {k: int(v) for k, v in _read_json(COUNTERS_PATH).items()}


def _save_vault(vault: dict, counters: Optional[dict] = None) -> None:
    r = _get_redis()
    if r:
        if counters:
            r.hset(REDIS_COUNTERS_KEY, mapping=counters)
        if vault:
            r.hset(REDIS_HASH_KEY, mapping=vault)
        else:
            r.delete(REDIS_HASH_KEY)
        return
    if counters:
        _write_private(COUNTERS_PATH, json.dumps(counters))
    _write_private(VAULT_PATH, json.dumps(vault, indent=2))


def _clear_vault() -> None:
    """Forget every value but remember the numbers used, so a placeholder in an
    old document can never point at a new value."""
    try:
        old, counters = _load_vault(), _load_counters()
    except VaultError:
        if os.environ.get(REDIS_ENV_VAR):
            raise
        old, counters = {}, {}                 # unreadable file: start above any
        for label in PATTERN_TYPES + ["CUSTOM_TERM"]:       # plausible number
            counters[label] = int(time.time())
    for ph in old:
        label, _, num = ph.strip("[]").rpartition("_")
        if num.isdigit():
            counters[label] = max(counters.get(label, 0), int(num))
    _save_vault({}, counters)


# ── Shields (consumes client.py protect_relay_text) ──────────────────────────
# Map the CLI config/flags onto the canonical shields dict understood by the
# engine. devsec/basicProtection are the free tier (always on). Everything
# else is Pro and toggled off when not licensed or disabled via a flag.
def _build_shields(cfg: dict, is_pro: bool) -> dict:
    return {
        "basicProtection":    True,
        "devsec":             True,
        "fintech":            bool(is_pro and cfg.get("fintech_shield", True)),
        "corporate":          bool(is_pro and cfg.get("corporate_shield", True)),
        "civic":              bool(is_pro and cfg.get("civic_shield", True)),
        "gov_cui":            bool(is_pro and cfg.get("gov_cui_shield", True)),
        "exfiltrationShield": bool(is_pro and cfg.get("exfil_shield", True)),
        "customTerms":        False,
    }


class _BulkBlocked(Exception):
    """CLI-local: raised to the main() handler when the exfiltration shield
    (or a fail-closed engine error) blocks the relay."""

    def __init__(self, block: dict):
        self.block = block
        super().__init__(block.get("errorCode", "BLOCKED"))


def redact(text: str, shields: dict, vault: dict,
           custom_keywords: list[str], emoji: bool = True,
           counters: Optional[dict] = None) -> tuple[str, dict]:
    """Redact using the canonical engine in client.py.

    Delegates to protect_relay_text so ordering, claimed-span suppression,
    NFKC normalisation, the exfiltration bulk-block and fail-closed behaviour
    all match the Browser Relay / Desktop engine exactly. Custom NDA keywords
    are fed to the engine as CUSTOM_TERM patterns (word-boundary, verbatim).
    The CLI vault is populated by the engine for reversible --unmask.

    Returns (redacted_text, vault). Raises _BulkBlocked when the relay is
    blocked, so main() can emit a hard error instead of raw text.
    """
    terms = [k for k in (custom_keywords or []) if k and k.strip()]
    engine_shields = dict(shields)
    if terms:
        engine_shields["customTerms"] = True

    result = protect_relay_text(
        text, engine_shields, emoji=emoji, vault=vault, custom_terms=terms,
        counters=counters,
    )
    if result.get("blocked"):
        raise _BulkBlocked(result)
    return result["text"], vault


# ── Main ──────────────────────────────────────────────────────────────────────
def main() -> None:
    try:
        _main()
    except VaultError as exc:
        print(f"saferelay: ✗ {exc}. No text emitted.", file=sys.stderr)
        sys.exit(2)


def _main() -> None:
    cfg = _load_config()
    is_pro = bool(cfg.get("is_licensed"))

    p = argparse.ArgumentParser(
        prog="saferelay",
        description=(
            f"SafeRelay CLI v{__version__} — "
            f"8 shields, {len(PATTERN_TYPES)} canonical threat patterns. "
            "Zero-trust DLP for AI-assisted workflows. "
            "Free: DevSec Shield (API keys, cloud keys, IPs, crypto, env values). "
            "Pro: FinTech / Corporate / Civic / Gov-CUI shields, bulk "
            "exfiltration block, + reversible vault."
        ),
    )
    p.add_argument("input", nargs="?", type=argparse.FileType("r"), default=sys.stdin,
                   help="Input file (default: stdin).")
    p.add_argument("--unmask", metavar="PLACEHOLDER",
                   help="Reveal a vaulted placeholder, e.g. [US_SSN_1].")
    p.add_argument("--unlock", metavar="LICENSE_KEY",
                   help="Verify license key and enable Pro Shield Packs.")
    p.add_argument("--status", action="store_true",
                   help="Show current license tier and active shields.")
    p.add_argument("--clear-vault", action="store_true",
                   help="Wipe all vaulted values.")
    p.add_argument("--add-term", metavar="TERM",
                   help="Add a Custom Protected Term (server/client/project name) to always redact. Pro.")
    p.add_argument("--remove-term", metavar="TERM",
                   help="Remove a Custom Protected Term.")
    p.add_argument("--list-terms", action="store_true",
                   help="List all Custom Protected Terms.")
    p.add_argument("--pro", action="store_true",
                   help="Force Pro-tier for this run (no license call).")
    p.add_argument("--no-emoji", action="store_true",
                   help="Plain placeholders like [AWS_KEY_1] (no lock prefix).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    # Shield toggles
    p.add_argument("--no-fintech", action="store_true", help="Disable FinTech Shield.")
    p.add_argument("--no-corporate", action="store_true", help="Disable Corporate Shield.")
    p.add_argument("--no-civic", action="store_true", help="Disable Mission & Civic Shield.")
    p.add_argument("--no-gov-cui", action="store_true", help="Disable Gov / CUI Shield.")
    p.add_argument("--no-exfil", action="store_true",
                   help="Disable the Exfiltration Shield bulk-relay block.")
    p.add_argument("--mask", action="store_true", help="Alias for default redact mode.")

    args = p.parse_args()

    # Apply the --pro override BEFORE command dispatch so Pro-gated commands
    # (e.g. --add-term) honour it, not just the redact path.
    if args.pro:
        is_pro = True

    # ── --unlock ──────────────────────────────────────────────────────────────
    if args.unlock:
        key = (args.unlock.strip()
               or os.environ.get("SAFERELAY_LICENSE_KEY", "").strip()
               or os.environ.get("SAFEPASTE_LICENSE_KEY", "").strip())
        if not key:
            print("saferelay: pass LICENSE_KEY or set SAFERELAY_LICENSE_KEY", file=sys.stderr)
            sys.exit(1)
        print("saferelay: verifying license…", file=sys.stderr)
        ok, tier = verify_license(key)
        if ok:
            cfg["is_licensed"] = True
            cfg["license_key"] = key
            cfg["license_tier"] = tier
            _save_config(cfg)
            print(f"saferelay: ✓ License verified — tier={tier}. Pro Shield Packs enabled.")
        else:
            print("saferelay: ✗ Invalid license key. Check your key and try again.", file=sys.stderr)
            sys.exit(1)
        return

    # ── --status ──────────────────────────────────────────────────────────────
    if args.status:
        on, off = "✓ on", "✗ off"
        tier = cfg.get("license_tier", "free") if is_pro else "free"
        print(f"saferelay v{__version__}")
        print(f"  License   : {'Pro — ' + tier if is_pro else 'Free'}")
        print(f"  DevSec    : ✓ on (free)")
        print(f"  FinTech   : {on if is_pro and cfg.get('fintech_shield') else off}")
        print(f"  Corporate : {on if is_pro and cfg.get('corporate_shield') else off}")
        print(f"  Civic     : {on if is_pro and cfg.get('civic_shield') else off}")
        print(f"  Gov / CUI : {on if is_pro and cfg.get('gov_cui_shield') else off}")
        print(f"  Exfil     : {on if is_pro and cfg.get('exfil_shield') else off}")
        kws = cfg.get("custom_keywords", [])
        print(f"  NDA terms : {len(kws)} ({', '.join(kws[:3])}{'…' if len(kws) > 3 else ''})")
        print(f"  Patterns  : {len(PATTERN_TYPES)} canonical types, 8 shields")
        return

    # ── --clear-vault ─────────────────────────────────────────────────────────
    if args.clear_vault:
        with _vault_lock():
            _clear_vault()
        print("saferelay: vault cleared.")
        return

    # ── Custom Protected Terms (Pro) ──────────────────────────────────────────
    if args.add_term:
        if not is_pro:
            print("saferelay: Custom Protected Terms require Pro. Run --unlock <key>.", file=sys.stderr)
            sys.exit(1)
        term = args.add_term.strip()
        terms = cfg.get("custom_keywords", [])
        if term and term.lower() not in [t.lower() for t in terms]:
            terms.append(term)
            cfg["custom_keywords"] = terms
            _save_config(cfg)
            print(f"saferelay: added protected term '{term}' ({len(terms)} total).")
        else:
            print(f"saferelay: '{term}' already protected or empty.")
        return

    if args.remove_term:
        term = args.remove_term.strip()
        terms = cfg.get("custom_keywords", [])
        new_terms = [t for t in terms if t.lower() != term.lower()]
        cfg["custom_keywords"] = new_terms
        _save_config(cfg)
        print(f"saferelay: removed '{term}' ({len(new_terms)} remaining).")
        return

    if args.list_terms:
        terms = cfg.get("custom_keywords", [])
        if not terms:
            print("saferelay: no Custom Protected Terms set.")
        else:
            print(f"saferelay: {len(terms)} Custom Protected Term(s):")
            for t in terms:
                print(f"  • {t}")
        return

    # ── --unmask ──────────────────────────────────────────────────────────────
    if args.unmask:
        vault = _load_vault()
        ph = args.unmask.strip()
        if not ph.startswith("["):
            ph = f"[{ph}]"
        val = vault.get(ph)
        if val:
            print(val)
        else:
            print(f"saferelay: {ph} not found in vault.", file=sys.stderr)
            sys.exit(1)
        return

    # ── Apply CLI overrides ─────────────────────────────────────────────────────
    if args.pro:
        is_pro = True
    if args.no_fintech:
        cfg["fintech_shield"] = False
    if args.no_corporate:
        cfg["corporate_shield"] = False
    if args.no_civic:
        cfg["civic_shield"] = False
    if args.no_gov_cui:
        cfg["gov_cui_shield"] = False
    if args.no_exfil:
        cfg["exfil_shield"] = False

    # ── Read input ────────────────────────────────────────────────────────────
    try:
        text = args.input.read()
    except KeyboardInterrupt:
        sys.exit(0)

    # ── Redact ──────────────────────────────────────────────────────────────────
    shields = _build_shields(cfg, is_pro)
    custom = cfg.get("custom_keywords", []) if is_pro else []
    emoji = not args.no_emoji

    try:
        if is_pro:
            # Load, number and save under one lock; print only once saved.
            with _vault_lock():
                vault, counters = _load_vault(), _load_counters()
                redacted, vault = redact(text, shields, vault, custom,
                                         emoji=emoji, counters=counters)
                _save_vault(vault, counters)
        else:
            redacted, _ = redact(text, shields, {}, custom, emoji=emoji)
    except _BulkBlocked as blocked:
        b = blocked.block
        if b.get("errorCode") == "BULK_EXFILTRATION_RISK":
            cats = ", ".join(b.get("categories", [])) or "bulk export"
            print(
                f"saferelay: ✗ BLOCKED — bulk exfiltration risk "
                f"({cats}; {b.get('matchCount')} matches). "
                f"Relay refused; no text emitted. Use --no-exfil to override.",
                file=sys.stderr,
            )
        else:
            print(
                f"saferelay: ✗ BLOCKED — protection engine error "
                f"({b.get('errorCode')}). Relay refused (fail-closed).",
                file=sys.stderr,
            )
        sys.exit(2)

    print(redacted, end="")


if __name__ == "__main__":
    main()
