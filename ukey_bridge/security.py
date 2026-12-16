"""
Security helpers for UKey macOS service.

Handles:
  - Allowed origin checking (HTTPS domain whitelist and Chromium extension ID)
  - Safe public-file resolution
"""

import logging
import os
import re
from pathlib import Path
from typing import FrozenSet, Iterable, Mapping, Optional, Tuple, Union
from urllib.parse import unquote, urlsplit

logger = logging.getLogger(__name__)


# Deployers: add the HTTPS origins of the pages that talk to this bridge,
# or configure them persistently in ~/.ukey-bridge/allowed_origins.txt
# (one host or .suffix / *.suffix per line; hot-reloaded automatically).
# Kept neutral in the repository; tests override these at import time.
ALLOWED_ORIGIN_HOSTS = frozenset()
ALLOWED_ORIGIN_SUFFIXES = ()

ALLOWED_ORIGINS_FILE_ENV = "UKEY_ALLOWED_ORIGINS_FILE"
ALLOWED_ORIGINS_ENV = "UKEY_ALLOWED_ORIGINS"

# Chromium extension origin: chrome-extension://<32 a-p chars>
_EXTENSION_ORIGIN_PATTERN = re.compile(r"^chrome-extension://[a-p]{32}$")
# Strict FQDN pattern: at least two valid DNS labels (rejects *, single-label TLDs, ports, paths)
_FQDN_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

# Cache: (path_str, mtime_ns, size, hosts, suffixes)
_file_origins_cache: Optional[
    Tuple[str, Optional[int], Optional[int], FrozenSet[str], Tuple[str, ...]]
] = None


class PublicFileError(ValueError):
    pass


def get_allowed_origins_file() -> Path:
    """Return the path to the persistent user-managed allowed origins file."""
    override = os.environ.get(ALLOWED_ORIGINS_FILE_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".ukey-bridge" / "allowed_origins.txt"


def _parse_origin_entry(raw: str, *, source: str) -> Tuple[Optional[str], Optional[str]]:
    """Parse one allowlist entry into (exact_host, subdomain_suffix)."""
    entry = raw.split("#", 1)[0].strip().lower()
    if not entry:
        return None, None

    if entry.startswith("https://"):
        try:
            parsed = urlsplit(entry)
            host = (parsed.hostname or "").lower()
            port = parsed.port
        except ValueError:
            logger.warning("Ignoring malformed origin entry in %s: %r", source, entry)
            return None, None

        if (
            parsed.scheme == "https"
            and host
            and parsed.username is None
            and parsed.password is None
            and port is None
            and parsed.netloc.lower() == host
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
            and _FQDN_PATTERN.fullmatch(host)
        ):
            return host, None
        logger.warning("Ignoring invalid HTTPS origin entry in %s: %r", source, entry)
        return None, None

    if entry.startswith("*."):
        entry = entry[1:]

    if entry.startswith("."):
        domain = entry[1:]
        if _FQDN_PATTERN.fullmatch(domain):
            return None, entry
        logger.warning("Ignoring invalid origin suffix in %s: %r", source, entry)
        return None, None

    if _FQDN_PATTERN.fullmatch(entry):
        return entry, None

    logger.warning("Ignoring invalid origin entry in %s: %r", source, entry)
    return None, None


def _parse_origin_entries(
    entries: Iterable[str], *, source: str
) -> Tuple[FrozenSet[str], Tuple[str, ...]]:
    hosts = set()
    suffixes = []
    seen_suffixes = set()
    for raw in entries:
        host, suffix = _parse_origin_entry(raw, source=source)
        if host:
            hosts.add(host)
        elif suffix and suffix not in seen_suffixes:
            seen_suffixes.add(suffix)
            suffixes.append(suffix)
    return frozenset(hosts), tuple(suffixes)


def _load_file_origins() -> Tuple[FrozenSet[str], Tuple[str, ...]]:
    """Load allowed origins from ~/.ukey-bridge/allowed_origins.txt with mtime caching."""
    global _file_origins_cache

    path = get_allowed_origins_file()
    path_str = str(path)
    try:
        st = path.stat()
    except OSError:
        if (
            _file_origins_cache is None
            or _file_origins_cache[:3] != (path_str, None, None)
        ):
            _file_origins_cache = (path_str, None, None, frozenset(), ())
        return frozenset(), ()

    sig = (path_str, st.st_mtime_ns, st.st_size)
    if _file_origins_cache is not None and _file_origins_cache[:3] == sig:
        return _file_origins_cache[3], _file_origins_cache[4]

    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        logger.warning("Failed to read allowed origins file %s: %s", path_str, exc)
        return frozenset(), ()

    hosts, suffixes = _parse_origin_entries(text.splitlines(), source=path_str)
    _file_origins_cache = (path_str, st.st_mtime_ns, st.st_size, hosts, suffixes)
    logger.info(
        "Loaded allowed origins from %s (hosts=%d, suffixes=%d)",
        path_str,
        len(hosts),
        len(suffixes),
    )
    return hosts, suffixes


def _load_env_origins() -> Tuple[FrozenSet[str], Tuple[str, ...]]:
    raw = os.environ.get(ALLOWED_ORIGINS_ENV, "").strip()
    if not raw:
        return frozenset(), ()
    entries = [part for part in re.split(r"[\s,]+", raw) if part]
    return _parse_origin_entries(entries, source=ALLOWED_ORIGINS_ENV)


def get_effective_allowed_origins() -> Tuple[FrozenSet[str], Tuple[str, ...]]:
    """Return merged (hosts, suffixes) from code defaults, user config file, and env."""
    file_hosts, file_suffixes = _load_file_origins()
    env_hosts, env_suffixes = _load_env_origins()

    hosts = frozenset(
        h.lower() for h in (*ALLOWED_ORIGIN_HOSTS, *file_hosts, *env_hosts)
    )
    suffixes = tuple(
        dict.fromkeys(
            s.lower() for s in (*ALLOWED_ORIGIN_SUFFIXES, *file_suffixes, *env_suffixes)
        )
    )
    return hosts, suffixes


def origin_allowed(origin: str, *, allow_extension: bool = False) -> bool:
    """
    Return whether origin is an exact allowlisted HTTPS origin or,
    when allow_extension is True, a valid Chromium extension origin.

    Rejects credentials, path, query, fragment, null, invalid ports.
    """
    if not origin or origin != origin.strip():
        return False

    if allow_extension and origin.startswith("chrome-extension://"):
        return bool(_EXTENSION_ORIGIN_PATTERN.fullmatch(origin))

    try:
        parsed = urlsplit(origin)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return False

    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        or parsed.netloc.lower() != host
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        return False

    allowed_hosts, allowed_suffixes = get_effective_allowed_origins()
    return host in allowed_hosts or any(
        len(host) > len(suffix) and host.endswith(suffix)
        for suffix in allowed_suffixes
    )


def resolve_public_file(name: str, files: Mapping[str, Union[str, Path]]) -> Path:
    """
    Safely resolve a public file name against explicit whitelist.
    Rejects directory traversal, backslashes, percent-encoding, symlink escapes, etc.
    Resolved file must remain within the intended configured target's parent directory.
    """
    if not name or "\\" in name:
        raise PublicFileError("invalid public file name")

    decoded = unquote(name)
    if decoded != name or decoded not in files or Path(decoded).name != decoded:
        raise PublicFileError("public file is not allowed")

    configured_target = Path(files[decoded])
    # Base directory is the resolved parent of configured target
    try:
        base_dir = configured_target.parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PublicFileError("public file parent does not exist") from exc

    try:
        resolved_path = configured_target.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PublicFileError("public file does not exist") from exc

    if not resolved_path.is_file():
        raise PublicFileError("public file is not a regular file")

    # Symlink escape check: resolved path must be inside base_dir
    try:
        resolved_path.relative_to(base_dir)
    except ValueError as exc:
        raise PublicFileError("public file escaped target directory") from exc

    return resolved_path
