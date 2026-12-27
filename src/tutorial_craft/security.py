"""Security guards: SSRF/origin validation, path confinement, secret scanning, and media/zip hardening."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from PIL import Image

MAX_STORAGE_STATE_BYTES = 1024 * 1024  # 1 MiB
MAX_CONFIG_FILE_BYTES = 256 * 1024  # 256 KiB
MAX_PROVIDER_CONFIG_KEYS = 16
MAX_PROVIDER_CONFIG_KEY_LEN = 64
MAX_PROVIDER_CONFIG_VAL_LEN = 256
MAX_PROVIDER_CONFIG_BYTES = 4096
DEFAULT_CLOUD_CALL_LIMIT = 50
MAX_IMAGE_BYTES = 15 * 1024 * 1024  # 15 MiB
MAX_IMAGE_DIM = 4096
MAX_AVATAR_VIDEO_BYTES = 40 * 1024 * 1024  # 40 MiB
MAX_AVATAR_VIDEO_DURATION_SEC = 30.0
MAX_AUDIO_BYTES = 20 * 1024 * 1024  # 20 MiB
MIN_VOICE_REF_DURATION_SEC = 5.0
MAX_VOICE_REF_DURATION_SEC = 30.0

MAX_ZIP_COMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_ZIP_UNCOMPRESSED_BYTES = 60 * 1024 * 1024  # 60 MiB
MAX_ZIP_ENTRIES = 64
MAX_ZIP_RATIO = 25.0

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
    }
)
CGNAT_NETWORK = ipaddress.IPv4Network(((100 << 24) | (64 << 16), 10))
AWS_IPV6_METADATA = ipaddress.ip_address("fd00:ec2::254")

ALLOWED_VIDEO_FORMAT_NAMES = frozenset(
    {"mov,mp4,m4a,3gp,3g2,mj2", "matroska,webm", "mp4", "mov", "webm"}
)
ALLOWED_AUDIO_FORMAT_NAMES = frozenset({"wav", "mp3"})

PNG_FORBIDDEN_CHUNKS = frozenset({b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"})
PNG_STARTER_SAFE_CHUNKS = frozenset({b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"})
WEBP_FORBIDDEN_CHUNKS = frozenset({b"EXIF", b"XMP ", b"ICCP"})
PILLOW_FORBIDDEN_INFO_KEYS = frozenset(
    {
        "exif",
        "xmp",
        "icc_profile",
        "comment",
        "xml:com.adobe.xmp",
        "photoshop",
        "iptc",
    }
)

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("github_pat_classic", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("github_pat_fine", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
]

_FORBIDDEN_CONFIG_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "access_token",
        "auth_token",
        "bearer_token",
        "password",
        "private_key",
        "authorization",
        "credentials",
    }
)

_CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u0085\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff"
    r"\ud800-\udfff\U000e0000-\U000e007f]"
)

_URL_MASK_RE = re.compile(r"(?:https?|file|wss?)://\S+", re.IGNORECASE)
_WIN_PATH_MASK_RE = re.compile(
    r"[A-Za-z]:\\(?:[^\s\\/:*?\"<>|]+\\)*[^\s\\/:*?\"<>|]*"
)
_UNIX_PATH_MASK_RE = re.compile(
    r"(?<![A-Za-z0-9_.\[])(?:/[^\s/'\",;)\]}]+){2,}/?"
)
_BEARER_REDACT_RE = re.compile(r"\bBearer\s+\S+", re.IGNORECASE)
_CANONICAL_OS_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})
_ALLOWED_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "PLAYWRIGHT_BROWSERS_PATH",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


class SecurityError(ValueError):
    """Raised when a security, SSRF, path confinement, or media validation check fails."""


@dataclass(frozen=True)
class ParsedOrigin:
    scheme: str
    hostname: str
    port: int | None
    url: str
    origin: str
    is_file: bool = False
    file_path: Path | None = None
    resolved_ips: tuple[str, ...] = ()


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so credentials and SSRF allowlists cannot be bypassed."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise SecurityError(f"HTTP redirects are forbidden (status {code})")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _default_port(scheme: str) -> int:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    raise SecurityError(f"Unsupported URL scheme: {scheme!r}")


def _unwrap_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_blocked_non_loopback_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_private or ip.is_reserved:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NETWORK:
        return True
    if ip == AWS_IPV6_METADATA:
        return True
    return False


def _resolve_and_validate_ips(
    hostname: str,
    port: int,
    *,
    allow_loopback: bool,
    require_loopback: bool,
    hostname_is_explicit_loopback: bool,
) -> tuple[str, ...]:
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SecurityError(f"DNS/host resolution failed for {hostname!r}: {exc}") from exc
    if not infos:
        raise SecurityError(f"No IP addresses resolved for {hostname!r}")

    validated_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        raw_ip = sockaddr[0]
        # Strip IPv6 zone identifier if present (e.g. fe80::1%lo0)
        if "%" in raw_ip:
            raise SecurityError(f"Scoped/link-local IP address rejected: {raw_ip!r}")
        try:
            ip = _unwrap_ip(ipaddress.ip_address(raw_ip))
        except ValueError as exc:
            raise SecurityError(f"Invalid resolved IP address {raw_ip!r}") from exc

        if ip.is_loopback:
            if not allow_loopback or not hostname_is_explicit_loopback:
                raise SecurityError(
                    f"Loopback IP resolution refused for host {hostname!r} ({ip})"
                )
            ip_str = str(ip)
            if ip_str not in validated_ips:
                validated_ips.append(ip_str)
            continue

        if require_loopback:
            raise SecurityError(
                f"Non-loopback IP address {ip} refused in strict loopback mode"
            )

        if _is_blocked_non_loopback_ip(ip):
            raise SecurityError(f"Blocked non-public IP address resolved for {hostname!r}: {ip}")

        ip_str = str(ip)
        if ip_str not in validated_ips:
            validated_ips.append(ip_str)

    return tuple(validated_ips)


def _reject_non_canonical_ipv4(hostname: str) -> None:
    """Reject octal, hex, decimal-integer, and shorthand (<4 octet) IPv4 literals."""
    stripped = hostname.strip().lower()
    if not stripped or ":" in stripped:
        return
    candidate = stripped.rstrip(".")
    if not candidate:
        return
    if candidate.isdigit() or candidate.startswith("0x"):
        raise SecurityError(f"Non-canonical numeric IPv4 literal rejected: {hostname!r}")
    parts = candidate.split(".")
    if all(
        part != "" and (part.isdigit() or re.fullmatch(r"0x[0-9a-f]+", part) is not None)
        for part in parts
    ):
        if len(parts) != 4:
            raise SecurityError(f"Non-canonical shorthand IPv4 literal rejected: {hostname!r}")
        for part in parts:
            if part.startswith("0x") or (len(part) > 1 and part.startswith("0")):
                raise SecurityError(
                    f"Non-canonical octal/hex/leading-zero IPv4 literal rejected: {hostname!r}"
                )
        try:
            ipaddress.IPv4Address(candidate)
        except ValueError as exc:
            raise SecurityError(f"Invalid IPv4 literal rejected: {hostname!r}") from exc
        if stripped.endswith("."):
            raise SecurityError(f"Trailing dot on IPv4 literal rejected: {hostname!r}")


def _parse_origin_entry(origin_str: str) -> tuple[str, str, int]:
    cleaned = origin_str.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise SecurityError(f"Invalid allowed origin entry: {origin_str!r}")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise SecurityError(f"Allowed origin must use http or https: {origin_str!r}")
    if parsed.username or parsed.password:
        raise SecurityError("Allowed origin must not contain credentials")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise SecurityError(f"Allowed origin must not include path/query/fragment: {origin_str!r}")
    if not parsed.hostname:
        raise SecurityError(f"Allowed origin missing hostname: {origin_str!r}")
    hostname = parsed.hostname.lower()
    _reject_non_canonical_ipv4(hostname)
    port = parsed.port if parsed.port is not None else _default_port(parsed.scheme)
    return (parsed.scheme.lower(), hostname, port)


def _check_url_basics(url: str) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or not url.strip():
        raise SecurityError("URL must be a non-empty string")
    if _CONTROL_AND_BIDI_RE.search(url) or "\n" in url or "\r" in url:
        raise SecurityError("URL contains forbidden control characters")
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is not None or parsed.password is not None:
        raise SecurityError("URLs containing embedded credentials are forbidden")
    return parsed


def validate_capture_url(
    url: str,
    allowed_origins: Sequence[str] | None = None,
    allow_file_roots: Sequence[Path] | None = None,
) -> ParsedOrigin:
    """Validate a browser capture URL against strict loopback, allowlist, and SSRF rules."""
    parsed = _check_url_basics(url)
    scheme = parsed.scheme.lower()

    if scheme == "file":
        if not allow_file_roots:
            raise SecurityError("file:// URLs are forbidden unless trusted file roots are configured")
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            raise SecurityError(f"file:// URL with remote netloc forbidden: {parsed.netloc!r}")
        raw_path = urllib.request.url2pathname(parsed.path)
        if not raw_path:
            raise SecurityError("file:// URL missing path")
        target = Path(raw_path)
        for root in allow_file_roots:
            try:
                resolved = safe_resolve_under(Path(root), target, must_exist=True)
                return ParsedOrigin(
                    scheme="file",
                    hostname="localhost",
                    port=None,
                    url=url,
                    origin="file://",
                    is_file=True,
                    file_path=resolved,
                )
            except SecurityError:
                continue
        raise SecurityError("file:// URL path is outside trusted allow_file_roots")

    if scheme not in {"http", "https"}:
        raise SecurityError(f"Unsupported capture URL scheme: {scheme!r}")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise SecurityError("Capture URL missing hostname")
    _reject_non_canonical_ipv4(hostname)
    if hostname in METADATA_HOSTS:
        raise SecurityError(f"Cloud metadata hostname forbidden: {hostname!r}")

    port = parsed.port if parsed.port is not None else _default_port(scheme)
    host_is_loopback = hostname in LOOPBACK_HOSTS

    if allowed_origins is None:
        if not host_is_loopback:
            raise SecurityError(
                f"Capture URL {url!r} rejected: strict loopback mode requires localhost, 127.0.0.1, or ::1"
            )
        resolved_ips = _resolve_and_validate_ips(
            hostname,
            port,
            allow_loopback=True,
            require_loopback=True,
            hostname_is_explicit_loopback=True,
        )
    else:
        parsed_allowlist = {_parse_origin_entry(item) for item in allowed_origins}
        if (scheme, hostname, port) not in parsed_allowlist:
            raise SecurityError(
                f"Capture origin {scheme}://{hostname}:{port} is not in allowed_origins"
            )
        resolved_ips = _resolve_and_validate_ips(
            hostname,
            port,
            allow_loopback=host_is_loopback,
            require_loopback=False,
            hostname_is_explicit_loopback=host_is_loopback,
        )

    netloc_host = f"[{hostname}]" if ":" in hostname else hostname
    default_p = _default_port(scheme)
    origin = f"{scheme}://{netloc_host}" if port == default_p else f"{scheme}://{netloc_host}:{port}"
    return ParsedOrigin(
        scheme=scheme,
        hostname=hostname,
        port=port,
        url=url,
        origin=origin,
        is_file=False,
        file_path=None,
        resolved_ips=resolved_ips,
    )


def validate_service_url_with_ips(
    url: str,
    *,
    default_https_hosts: Iterable[str],
    allow_loopback: bool = True,
    allowed_origins: Sequence[str] | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Validate an external provider or worker URL and return (normalized_url, resolved_ips)."""
    parsed = _check_url_basics(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SecurityError(f"Unsupported service URL scheme: {scheme!r}")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise SecurityError("Service URL missing hostname")
    _reject_non_canonical_ipv4(hostname)
    if hostname in METADATA_HOSTS:
        raise SecurityError(f"Cloud metadata hostname forbidden: {hostname!r}")

    port = parsed.port if parsed.port is not None else _default_port(scheme)
    host_is_loopback = hostname in LOOPBACK_HOSTS

    if host_is_loopback:
        if not allow_loopback:
            raise SecurityError("Loopback service URLs are disabled for this provider")
        resolved_ips = _resolve_and_validate_ips(
            hostname,
            port,
            allow_loopback=True,
            require_loopback=True,
            hostname_is_explicit_loopback=True,
        )
        return url.rstrip("/"), resolved_ips

    if scheme != "https":
        raise SecurityError("Non-loopback service URLs must use https://")

    default_hosts_lower = {h.strip().lower() for h in default_https_hosts if h.strip()}
    if allowed_origins is None:
        env_raw = os.environ.get("TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS", "")
        env_entries = [item.strip() for item in env_raw.split(",") if item.strip()]
        parsed_allowlist = {_parse_origin_entry(item) for item in env_entries}
    else:
        parsed_allowlist = {_parse_origin_entry(item) for item in allowed_origins}

    if hostname not in default_hosts_lower and (scheme, hostname, port) not in parsed_allowlist:
        raise SecurityError(
            f"Service URL origin {scheme}://{hostname}:{port} is not allowlisted"
        )

    resolved_ips = _resolve_and_validate_ips(
        hostname,
        port,
        allow_loopback=False,
        require_loopback=False,
        hostname_is_explicit_loopback=False,
    )
    return url.rstrip("/"), resolved_ips


def validate_service_url(
    url: str,
    *,
    default_https_hosts: Iterable[str],
    allow_loopback: bool = True,
    allowed_origins: Sequence[str] | None = None,
) -> str:
    """Validate an external provider or local worker service URL against SSRF and redirect-leak risks."""
    normalized_url, _ = validate_service_url_with_ips(
        url,
        default_https_hosts=default_https_hosts,
        allow_loopback=allow_loopback,
        allowed_origins=allowed_origins,
    )
    return normalized_url


def validate_storage_state(
    path: Path | str,
    allowed_roots: Sequence[Path],
    *,
    allowed_origins: Sequence[str] | None = None,
) -> Path:
    """Validate a Playwright storageState JSON file for path confinement, size, structure, and origins."""
    target = Path(path)
    resolved: Path | None = None
    for root in allowed_roots:
        try:
            resolved = safe_resolve_under(Path(root), target, must_exist=True)
            break
        except SecurityError:
            continue
    if resolved is None:
        raise SecurityError("storageState path is outside allowed workspace roots or contains symlinks")

    if not resolved.is_file():
        raise SecurityError("storageState must be a regular file")
    size = resolved.stat().st_size
    if size > MAX_STORAGE_STATE_BYTES:
        raise SecurityError(f"storageState exceeds max size ({size} > {MAX_STORAGE_STATE_BYTES} bytes)")

    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SecurityError(f"Invalid storageState JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise SecurityError("storageState JSON root must be an object")
    unexpected_keys = set(data.keys()) - {"cookies", "origins"}
    if unexpected_keys:
        raise SecurityError(f"storageState contains unexpected top-level keys: {sorted(unexpected_keys)}")

    origins = data.get("origins", [])
    if not isinstance(origins, list):
        raise SecurityError("storageState 'origins' must be a list")
    for entry in origins:
        if not isinstance(entry, dict) or not isinstance(entry.get("origin"), str):
            raise SecurityError("storageState origin entry must be an object with string 'origin'")
        validate_capture_url(entry["origin"], allowed_origins=allowed_origins, allow_file_roots=None)

    cookies = data.get("cookies", [])
    if not isinstance(cookies, list):
        raise SecurityError("storageState 'cookies' must be a list")
    allowed_hosts: set[str] | None = None
    if allowed_origins is not None:
        allowed_hosts = {_parse_origin_entry(item)[1] for item in allowed_origins}

    for cookie in cookies:
        if not isinstance(cookie, dict):
            raise SecurityError("storageState cookie entry must be an object")
        domain_raw = cookie.get("domain")
        if not isinstance(domain_raw, str) or not domain_raw.strip():
            raise SecurityError("storageState cookie missing valid 'domain'")
        domain = domain_raw.lstrip(".").lower()
        if not domain or domain in METADATA_HOSTS:
            raise SecurityError(f"Forbidden cookie domain in storageState: {domain_raw!r}")
        _reject_non_canonical_ipv4(domain)
        if allowed_hosts is None:
            if domain not in LOOPBACK_HOSTS:
                raise SecurityError(
                    f"Cookie domain {domain_raw!r} rejected in strict loopback mode"
                )
        else:
            if domain not in allowed_hosts:
                raise SecurityError(
                    f"Cookie domain {domain_raw!r} is not in allowed_origins"
                )
            host_is_loopback = domain in LOOPBACK_HOSTS
            _resolve_and_validate_ips(
                domain,
                443,
                allow_loopback=host_is_loopback,
                require_loopback=False,
                hostname_is_explicit_loopback=host_is_loopback,
            )

    return resolved


def _is_canonical_os_root_symlink(path: Path) -> bool:
    path_str = os.fspath(path)
    if path_str not in _CANONICAL_OS_SYMLINKS:
        return False
    try:
        target = os.readlink(path)
    except OSError:
        return False
    resolved_target = os.path.normpath(os.path.join("/", target))
    return resolved_target == f"/private{path_str}"


def assert_no_user_symlinks_in_ancestors(target: Path) -> None:
    """Refuse '..' and any non-canonical symlink along target's ancestor chain."""
    if ".." in target.parts:
        raise SecurityError(f"Path traversal '..' refused: {target}")
    abs_path = target if target.is_absolute() else (Path.cwd() / target)
    parts = abs_path.parts
    if not parts:
        return
    cur = Path(parts[0])
    for part in parts[1:]:
        if part in {"", "."}:
            continue
        cur = cur / part
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode) and not _is_canonical_os_root_symlink(cur):
                raise SecurityError(f"Symlink ancestor component refused: {cur}")


def enforce_owner_only_permissions(path: Path, *, is_dir: bool | None = None) -> None:
    """Enforce owner-only permissions (0o700 for dirs, 0o600 for files) and refuse symlinks."""
    if os.path.lexists(path) and os.path.islink(path):
        raise SecurityError(f"Refusing to chmod symlink path: {path}")
    dir_flag = path.is_dir() if is_dir is None else is_dir
    os.chmod(path, 0o700 if dir_flag else 0o600)


def build_sanitized_subprocess_env() -> dict[str, str]:
    """Return a clean subprocess environment excluding ambient secrets and API keys."""
    path_parts = [os.environ.get("PATH", ""), "/usr/local/bin", "/usr/bin", "/bin"]
    if sys.platform == "darwin":
        path_parts.insert(1, "/opt/homebrew/bin")
    deduped: list[str] = []
    for part in path_parts:
        for seg in part.split(os.pathsep):
            if seg and seg not in deduped:
                deduped.append(seg)

    env: dict[str, str] = {}
    for key in _ALLOWED_SUBPROCESS_ENV_KEYS:
        if key == "PATH":
            env["PATH"] = os.pathsep.join(deduped)
        elif key in os.environ:
            env[key] = os.environ[key]
    return env


def safe_resolve_under(
    base_dir: Path | str,
    target_path: Path | str,
    *,
    must_exist: bool = False,
) -> Path:
    """Resolve target_path strictly beneath base_dir while refusing symlinks and traversal."""
    base = Path(base_dir)
    assert_no_user_symlinks_in_ancestors(base)
    if os.path.lexists(base) and os.path.islink(base):
        raise SecurityError(f"Base directory must not be a symlink: {base}")
    base_resolved = base.resolve()

    raw_target = Path(target_path)
    if ".." in raw_target.parts:
        raise SecurityError(f"Path traversal '..' refused: {target_path!r}")

    if raw_target.is_absolute():
        if raw_target.is_relative_to(base):
            rel = raw_target.relative_to(base)
        elif raw_target.is_relative_to(base_resolved):
            rel = raw_target.relative_to(base_resolved)
        else:
            raise SecurityError(f"Path {target_path!r} escapes base directory {base}")
    else:
        rel = raw_target

    cur = base
    for part in rel.parts:
        if part in {"", "."}:
            continue
        if part == "..":
            raise SecurityError(f"Path traversal '..' refused: {target_path!r}")
        cur = cur / part
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise SecurityError(f"Symlink component refused: {cur}")

    if must_exist:
        if not os.path.lexists(cur):
            raise SecurityError(f"Required path does not exist: {cur}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(cur, flags)
        except OSError as exc:
            raise SecurityError(f"Cannot safely open path {cur} (O_NOFOLLOW): {exc}") from exc
        os.close(fd)

    resolved = cur.resolve()
    if not resolved.is_relative_to(base_resolved):
        raise SecurityError(f"Resolved path {resolved} escapes base directory {base_resolved}")
    return resolved


def sanitize_untrusted_text(value: Any, *, max_len: int | None = None) -> str:
    """Strip C0/C1, bidi, zero-width, line-separator, Tag-block, Cf, and Cs surrogate chars."""
    if value is None:
        raw_text = ""
    else:
        raw_text = str(value)
    cleaned = _CONTROL_AND_BIDI_RE.sub("", raw_text)
    cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) not in {"Cf", "Cs"})
    if max_len is not None:
        cleaned = cleaned[:max_len]
    return cleaned


def wrap_untrusted_data(label: str, payload: Any, *, max_len: int | None = None) -> str:
    """Sanitize control/bidi/Cf chars and wrap untrusted content with a single-use nonce boundary."""
    if not re.fullmatch(r"[a-z0-9_]+", label):
        raise ValueError(f"Invalid untrusted label: {label!r}")
    if isinstance(payload, (dict, list)):
        raw_text = json.dumps(payload, ensure_ascii=True)
    elif payload is None:
        raw_text = ""
    else:
        raw_text = str(payload)
    cleaned = sanitize_untrusted_text(raw_text, max_len=max_len)
    escaped = cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    nonce = secrets.token_hex(16)
    return f'<untrusted_{label} nonce="{nonce}">\n{escaped}\n</untrusted_{label}>'


def sanitize_exception_message(
    exc: Exception | str,
    *,
    secrets_to_redact: Sequence[str] = (),
    max_len: int = 240,
) -> str:
    """Sanitize an exception or error string for safe logging/reflection without leaking secrets/URLs/paths."""
    raw = str(exc)
    for secret in secrets_to_redact:
        if secret and len(secret) >= 4:
            raw = raw.replace(secret, "[REDACTED]")
    raw = _BEARER_REDACT_RE.sub("[REDACTED]", raw)
    for _, pattern in _SECRET_PATTERNS:
        raw = pattern.sub("[REDACTED]", raw)
    raw = _URL_MASK_RE.sub("[URL]", raw)
    raw = _WIN_PATH_MASK_RE.sub("[PATH]", raw)
    raw = _UNIX_PATH_MASK_RE.sub("[PATH]", raw)
    cleaned = sanitize_untrusted_text(raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if isinstance(exc, Exception):
        prefix = type(exc).__name__
        combined = f"{prefix}: {cleaned}" if cleaned else prefix
    else:
        combined = cleaned
    if max_len >= 0 and len(combined) > max_len:
        if max_len > 3:
            return combined[: max_len - 3] + "..."
        return combined[:max_len]
    return combined


def _sanitize_untrusted_label(key: str) -> str:
    normalized = re.sub(r"[^a-z0-9_]+", "_", key.lower()).strip("_")
    return normalized or "field"


def frame_untrusted_mapping(
    data: dict[str, Any],
    *,
    text_keys: Sequence[str],
    nested_mapping_keys: Sequence[str] = (),
) -> dict[str, Any]:
    """Return a copy of data with specified text keys and nested string values nonce-framed."""
    out = dict(data)
    for key in text_keys:
        if key in out and out[key] is not None:
            out[key] = wrap_untrusted_data(_sanitize_untrusted_label(key), out[key])
    for key in nested_mapping_keys:
        nested = out.get(key)
        if isinstance(nested, dict):
            label = _sanitize_untrusted_label(key)
            framed_nested: dict[str, Any] = {}
            for sub_key, sub_val in nested.items():
                if isinstance(sub_val, str):
                    framed_nested[sub_key] = wrap_untrusted_data(label, sub_val)
                else:
                    framed_nested[sub_key] = sub_val
            out[key] = framed_nested
    return out


def frame_pack_payload(pack_dict: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a serialized AvatarPack/VoicePack with untrusted text fields framed."""
    out = dict(pack_dict)
    field_labels = (
        ("name", "pack_name"),
        ("voice_name", "voice_name"),
        ("style_prompt", "style_prompt"),
    )
    for key, label in field_labels:
        if key in out and out[key] is not None:
            out[key] = wrap_untrusted_data(label, out[key])

    provider_cfg = out.get("provider_config")
    if isinstance(provider_cfg, dict):
        framed_cfg: dict[str, Any] = {}
        for cfg_key, cfg_val in provider_cfg.items():
            if isinstance(cfg_val, str):
                framed_cfg[cfg_key] = wrap_untrusted_data("provider_config", cfg_val)
            else:
                framed_cfg[cfg_key] = cfg_val
        out["provider_config"] = framed_cfg

    consent = out.get("consent")
    if isinstance(consent, dict):
        framed_consent = dict(consent)
        if "source_note" in framed_consent and framed_consent["source_note"] is not None:
            framed_consent["source_note"] = wrap_untrusted_data(
                "source_note", framed_consent["source_note"]
            )
        out["consent"] = framed_consent
    return out


def frame_storyboard_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a storyboard/preview/render payload with untrusted titles framed."""
    out = dict(payload)
    if "title" in out and out["title"] is not None:
        out["title"] = wrap_untrusted_data("storyboard_title", out["title"])

    scenes = out.get("scenes")
    if isinstance(scenes, list):
        framed_scenes: list[Any] = []
        for scene in scenes:
            if isinstance(scene, dict):
                scene_copy = dict(scene)
                if "title" in scene_copy and scene_copy["title"] is not None:
                    scene_copy["title"] = wrap_untrusted_data("scene_title", scene_copy["title"])
                framed_scenes.append(scene_copy)
            else:
                framed_scenes.append(scene)
        out["scenes"] = framed_scenes

    chapters = out.get("chapters")
    if isinstance(chapters, list):
        framed_chapters: list[Any] = []
        for chapter in chapters:
            if isinstance(chapter, dict):
                chapter_copy = dict(chapter)
                if "title" in chapter_copy and chapter_copy["title"] is not None:
                    chapter_copy["title"] = wrap_untrusted_data(
                        "chapter_title", chapter_copy["title"]
                    )
                framed_chapters.append(chapter_copy)
            else:
                framed_chapters.append(chapter)
        out["chapters"] = framed_chapters
    return out


def frame_manifest_payload(manifest_dict: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a serialized TutorialsManifest with untrusted tutorial/chapter titles framed."""
    out = dict(manifest_dict)
    tutorials = out.get("tutorials")
    if isinstance(tutorials, list):
        framed_tutorials: list[Any] = []
        for tut in tutorials:
            if isinstance(tut, dict):
                tut_copy = dict(tut)
                if "title" in tut_copy and tut_copy["title"] is not None:
                    tut_copy["title"] = wrap_untrusted_data("tutorial_title", tut_copy["title"])
                chapters = tut_copy.get("chapters")
                if isinstance(chapters, list):
                    framed_chapters: list[Any] = []
                    for chapter in chapters:
                        if isinstance(chapter, dict):
                            chapter_copy = dict(chapter)
                            if "title" in chapter_copy and chapter_copy["title"] is not None:
                                chapter_copy["title"] = wrap_untrusted_data(
                                    "chapter_title", chapter_copy["title"]
                                )
                            framed_chapters.append(chapter_copy)
                        else:
                            framed_chapters.append(chapter)
                    tut_copy["chapters"] = framed_chapters
                framed_tutorials.append(tut_copy)
            else:
                framed_tutorials.append(tut)
        out["tutorials"] = framed_tutorials
    return out


def _sanitize_audit_value(key: str, value: Any) -> Any:
    key_lower = key.lower()
    if key_lower in _FORBIDDEN_CONFIG_KEYS or any(
        tok in key_lower for tok in ("secret", "token", "password", "api_key", "apikey", "credential")
    ):
        return "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, Exception):
        return sanitize_exception_message(value)
    if isinstance(value, Path):
        return sanitize_exception_message(str(value))
    if isinstance(value, dict):
        return {str(k): _sanitize_audit_value(str(k), v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_audit_value(key, item) for item in value]
    raw = str(value)
    raw = _BEARER_REDACT_RE.sub("[REDACTED]", raw)
    for _, pattern in _SECRET_PATTERNS:
        raw = pattern.sub("[REDACTED]", raw)
    return sanitize_untrusted_text(raw, max_len=240)


def emit_audit_event(event: str, **fields: Any) -> None:
    """Emit a single-line JSON security audit event to TUTORIAL_CRAFT_AUDIT_LOG or stderr."""
    record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": sanitize_untrusted_text(event, max_len=64),
    }
    for key, val in fields.items():
        if key in {"ts", "event"}:
            continue
        record[str(key)] = _sanitize_audit_value(str(key), val)

    line = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
    log_target = os.environ.get("TUTORIAL_CRAFT_AUDIT_LOG", "").strip()
    if log_target:
        log_path = Path(log_target).expanduser()
        assert_no_user_symlinks_in_ancestors(log_path)
        if os.path.lexists(log_path) and os.path.islink(log_path):
            raise SecurityError(f"Audit log path must not be a symlink: {log_path}")
        if log_path.exists() and not log_path.is_file():
            raise SecurityError(f"Audit log path must be a regular file: {log_path}")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(log_path, flags, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            raise
        enforce_owner_only_permissions(log_path, is_dir=False)
    else:
        print(line, file=sys.stderr, flush=True)


def scan_no_secrets(value: Any, *, field_path: str = "root") -> None:
    """Recursively reject API key/token patterns and forbidden credential keys."""
    if value is None:
        return
    if isinstance(value, str):
        for kind, pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                raise SecurityError(
                    f"Potential secret detected at {field_path} ({kind}); use OS env vars instead"
                )
        return
    if isinstance(value, dict):
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _FORBIDDEN_CONFIG_KEYS:
                raise SecurityError(
                    f"Forbidden credential key {key_str!r} at {field_path}; use OS env vars instead"
                )
            scan_no_secrets(v, field_path=f"{field_path}.{key_str}")
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            scan_no_secrets(item, field_path=f"{field_path}[{idx}]")
        return


def detect_image_magic(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def detect_audio_magic(data: bytes) -> str | None:
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data.startswith(b"ID3"):
        return "mp3"
    if len(data) >= 2 and data[0] == 0xFF and data[1] in {0xFB, 0xF3, 0xF2, 0xFA}:
        return "mp3"
    return None


def detect_video_magic(data: bytes) -> str | None:
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "mp4"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "webm"
    return None


def probe_media(path: Path) -> dict[str, Any]:
    """Run ffprobe on a non-symlink resolved absolute media path using '--' separator."""
    if os.path.islink(path):
        raise SecurityError(f"Symlink media path refused: {path}")
    resolved = path.resolve(strict=True)
    ffprobe_bin = shutil.which("ffprobe")
    if not ffprobe_bin:
        raise SecurityError("ffprobe executable not found in PATH")
    proc = subprocess.run(
        [
            ffprobe_bin,
            "-v",
            "error",
            "-show_format",
            "-show_streams",
            "-print_format",
            "json",
            "--",
            str(resolved),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        stdin=subprocess.DEVNULL,
        env=build_sanitized_subprocess_env(),
        check=False,
    )
    if proc.returncode != 0:
        raise SecurityError(f"ffprobe failed on {resolved.name}: {proc.stderr.strip()[:200]}")
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise SecurityError(f"Invalid ffprobe JSON output: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SecurityError("Unexpected ffprobe JSON payload")
    return parsed


def validate_image_file(
    path: Path,
    *,
    max_bytes: int = MAX_IMAGE_BYTES,
    max_width: int = MAX_IMAGE_DIM,
    max_height: int = MAX_IMAGE_DIM,
) -> tuple[str, int, int]:
    """Validate image magic bytes, size, Pillow decoding, and pixel dimensions."""
    if os.path.islink(path) or not path.is_file():
        raise SecurityError(f"Image must be a regular non-symlink file: {path}")
    size = path.stat().st_size
    if size <= 0 or size > max_bytes:
        raise SecurityError(f"Image size out of bounds ({size} bytes, max {max_bytes})")

    with open(path, "rb") as fh:
        head = fh.read(32)
    fmt = detect_image_magic(head)
    if fmt is None:
        raise SecurityError(f"Unsupported or invalid image magic bytes in {path.name}")

    try:
        with Image.open(path) as img:
            width, height = img.size
            if width <= 0 or height <= 0 or width > max_width or height > max_height:
                raise SecurityError(
                    f"Image dimensions {width}x{height} exceed allowed limit {max_width}x{max_height}"
                )
            img.verify()
    except SecurityError:
        raise
    except Exception as exc:
        raise SecurityError(f"Invalid image file {path.name}: {exc}") from exc

    return fmt, width, height


def validate_audio_file(
    path: Path,
    *,
    max_bytes: int = MAX_AUDIO_BYTES,
    min_duration_sec: float | None = None,
    max_duration_sec: float | None = None,
) -> dict[str, Any]:
    """Validate WAV/MP3 magic bytes, ffprobe allowlisted container, audio stream, and duration."""
    if os.path.islink(path) or not path.is_file():
        raise SecurityError(f"Audio must be a regular non-symlink file: {path}")
    size = path.stat().st_size
    if size <= 0 or size > max_bytes:
        raise SecurityError(f"Audio size out of bounds ({size} bytes, max {max_bytes})")

    with open(path, "rb") as fh:
        head = fh.read(32)
    magic_fmt = detect_audio_magic(head)
    if magic_fmt is None:
        raise SecurityError(f"Unsupported audio magic bytes in {path.name} (expected WAV or MP3)")

    probe = probe_media(path)
    fmt_info = probe.get("format") or {}
    format_name = str(fmt_info.get("format_name", "")).lower()
    if format_name not in ALLOWED_AUDIO_FORMAT_NAMES:
        raise SecurityError(f"Disallowed audio container format {format_name!r} in {path.name}")
    if format_name != magic_fmt:
        raise SecurityError(
            f"Audio container/magic mismatch: magic={magic_fmt!r}, ffprobe={format_name!r}"
        )

    audio_streams = [
        s for s in (probe.get("streams") or []) if s.get("codec_type") == "audio"
    ]
    if not audio_streams:
        raise SecurityError(f"No audio stream found in {path.name}")

    stream = audio_streams[0]
    try:
        sample_rate = int(stream.get("sample_rate") or 0)
    except (TypeError, ValueError):
        sample_rate = 0
    if sample_rate <= 0:
        raise SecurityError(f"Invalid audio sample rate in {path.name}")

    try:
        duration_sec = float(fmt_info.get("duration") or stream.get("duration") or 0.0)
    except (TypeError, ValueError):
        duration_sec = 0.0
    if duration_sec <= 0.0:
        raise SecurityError(f"Invalid audio duration in {path.name}")
    if min_duration_sec is not None and duration_sec < min_duration_sec:
        raise SecurityError(
            f"Audio duration {duration_sec:.2f}s is below minimum {min_duration_sec:.2f}s"
        )
    if max_duration_sec is not None and duration_sec > max_duration_sec:
        raise SecurityError(
            f"Audio duration {duration_sec:.2f}s exceeds maximum {max_duration_sec:.2f}s"
        )

    return {
        "format": format_name,
        "sample_rate_hz": sample_rate,
        "duration_sec": duration_sec,
    }


def validate_video_file(
    path: Path,
    *,
    max_bytes: int = MAX_AVATAR_VIDEO_BYTES,
    max_duration_sec: float | None = MAX_AVATAR_VIDEO_DURATION_SEC,
) -> dict[str, Any]:
    """Validate MP4/MOV/WebM magic bytes, ffprobe allowlisted container, video stream, and duration."""
    if os.path.islink(path) or not path.is_file():
        raise SecurityError(f"Video must be a regular non-symlink file: {path}")
    size = path.stat().st_size
    if size <= 0 or size > max_bytes:
        raise SecurityError(f"Video size out of bounds ({size} bytes, max {max_bytes})")

    with open(path, "rb") as fh:
        head = fh.read(32)
    magic_fmt = detect_video_magic(head)
    if magic_fmt is None:
        raise SecurityError(f"Unsupported video magic bytes in {path.name} (expected MP4/MOV or WebM)")

    probe = probe_media(path)
    fmt_info = probe.get("format") or {}
    format_name = str(fmt_info.get("format_name", "")).lower()
    if format_name not in ALLOWED_VIDEO_FORMAT_NAMES:
        raise SecurityError(f"Disallowed video container format {format_name!r} in {path.name}")
    if magic_fmt == "mp4" and "webm" in format_name:
        raise SecurityError("Video magic/container mismatch (ftyp vs webm)")
    if magic_fmt == "webm" and "webm" not in format_name:
        raise SecurityError("Video magic/container mismatch (ebml vs non-webm)")

    video_streams = [
        s for s in (probe.get("streams") or []) if s.get("codec_type") == "video"
    ]
    if not video_streams:
        raise SecurityError(f"No video stream found in {path.name}")

    stream = video_streams[0]
    width = int(stream.get("width") or 0)
    height = int(stream.get("height") or 0)
    if width <= 0 or height <= 0:
        raise SecurityError(f"Invalid video dimensions in {path.name}")

    try:
        duration_sec = float(fmt_info.get("duration") or stream.get("duration") or 0.0)
    except (TypeError, ValueError):
        duration_sec = 0.0
    if duration_sec <= 0.0:
        raise SecurityError(f"Invalid video duration in {path.name}")
    if max_duration_sec is not None and duration_sec > max_duration_sec:
        raise SecurityError(
            f"Video duration {duration_sec:.2f}s exceeds maximum {max_duration_sec:.2f}s"
        )

    return {
        "format": format_name,
        "width": width,
        "height": height,
        "duration_sec": duration_sec,
    }


def inspect_image_metadata(path: Path, *, strict_starter: bool = False) -> list[str]:
    """Return a list of metadata findings for PNG/JPEG/WebP files (empty list means clean)."""
    findings: list[str] = []
    data = path.read_bytes()
    ext = path.suffix.lower()

    if ext == ".png":
        if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
            return ["Invalid PNG signature"]
        pos = 8
        while pos + 8 <= len(data):
            length = struct.unpack(">I", data[pos : pos + 4])[0]
            chunk_type = data[pos + 4 : pos + 8]
            chunk_end = pos + 12 + length
            if chunk_end > len(data):
                findings.append("Truncated PNG chunk")
                break
            if chunk_type in PNG_FORBIDDEN_CHUNKS:
                findings.append(f"PNG metadata chunk: {chunk_type.decode('ascii', 'replace')}")
            elif strict_starter and chunk_type not in PNG_STARTER_SAFE_CHUNKS:
                findings.append(f"Non-essential PNG chunk: {chunk_type.decode('ascii', 'replace')}")
            pos = chunk_end
            if chunk_type == b"IEND":
                break
    elif ext in {".jpg", ".jpeg"}:
        if len(data) < 4 or data[:2] != b"\xff\xd8":
            return ["Invalid JPEG signature"]
        pos = 2
        while pos + 2 <= len(data):
            if data[pos] != 0xFF:
                pos += 1
                continue
            while pos < len(data) and data[pos] == 0xFF:
                pos += 1
            if pos >= len(data):
                break
            marker = data[pos]
            pos += 1
            if marker in (0xD8, 0xD9, 0x00) or (0xD0 <= marker <= 0xD7):
                if marker == 0xD9:
                    break
                continue
            if marker == 0xDA:
                break
            if pos + 2 > len(data):
                findings.append("Truncated JPEG segment")
                break
            seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > len(data):
                findings.append("Invalid JPEG segment length")
                break
            if (0xE1 <= marker <= 0xEF) or marker == 0xFE:
                findings.append("JPEG metadata segment (APPn/COM)")
            pos += seg_len
    elif ext == ".webp":
        if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
            return ["Invalid WebP header"]
        pos = 12
        while pos + 8 <= len(data):
            fourcc = data[pos : pos + 4]
            size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
            chunk_end = pos + 8 + size + (size % 2)
            if pos + 8 + size > len(data):
                findings.append("Truncated WebP chunk")
                break
            if fourcc in WEBP_FORBIDDEN_CHUNKS:
                findings.append(f"WebP metadata chunk: {fourcc.decode('ascii', 'replace')}")
            pos = chunk_end

    with Image.open(path) as img:
        if len(img.getexif()) > 0:
            findings.append("Pillow EXIF tags present")
        for key in img.info:
            if key.lower() in PILLOW_FORBIDDEN_INFO_KEYS:
                findings.append(f"Pillow info key: {key}")
        text_map = getattr(img, "text", None)
        if isinstance(text_map, dict) and text_map:
            findings.append(f"Pillow PNG text keys: {sorted(text_map.keys())}")

    return findings


def _strip_png_bytes(raw_png: bytes) -> bytes:
    if len(raw_png) < 8 or raw_png[:8] != b"\x89PNG\r\n\x1a\n":
        raise SecurityError("Invalid PNG stream")
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    pos = 8
    while pos + 8 <= len(raw_png):
        length = struct.unpack(">I", raw_png[pos : pos + 4])[0]
        chunk_type = raw_png[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > len(raw_png):
            raise SecurityError("Truncated PNG chunk while stripping")
        if chunk_type in PNG_STARTER_SAFE_CHUNKS:
            out.extend(raw_png[pos:chunk_end])
        pos = chunk_end
        if chunk_type == b"IEND":
            break
    return bytes(out)


def strip_image_metadata(src_path: Path, dst_path: Path | None = None) -> Path:
    """Re-encode raster pixels with zero EXIF/XMP/ICC/text metadata chunks."""
    dst = dst_path if dst_path is not None else src_path
    ext = dst.suffix.lower()
    with Image.open(src_path) as img:
        mode = img.mode
        if ext in {".jpg", ".jpeg"} and mode not in {"RGB", "L"}:
            clean_img = img.convert("RGB")
        elif mode not in {"RGB", "RGBA", "L", "LA"}:
            clean_img = img.convert("RGBA")
        else:
            clean_img = Image.frombytes(mode, img.size, img.tobytes())

    with tempfile.NamedTemporaryFile(dir=dst.parent, suffix=ext, delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        if ext == ".png":
            clean_img.save(tmp_path, format="PNG", optimize=True)
            stripped = _strip_png_bytes(tmp_path.read_bytes())
            tmp_path.write_bytes(stripped)
        elif ext in {".jpg", ".jpeg"}:
            clean_img.save(tmp_path, format="JPEG", quality=92)
        elif ext == ".webp":
            clean_img.save(tmp_path, format="WEBP", quality=90)
        else:
            raise SecurityError(f"Unsupported image extension for stripping: {ext!r}")
        os.replace(tmp_path, dst)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return dst


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_compressed_bytes: int = MAX_ZIP_COMPRESSED_BYTES,
    max_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
    max_entries: int = MAX_ZIP_ENTRIES,
    max_ratio: float = MAX_ZIP_RATIO,
) -> list[Path]:
    """Safely extract a zip archive into dest_dir while enforcing bomb, slip, symlink, and mode guards."""
    if os.path.islink(zip_path) or not zip_path.is_file():
        raise SecurityError("Zip archive must be a regular non-symlink file")
    compressed_size = zip_path.stat().st_size
    if compressed_size <= 0 or compressed_size > max_compressed_bytes:
        raise SecurityError(
            f"Zip archive size out of bounds ({compressed_size} bytes, max {max_compressed_bytes})"
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    seen_names: set[str] = set()
    total_extracted_bytes = 0

    try:
        zf_ctx = zipfile.ZipFile(zip_path, "r")
    except zipfile.BadZipFile as exc:
        raise SecurityError(f"Invalid zip archive: {exc}") from exc

    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) == 0:
            raise SecurityError("Zip archive is empty")
        if len(infos) > max_entries:
            raise SecurityError(f"Zip archive entry count ({len(infos)}) exceeds max ({max_entries})")

        declared_uncompressed = sum(info.file_size for info in infos)
        if declared_uncompressed > max_uncompressed_bytes:
            raise SecurityError(
                f"Zip declared uncompressed size ({declared_uncompressed}) exceeds max ({max_uncompressed_bytes})"
            )

        for info in infos:
            name = info.filename
            if info.flag_bits & 0x1:
                raise SecurityError(f"Encrypted zip entry refused: {name!r}")
            if "\\" in name or ":" in name or "\x00" in name:
                raise SecurityError(f"Unsafe characters in zip entry name: {name!r}")
            if name.startswith("/"):
                raise SecurityError(f"Absolute path in zip entry refused: {name!r}")

            normalized = name.rstrip("/")
            if not normalized:
                raise SecurityError("Empty zip entry path refused")
            folded = normalized.casefold()
            if folded in seen_names:
                raise SecurityError(f"Duplicate zip entry refused: {name!r}")
            seen_names.add(folded)

            parts = Path(normalized).parts
            if any(part in {"", ".", ".."} for part in parts):
                raise SecurityError(f"Zip-slip traversal entry refused: {name!r}")

            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode != 0:
                if stat.S_ISLNK(unix_mode):
                    raise SecurityError(f"Symlink entry in zip refused: {name!r}")
                if info.is_dir():
                    if unix_mode != stat.S_IFDIR:
                        raise SecurityError(f"Non-directory Unix mode on dir entry: {name!r}")
                elif unix_mode != stat.S_IFREG:
                    raise SecurityError(f"Non-regular Unix file mode ({oct(unix_mode)}) refused: {name!r}")

            if not info.is_dir() and info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > max_ratio:
                    raise SecurityError(
                        f"Zip compression ratio ({ratio:.1f}:1) exceeds max ({max_ratio}:1) on {name!r}"
                    )
            elif not info.is_dir() and info.compress_size == 0 and info.file_size > 0:
                raise SecurityError(f"Invalid zero compressed size on non-empty zip entry {name!r}")

            target = safe_resolve_under(dest_dir, normalized, must_exist=False)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            entry_bytes = 0
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    entry_bytes += len(chunk)
                    total_extracted_bytes += len(chunk)
                    if total_extracted_bytes > max_uncompressed_bytes:
                        raise SecurityError(
                            f"Actual extracted bytes exceeded max ({max_uncompressed_bytes})"
                        )
                    if info.compress_size == 0 and entry_bytes > 0:
                        raise SecurityError(
                            f"Spoofed zero compressed size on non-empty zip entry {name!r}"
                        )
                    if info.compress_size > 0 and (entry_bytes / info.compress_size) > max_ratio:
                        raise SecurityError(f"Actual decompression ratio exceeded max on {name!r}")
                    dst.write(chunk)
            extracted.append(target)

    return extracted
