#!/usr/bin/env python3
"""Clean-room hygiene and image metadata scanner for tutorial-craft."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Iterable

ALLOWED_GIT_NAME = "devttyac"
ALLOWED_GIT_EMAIL = "devttyac@proton.me"

ALLOWED_EMAIL_EXACT = {
    "devttyac@proton.me",
}
ALLOWED_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "users.noreply.github.com",
}

# Precomputed SHA-256 hex digests of normalized lowercase private/internal terms.
# Literal internal identifiers are intentionally omitted from source code.
BANNED_TERM_SHA256: frozenset[str] = frozenset(
    {
        "39fdbdb8ddf75a006ffec2a3ba95c3a04ce5517c608a786ef9a042af9843bd8c",
        "4946912d9765afd13ab72c2b78f2536b1e68742caa725ebad9030b79470f595a",
        "5b72ba9448008bb7da5d31b39591ec30e3ae90975939fec8196340955322b54c",
        "0869aab8aa2097d6d90fcbe5872bb10f9fa7f3c8fc6a79bab9c82ef198286727",
        "86428b7201a84b2f947c5d039db63bbf21a977b09eb9ea57ee178fcd09bc2417",
        "2ab8247f65f3d479ad919efc9ccec15e8aa1a5c35878b8c5ba30bcede13e00f9",
        "7145f6086768c034cf65c27041ad9ab2a72c88126bba67e17d74c26c4d21a262",
        "5a03f6b7b1e29823be8a89bc5a1d75b6b44eedc3b81be9d28b7cde53524859d1",
        "7300e26a61733426eb3c6a2ce77a70385bf80b58710d13cfc08f4a8811a880e9",
        "ac0a3dfd6dddb20962cecff6ee5fe65e19d3923be20e52c5ab52ff877f7e4c32",
        "78193ef266c1e3c2ce4ea2a86d7fc87e8c52799653faaac8536533a1c9300f82",
        "fed47bc727112bd8fa84911b1c3b6700f34b1e61ba297a7b3c9d638045368716",
        "62f4a7095ee4181e754dd99f39be2d23ccbcff53776899427300594848fcfa25",
    }
)

SKIP_DIR_NAMES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    "dist",
    ".tutorial-craft",
    ".staging",
    "out",
}

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
PNG_FORBIDDEN_CHUNKS = {b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"}
PNG_STARTER_SAFE_CHUNKS = {b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"}
WEBP_FORBIDDEN_CHUNKS = {b"EXIF", b"XMP ", b"ICCP"}
PILLOW_FORBIDDEN_INFO_KEYS = {
    "exif",
    "xmp",
    "icc_profile",
    "comment",
    "XML:com.adobe.xmp",
    "photoshop",
    "iptc",
}

LOCAL_PATH_PATTERNS = [
    ("local_unix_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")),
    ("local_windows_path", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\")),
]

TAILSCALE_PATTERNS = [
    (
        "tailscale_cgnat_ip",
        re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    ),
    ("tailscale_hostname", re.compile(r"\.ts\.net\b", re.IGNORECASE)),
]

EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

SECRET_PATTERNS = [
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


def _sha256_text(term: str) -> str:
    return hashlib.sha256(term.encode("utf-8")).hexdigest()


def _extract_candidate_tokens(text: str) -> set[str]:
    lowered = text.lower()
    tokens: set[str] = set()
    for match in re.finditer(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", lowered):
        tok = match.group(0)
        tokens.add(tok)
        if "-" in tok or "_" in tok:
            for part in re.split(r"[-_]+", tok):
                if part:
                    tokens.add(part)
    for match in re.finditer(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\b)|[0-9]+", text):
        tokens.add(match.group(0).lower())
    return tokens


def scan_text_content(
    text: str,
    source: str,
    *,
    extra_banned_hashes: frozenset[str] = frozenset(),
) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    banned_hashes = BANNED_TERM_SHA256 | extra_banned_hashes

    for kind, pattern in LOCAL_PATH_PATTERNS + TAILSCALE_PATTERNS + SECRET_PATTERNS:
        if pattern.search(text):
            violations.append(
                {
                    "source": source,
                    "rule": kind,
                    "detail": f"Matched forbidden pattern ({kind})",
                }
            )

    for match in EMAIL_PATTERN.finditer(text):
        email = match.group(0).lower()
        domain = email.split("@", 1)[1]
        if email in ALLOWED_EMAIL_EXACT or domain in ALLOWED_EMAIL_DOMAINS:
            continue
        violations.append(
            {
                "source": source,
                "rule": "disallowed_email",
                "detail": f"Disallowed email address domain: @{domain}",
            }
        )

    for token in _extract_candidate_tokens(text):
        digest = _sha256_text(token)
        if digest in banned_hashes:
            violations.append(
                {
                    "source": source,
                    "rule": "banned_internal_term",
                    "detail": f"Matched banned internal/personal identifier (sha256:{digest[:12]})",
                }
            )

    return violations


def _check_png_chunks(data: bytes, source: str, is_starter_pack: bool) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return [{"source": source, "rule": "invalid_png", "detail": "Invalid PNG signature"}]
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > len(data):
            violations.append(
                {"source": source, "rule": "invalid_png", "detail": "Truncated PNG chunk"}
            )
            break
        chunk_name = chunk_type.decode("ascii", errors="replace")
        if chunk_type in PNG_FORBIDDEN_CHUNKS:
            violations.append(
                {
                    "source": source,
                    "rule": "png_metadata_chunk",
                    "detail": f"Forbidden PNG metadata chunk: {chunk_name}",
                }
            )
        elif is_starter_pack and chunk_type not in PNG_STARTER_SAFE_CHUNKS:
            violations.append(
                {
                    "source": source,
                    "rule": "png_starter_unsafe_chunk",
                    "detail": f"Non-essential chunk in starter portrait PNG: {chunk_name}",
                }
            )
        pos = chunk_end
        if chunk_type == b"IEND":
            break
    return violations


def _check_jpeg_segments(data: bytes, source: str) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return [{"source": source, "rule": "invalid_jpeg", "detail": "Invalid JPEG SOI marker"}]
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
        if marker == 0xDA:  # Start of Scan -> entropy-coded stream follows
            break
        if pos + 2 > len(data):
            violations.append(
                {"source": source, "rule": "invalid_jpeg", "detail": "Truncated JPEG segment"}
            )
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > len(data):
            violations.append(
                {"source": source, "rule": "invalid_jpeg", "detail": "Invalid JPEG segment length"}
            )
            break
        if (0xE1 <= marker <= 0xEF) or marker == 0xFE:
            label = "COM" if marker == 0xFE else f"APP{marker - 0xE0}"
            violations.append(
                {
                    "source": source,
                    "rule": "jpeg_metadata_segment",
                    "detail": f"Forbidden JPEG metadata segment: {label}",
                }
            )
        pos += seg_len
    return violations


def _check_webp_chunks(data: bytes, source: str) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return [{"source": source, "rule": "invalid_webp", "detail": "Invalid WebP RIFF header"}]
    pos = 12
    while pos + 8 <= len(data):
        fourcc = data[pos : pos + 4]
        size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        chunk_end = pos + 8 + size + (size % 2)
        if pos + 8 + size > len(data):
            violations.append(
                {"source": source, "rule": "invalid_webp", "detail": "Truncated WebP chunk"}
            )
            break
        if fourcc in WEBP_FORBIDDEN_CHUNKS:
            violations.append(
                {
                    "source": source,
                    "rule": "webp_metadata_chunk",
                    "detail": f"Forbidden WebP metadata chunk: {fourcc.decode('ascii', errors='replace')}",
                }
            )
        pos = chunk_end
    return violations


def check_image_file(path: Path, rel_path: str) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    data = path.read_bytes()
    ext = path.suffix.lower()
    is_starter = rel_path.startswith("examples/starter-packs/") or (
        "/examples/starter-packs/" in rel_path
    )

    if ext == ".png":
        violations.extend(_check_png_chunks(data, rel_path, is_starter))
    elif ext in {".jpg", ".jpeg"}:
        violations.extend(_check_jpeg_segments(data, rel_path))
    elif ext == ".webp":
        violations.extend(_check_webp_chunks(data, rel_path))

    try:
        from PIL import Image
    except ImportError:
        return violations

    try:
        with Image.open(path) as img:
            exif = img.getexif()
            if len(exif) > 0:
                violations.append(
                    {
                        "source": rel_path,
                        "rule": "pillow_exif_present",
                        "detail": f"Pillow detected {len(exif)} EXIF tag(s)",
                    }
                )
            for key in img.info:
                if key in PILLOW_FORBIDDEN_INFO_KEYS or key.lower() in PILLOW_FORBIDDEN_INFO_KEYS:
                    violations.append(
                        {
                            "source": rel_path,
                            "rule": "pillow_info_metadata",
                            "detail": f"Forbidden Pillow info metadata key: {key}",
                        }
                    )
            text_map = getattr(img, "text", None)
            if isinstance(text_map, dict) and text_map:
                violations.append(
                    {
                        "source": rel_path,
                        "rule": "pillow_png_text",
                        "detail": f"Forbidden PNG text metadata keys: {sorted(text_map.keys())}",
                    }
                )
    except Exception as exc:
        violations.append(
            {
                "source": rel_path,
                "rule": "pillow_open_error",
                "detail": f"Failed to inspect raster image: {type(exc).__name__}",
            }
        )
    return violations


def _collect_repo_entries(root: Path) -> tuple[list[Path], list[dict[str, str]]]:
    files: list[Path] = []
    symlink_violations: list[dict[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIR_NAMES or d.endswith(".egg-info"):
                continue
            dp = Path(dirpath) / d
            if dp.is_symlink():
                rel = dp.relative_to(root).as_posix()
                symlink_violations.append(
                    {
                        "source": rel,
                        "rule": "symlink_in_repo",
                        "detail": "Symlink directory is not permitted in clean-room repository",
                    }
                )
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            if name in SKIP_DIR_NAMES or name.endswith(".egg-info"):
                continue
            p = Path(dirpath) / name
            if p.is_symlink():
                rel = p.relative_to(root).as_posix()
                symlink_violations.append(
                    {
                        "source": rel,
                        "rule": "symlink_in_repo",
                        "detail": "Symlink file is not permitted in clean-room repository",
                    }
                )
                continue
            files.append(p)
    return files, symlink_violations


def _iter_repo_files(root: Path) -> Iterable[Path]:
    files, _ = _collect_repo_entries(root)
    return iter(files)


def _run_git(root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def check_git_state(
    root: Path,
    *,
    check_history: bool,
    extra_banned_hashes: frozenset[str],
    require_local_git_identity: bool = False,
) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    if not (root / ".git").exists():
        return violations

    name_res = _run_git(root, ["config", "--local", "--get", "user.name"])
    email_res = _run_git(root, ["config", "--local", "--get", "user.email"])
    local_name = name_res.stdout.strip() if name_res.returncode == 0 else ""
    local_email = email_res.stdout.strip() if email_res.returncode == 0 else ""

    if local_name:
        if local_name != ALLOWED_GIT_NAME:
            violations.append(
                {
                    "source": ".git/config",
                    "rule": "git_user_name",
                    "detail": f"Local git user.name must be {ALLOWED_GIT_NAME!r}, got {local_name!r}",
                }
            )
    elif require_local_git_identity:
        violations.append(
            {
                "source": ".git/config",
                "rule": "git_user_name",
                "detail": f"Local git user.name must be {ALLOWED_GIT_NAME!r}, got {local_name!r}",
            }
        )

    if local_email:
        if local_email != ALLOWED_GIT_EMAIL:
            violations.append(
                {
                    "source": ".git/config",
                    "rule": "git_user_email",
                    "detail": f"Local git user.email must be {ALLOWED_GIT_EMAIL!r}, got {local_email!r}",
                }
            )
    elif require_local_git_identity:
        violations.append(
            {
                "source": ".git/config",
                "rule": "git_user_email",
                "detail": f"Local git user.email must be {ALLOWED_GIT_EMAIL!r}, got {local_email!r}",
            }
        )

    if not check_history:
        return violations

    # Guard 0-commit repositories cleanly.
    head_res = _run_git(root, ["rev-parse", "--verify", "HEAD"])
    if head_res.returncode != 0:
        return violations

    meta_res = _run_git(
        root,
        ["log", "--all", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e"],
    )
    if meta_res.returncode != 0:
        violations.append(
            {
                "source": "git-history",
                "rule": "git_log_error",
                "detail": meta_res.stderr.strip() or "Failed to inspect git log",
            }
        )
        return violations

    for record in meta_res.stdout.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        parts = record.split("\x1f", 5)
        if len(parts) < 6:
            continue
        sha, an, ae, cn, ce, msg = parts
        short_sha = sha[:10]
        if an != ALLOWED_GIT_NAME or cn != ALLOWED_GIT_NAME:
            violations.append(
                {
                    "source": f"git-commit:{short_sha}",
                    "rule": "git_commit_author_name",
                    "detail": f"Commit author/committer name must be {ALLOWED_GIT_NAME!r}",
                }
            )
        if ae != ALLOWED_GIT_EMAIL or ce != ALLOWED_GIT_EMAIL:
            violations.append(
                {
                    "source": f"git-commit:{short_sha}",
                    "rule": "git_commit_author_email",
                    "detail": f"Commit author/committer email must be {ALLOWED_GIT_EMAIL!r}",
                }
            )
        violations.extend(
            scan_text_content(
                msg,
                f"git-commit-msg:{short_sha}",
                extra_banned_hashes=extra_banned_hashes,
            )
        )

    patch_res = _run_git(root, ["log", "--all", "-p", "--no-color"])
    if patch_res.returncode == 0 and patch_res.stdout:
        violations.extend(
            scan_text_content(
                patch_res.stdout,
                "git-history-diff",
                extra_banned_hashes=extra_banned_hashes,
            )
        )

    return violations


def load_extra_banned_hashes(path: Path | None) -> frozenset[str]:
    if path is None:
        return frozenset()
    hashes: set[str] = set()
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        hashes.add(_sha256_text(line.lower()))
    return frozenset(hashes)


def run_scan(
    root: Path,
    *,
    check_git_history: bool = False,
    extra_banned_terms_file: Path | None = None,
    require_local_git_identity: bool = False,
) -> dict[str, object]:
    root = root.resolve()
    extra_hashes = load_extra_banned_hashes(extra_banned_terms_file)
    repo_files, symlink_violations = _collect_repo_entries(root)
    violations: list[dict[str, str]] = list(symlink_violations)
    files_scanned = 0
    images_scanned = 0

    for file_path in repo_files:
        rel_path = file_path.relative_to(root).as_posix()
        files_scanned += 1
        violations.extend(
            scan_text_content(
                rel_path,
                f"path:{rel_path}",
                extra_banned_hashes=extra_hashes,
            )
        )

        if file_path.suffix.lower() in IMAGE_EXTENSIONS:
            images_scanned += 1
            violations.extend(check_image_file(file_path, rel_path))
            continue

        raw = file_path.read_bytes()
        if b"\x00" in raw[:8192]:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="ignore")
        violations.extend(
            scan_text_content(
                text,
                rel_path,
                extra_banned_hashes=extra_hashes,
            )
        )

    if (root / ".git").exists():
        tracked_res = _run_git(root, ["ls-files"])
        if tracked_res.returncode == 0:
            for tracked in tracked_res.stdout.splitlines():
                if tracked:
                    violations.extend(
                        scan_text_content(
                            tracked,
                            f"tracked-path:{tracked}",
                            extra_banned_hashes=extra_hashes,
                        )
                    )
        violations.extend(
            check_git_state(
                root,
                check_history=check_git_history,
                extra_banned_hashes=extra_hashes,
                require_local_git_identity=require_local_git_identity,
            )
        )

    return {
        "ok": len(violations) == 0,
        "root": str(root),
        "files_scanned": files_scanned,
        "images_scanned": images_scanned,
        "violations": violations,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Clean-room hygiene and image metadata scanner for tutorial-craft."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory to scan.",
    )
    parser.add_argument(
        "--check-git-history",
        action="store_true",
        help="Validate git commit authors, messages, and patch diffs when HEAD exists.",
    )
    parser.add_argument(
        "--require-local-git-identity",
        action="store_true",
        help="Require local .git/config user.name and user.email to be explicitly configured.",
    )
    parser.add_argument(
        "--extra-banned-terms-file",
        type=Path,
        default=None,
        help="Optional local file of additional banned terms (one per line).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary.",
    )
    args = parser.parse_args(argv)

    result = run_scan(
        args.root,
        check_git_history=args.check_git_history,
        extra_banned_terms_file=args.extra_banned_terms_file,
        require_local_git_identity=args.require_local_git_identity,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "PASS" if result["ok"] else "FAIL"
        print(
            f"[clean-room] {status}: scanned {result['files_scanned']} files "
            f"({result['images_scanned']} images), {len(result['violations'])} violations"
        )
        for item in result["violations"]:
            print(f"  - [{item['rule']}] {item['source']}: {item['detail']}")

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
