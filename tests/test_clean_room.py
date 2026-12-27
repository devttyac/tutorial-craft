"""Tests for scripts/check_clean_room.py hygiene and image metadata rules."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from PIL import Image, PngImagePlugin

from tests.conftest import REPO_ROOT, make_clean_png

SCRIPT_PATH = REPO_ROOT / "scripts" / "check_clean_room.py"
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import check_clean_room  # noqa: E402


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )


def _init_clean_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], capture_output=True, text=True, check=True)
    _git(repo, "config", "--local", "user.name", "devttyac")
    _git(repo, "config", "--local", "user.email", "devttyac@proton.me")


def test_detects_local_paths_constructed_dynamically() -> None:
    # Build synthetic path tokens via concatenation so test source contains no literal local paths.
    unix_path = "/" + "Us" + "ers" + "/" + "exampleuser" + "/" + "workspace/file.py"
    home_path = "/" + "ho" + "me" + "/" + "devuser" + "/" + "repo/a.txt"
    win_path = "C:" + "\\" + "Us" + "ers" + "\\" + "exampleuser" + "\\" + "docs"

    for sample, expected_rule in (
        (unix_path, "local_unix_path"),
        (home_path, "local_unix_path"),
        (win_path, "local_windows_path"),
    ):
        findings = check_clean_room.scan_text_content(sample, "synthetic.txt")
        assert any(v["rule"] == expected_rule for v in findings)


def test_detects_tailscale_ips_and_ts_net_domains() -> None:
    bad_low = "100." + "64.1.2"
    bad_high = "100." + "127.255.10"
    bad_host = "box-alpha." + "tailnet." + "ts.net"

    assert any(
        v["rule"] == "tailscale_cgnat_ip"
        for v in check_clean_room.scan_text_content(f"host={bad_low}", "cfg.txt")
    )
    assert any(
        v["rule"] == "tailscale_cgnat_ip"
        for v in check_clean_room.scan_text_content(f"host={bad_high}", "cfg.txt")
    )
    assert any(
        v["rule"] == "tailscale_hostname"
        for v in check_clean_room.scan_text_content(f"url=https://{bad_host}", "cfg.txt")
    )

    # Non-CGNAT IPs must pass cleanly.
    assert check_clean_room.scan_text_content("100.128.0.1 and 127.0.0.1", "ok.txt") == []


def test_detects_secret_patterns_and_disallowed_emails() -> None:
    sk = "sk-" + "proj" + "AbCdEf1234567890abcd"
    aiza = "AIza" + "SyDummyKeyTokenValue1234567890ABCDE"
    ghp = "ghp_" + "1234567890abcdefghij123456"
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    jwt = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    priv = "-----BEGIN " + "RSA PRIVATE KEY-----"

    for token, rule in (
        (sk, "openai_like_key"),
        (aiza, "google_api_key"),
        (ghp, "github_pat_classic"),
        (aws, "aws_access_key"),
        (jwt, "jwt_token"),
        (priv, "private_key_block"),
    ):
        findings = check_clean_room.scan_text_content(token, "secrets.txt")
        assert any(v["rule"] == rule for v in findings)

    bad_email = "person" + "@" + "corporate-domain.io"
    assert any(
        v["rule"] == "disallowed_email"
        for v in check_clean_room.scan_text_content(bad_email, "mail.txt")
    )
    assert (
        check_clean_room.scan_text_content("devttyac@proton.me and demo@example.com", "ok.txt")
        == []
    )


def test_detects_png_jpeg_and_webp_metadata_chunks(tmp_path: Path) -> None:
    clean_png = make_clean_png(tmp_path / "clean.png")
    assert check_clean_room.check_image_file(clean_png, "clean.png") == []

    # PNG with tEXt chunk
    dirty_png = tmp_path / "dirty.png"
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Software", "synthetic-tool")
    Image.new("RGB", (32, 32), (10, 20, 30)).save(dirty_png, format="PNG", pnginfo=meta)
    png_findings = check_clean_room.check_image_file(dirty_png, "dirty.png")
    assert any(v["rule"] in {"png_metadata_chunk", "pillow_png_text"} for v in png_findings)

    # PNG with raw eXIf chunk
    raw_bytes = bytearray(clean_png.read_bytes())
    iend_pos = raw_bytes.rfind(b"IEND") - 4
    exif_payload = b"Exif\x00\x00"
    exif_crc = zlib.crc32(b"eXIf" + exif_payload) & 0xFFFFFFFF
    exif_chunk = struct.pack(">I", len(exif_payload)) + b"eXIf" + exif_payload + struct.pack(">I", exif_crc)
    raw_exif_png = tmp_path / "exif.png"
    raw_exif_png.write_bytes(bytes(raw_bytes[:iend_pos]) + exif_chunk + bytes(raw_bytes[iend_pos:]))
    assert any(
        v["rule"] == "png_metadata_chunk"
        for v in check_clean_room.check_image_file(raw_exif_png, "exif.png")
    )

    # JPEG with APP1 / COM metadata segment
    dirty_jpg = tmp_path / "dirty.jpg"
    img = Image.new("RGB", (32, 32), (50, 60, 70))
    exif = img.getexif()
    exif[0x010E] = "sample description"
    img.save(dirty_jpg, format="JPEG", exif=exif)
    jpg_findings = check_clean_room.check_image_file(dirty_jpg, "dirty.jpg")
    assert any(v["rule"] == "jpeg_metadata_segment" for v in jpg_findings)

    # WebP with EXIF chunk
    dirty_webp = tmp_path / "dirty.webp"
    img.save(dirty_webp, format="WEBP", exif=exif)
    webp_findings = check_clean_room.check_image_file(dirty_webp, "dirty.webp")
    assert any(v["rule"] in {"webp_metadata_chunk", "pillow_exif_present"} for v in webp_findings)


def test_zero_commit_repo_passes_and_commit_history_checked(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_clean_git_repo(repo)
    (repo / "hello.txt").write_text("clean content\n", encoding="utf-8")

    # 0-commit repository passes cleanly even with --check-git-history
    res_zero = check_clean_room.run_scan(repo, check_git_history=True)
    assert res_zero["ok"] is True
    assert res_zero["violations"] == []

    # Clean commit passes
    _git(repo, "add", "hello.txt")
    _git(repo, "commit", "-m", "feat: clean initial commit")
    res_clean = check_clean_room.run_scan(repo, check_git_history=True)
    assert res_clean["ok"] is True

    # Commit with wrong author fails history check
    (repo / "second.txt").write_text("more text\n", encoding="utf-8")
    _git(repo, "add", "second.txt")
    wrong_email = "other" + "@" + "wrong-domain.invalid"
    _git(
        repo,
        "-c",
        "user.name=otherperson",
        "-c",
        f"user.email={wrong_email}",
        "commit",
        "-m",
        "chore: wrong author",
    )
    res_bad = check_clean_room.run_scan(repo, check_git_history=True)
    assert res_bad["ok"] is False
    rules = {v["rule"] for v in res_bad["violations"]}
    assert "git_commit_author_name" in rules
    assert "git_commit_author_email" in rules


def test_live_repository_passes_clean_room_cli_with_git_history() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--root",
            str(REPO_ROOT),
            "--check-git-history",
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"clean-room failed:\n{proc.stdout}\n{proc.stderr}"
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["violations"] == []
    assert payload["images_scanned"] >= 2


def test_unset_local_git_identity_passes_by_default_and_fails_with_require_flag(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "ci_checkout"
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], capture_output=True, text=True, check=True)
    (repo / "hello.txt").write_text("clean content\n", encoding="utf-8")

    # Unset local user.name/user.email passes by default
    res_default = check_clean_room.run_scan(repo)
    assert res_default["ok"] is True
    assert res_default["violations"] == []

    # Fails when require_local_git_identity=True
    res_req = check_clean_room.run_scan(repo, require_local_git_identity=True)
    assert res_req["ok"] is False
    req_rules = {v["rule"] for v in res_req["violations"]}
    assert "git_user_name" in req_rules
    assert "git_user_email" in req_rules

    # Mismatched local user.name still fails even without require flag
    _git(repo, "config", "--local", "user.name", "wrongname")
    res_bad = check_clean_room.run_scan(repo)
    assert res_bad["ok"] is False
    assert any(v["rule"] == "git_user_name" for v in res_bad["violations"])


def test_symlink_in_repo_reported_as_violation(tmp_path: Path) -> None:
    repo = tmp_path / "sym_repo"
    repo.mkdir()
    real_file = repo / "real.txt"
    real_file.write_text("hello\n", encoding="utf-8")
    real_dir = repo / "real_dir"
    real_dir.mkdir()

    os.symlink(real_file, repo / "link_file.txt")
    os.symlink(real_dir, repo / "link_dir")

    res = check_clean_room.run_scan(repo)
    assert res["ok"] is False
    sym_sources = {v["source"] for v in res["violations"] if v["rule"] == "symlink_in_repo"}
    assert sym_sources == {"link_file.txt", "link_dir"}
