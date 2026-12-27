"""Tests for SSRF guards, origin allowlists, storageState, path confinement, and framing."""

from __future__ import annotations

import json
import os
import urllib.request
import zipfile
from pathlib import Path

import pytest

from tutorial_craft.security import (
    NoRedirectHandler,
    SecurityError,
    build_sanitized_subprocess_env,
    safe_extract_zip,
    safe_resolve_under,
    sanitize_exception_message,
    sanitize_untrusted_text,
    scan_no_secrets,
    validate_capture_url,
    validate_image_file,
    validate_service_url,
    validate_service_url_with_ips,
    validate_storage_state,
    wrap_untrusted_data,
)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:4173/index.html",
        "http://localhost:3000/app",
        "https://localhost/login",
        "http://[::1]:8000/",
    ],
)
def test_validate_capture_url_allows_loopback(url: str) -> None:
    origin = validate_capture_url(url)
    assert origin.scheme in {"http", "https"}
    assert not origin.is_file


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.5/",
        "http://172.16.0.10/",
        "http://192.168.1.50/",
        "http://" + "100." + "64.0.10/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://user:pass@127.0.0.1:8080/",
        "https://example.com/",
        "ftp://127.0.0.1/file",
    ],
)
def test_validate_capture_url_blocks_ssrf_and_non_loopback(url: str) -> None:
    with pytest.raises(SecurityError):
        validate_capture_url(url)


def test_validate_capture_url_blocks_ipv4_mapped_even_if_allowlisted() -> None:
    with pytest.raises(SecurityError):
        validate_capture_url(
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            allowed_origins=["http://[::ffff:169.254.169.254]:80"],
        )


def test_validate_capture_url_file_scheme_default_deny_vs_trusted_root(tmp_path: Path) -> None:
    html = tmp_path / "app.html"
    html.write_text("<h1>hi</h1>", encoding="utf-8")
    outside = tmp_path.parent / "outside.html"
    outside.write_text("<h1>no</h1>", encoding="utf-8")

    # Default deny
    with pytest.raises(SecurityError):
        validate_capture_url(html.as_uri())

    # Allowed when under trusted allow_file_roots
    parsed = validate_capture_url(html.as_uri(), allow_file_roots=[tmp_path])
    assert parsed.is_file is True
    assert parsed.file_path == html.resolve()

    # Refused if outside trusted root
    with pytest.raises(SecurityError):
        validate_capture_url(outside.as_uri(), allow_file_roots=[tmp_path])


def test_validate_capture_url_explicit_allowed_origins(monkeypatch: pytest.MonkeyPatch) -> None:
    # Mock DNS resolution to a public IP so test stays deterministic offline
    monkeypatch.setattr(
        "tutorial_craft.security.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    origin = validate_capture_url(
        "https://app.example.com/dashboard",
        allowed_origins=["https://app.example.com"],
    )
    assert origin.origin == "https://app.example.com"

    with pytest.raises(SecurityError):
        validate_capture_url(
            "https://other.example.com/dashboard",
            allowed_origins=["https://app.example.com"],
        )


def test_validate_service_url_and_no_redirect_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(host: str, port: int, *args: object, **kwargs: object) -> list:
        if host in {"api.openai.com", "evil-exfil.example.com"}:
            return [(2, 1, 6, "", ("93.184.216.34", port))]
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr("tutorial_craft.security.socket.getaddrinfo", _fake_getaddrinfo)
    assert (
        validate_service_url(
            "https://api.openai.com/v1",
            default_https_hosts=("api.openai.com",),
        )
        == "https://api.openai.com/v1"
    )
    assert (
        validate_service_url(
            "http://127.0.0.1:8787/",
            default_https_hosts=(),
            allow_loopback=True,
        )
        == "http://127.0.0.1:8787"
    )

    # Non-loopback HTTP or non-allowlisted host must fail
    with pytest.raises(SecurityError):
        validate_service_url(
            "http://api.openai.com",
            default_https_hosts=("api.openai.com",),
        )
    with pytest.raises(SecurityError):
        validate_service_url(
            "https://evil-exfil.example.com",
            default_https_hosts=("api.openai.com",),
        )
    with pytest.raises(SecurityError):
        validate_service_url(
            "http://169.254.169.254",
            default_https_hosts=("api.openai.com",),
        )

    # NoRedirectHandler refuses redirects
    handler = NoRedirectHandler()
    req = urllib.request.Request("http://127.0.0.1:8080/api")
    with pytest.raises(SecurityError, match="redirects"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://169.254.169.254/")


def test_validate_storage_state(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    good = ws / "state.json"
    good.write_text(
        json.dumps(
            {
                "cookies": [{"name": "sid", "value": "abc", "domain": ".localhost", "path": "/"}],
                "origins": [{"origin": "http://127.0.0.1:4173", "localStorage": []}],
            }
        ),
        encoding="utf-8",
    )
    assert validate_storage_state(good, [ws]) == good.resolve()

    # Bad origin
    bad_origin = ws / "bad_origin.json"
    bad_origin.write_text(
        json.dumps({"cookies": [], "origins": [{"origin": "http://169.254.169.254"}]}),
        encoding="utf-8",
    )
    with pytest.raises(SecurityError):
        validate_storage_state(bad_origin, [ws])

    # Bad cookie domain
    bad_cookie = ws / "bad_cookie.json"
    bad_cookie.write_text(
        json.dumps({"cookies": [{"name": "x", "domain": ".169.254.169.254"}], "origins": []}),
        encoding="utf-8",
    )
    with pytest.raises(SecurityError):
        validate_storage_state(bad_cookie, [ws])

    # Unexpected top-level key
    bad_keys = ws / "bad_keys.json"
    bad_keys.write_text(json.dumps({"cookies": [], "origins": [], "extra": 1}), encoding="utf-8")
    with pytest.raises(SecurityError):
        validate_storage_state(bad_keys, [ws])


def test_safe_resolve_under_refuses_traversal_and_symlinks(tmp_path: Path) -> None:
    base = tmp_path / "base"
    base.mkdir()
    inside = base / "sub" / "file.txt"
    inside.parent.mkdir()
    inside.write_text("ok", encoding="utf-8")

    assert safe_resolve_under(base, "sub/file.txt", must_exist=True) == inside.resolve()

    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = base / "link.txt"
    os.symlink(outside, link)

    with pytest.raises(SecurityError):
        safe_resolve_under(base, "../outside.txt")
    with pytest.raises(SecurityError):
        safe_resolve_under(base, str(outside))
    with pytest.raises(SecurityError):
        safe_resolve_under(base, "link.txt", must_exist=True)

    symlink_base = tmp_path / "symbase"
    os.symlink(base, symlink_base)
    with pytest.raises(SecurityError):
        safe_resolve_under(symlink_base, "sub/file.txt")


def test_wrap_untrusted_data_and_scan_no_secrets() -> None:
    payload = "<script>alert(1)</script>\u202e\x07hello"
    wrapped = wrap_untrusted_data("dom_label", payload)
    assert wrapped.startswith('<untrusted_dom_label nonce="')
    assert wrapped.endswith("</untrusted_dom_label>")
    assert "&lt;script&gt;" in wrapped
    assert "\u202e" not in wrapped
    assert "\x07" not in wrapped

    with pytest.raises(SecurityError):
        scan_no_secrets({"nested": ["ok", "ghp_" + "AbCdEfGhIj123456789012345"]})
    with pytest.raises(SecurityError):
        scan_no_secrets({"bearer_token": "anything"})


def test_wrap_and_sanitize_strips_unicode_cf_tag_zero_width_c1_and_line_separators() -> None:
    payload = "ab\U000e0001\U000e007f\u200b\u200d\ufeff\x85\x9b\u2028\u2029cd"
    cleaned = sanitize_untrusted_text(payload)
    assert cleaned == "abcd"
    wrapped = wrap_untrusted_data("dom_label", payload)
    assert "\n" in wrapped
    inner = wrapped.split("\n", 1)[1].rsplit("\n", 1)[0]
    assert inner == "abcd"


def test_sanitize_and_wrap_strip_unpaired_surrogates() -> None:
    assert sanitize_untrusted_text("Click\udb40") == "Click"
    assert sanitize_exception_message("Error\udb40!") == "Error!"
    wrapped = wrap_untrusted_data("dom_label", "Click\udb40")
    encoded = wrapped.encode("utf-8")
    assert "Click" in encoded.decode("utf-8")


def test_build_sanitized_subprocess_env_strips_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIza" + "DummySecretValue1234567890123")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-" + "DummySecretValue1234567890123")
    monkeypatch.setenv("HEDRA_API_KEY", "hedra-secret")
    monkeypatch.setenv("ELEVENLABS_API_KEY", "el-secret")
    monkeypatch.setenv("CUSTOM_ACCESS_TOKEN", "tok-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("LANG", "en_US.UTF-8")

    env = build_sanitized_subprocess_env()
    for forbidden in (
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "HEDRA_API_KEY",
        "ELEVENLABS_API_KEY",
        "CUSTOM_ACCESS_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
    ):
        assert forbidden not in env
    assert "PATH" in env
    assert env.get("LANG") == "en_US.UTF-8"


def test_validate_service_url_with_ips_returns_validated_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "tutorial_craft.security.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    normalized, ips = validate_service_url_with_ips(
        "https://api.openai.com/v1/",
        default_https_hosts=("api.openai.com",),
    )
    assert normalized == "https://api.openai.com/v1"
    assert ips == ("93.184.216.34",)


def test_safe_resolve_under_rejects_symlinked_base_ancestor(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    (real_dir / "sub").mkdir()
    (real_dir / "sub" / "file.txt").write_text("hi", encoding="utf-8")

    sym_parent = tmp_path / "sym_parent"
    os.symlink(real_dir, sym_parent)

    with pytest.raises(SecurityError, match="Symlink ancestor"):
        safe_resolve_under(sym_parent / "sub", "file.txt", must_exist=True)


def test_safe_extract_zip_rejects_case_insensitive_duplicate(tmp_path: Path) -> None:
    dup_zip = tmp_path / "case_dup.zip"
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("avatar.json", b"{}")
        zf.writestr("AVATAR.JSON", b"{}")

    with pytest.raises(SecurityError, match="Duplicate"):
        safe_extract_zip(dup_zip, tmp_path / "out_case_dup")


def test_validate_image_file_checks_dimensions_before_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PIL import Image, PngImagePlugin

    png = tmp_path / "sample.png"
    Image.new("RGB", (64, 64), (1, 2, 3)).save(png, format="PNG")

    verify_called = {"count": 0}
    real_verify = PngImagePlugin.PngImageFile.verify

    def _spy_verify(self: PngImagePlugin.PngImageFile) -> None:
        verify_called["count"] += 1
        real_verify(self)

    monkeypatch.setattr(PngImagePlugin.PngImageFile, "verify", _spy_verify)

    # Oversized dimensions fail before verify() runs
    with pytest.raises(SecurityError, match="dimensions"):
        validate_image_file(png, max_width=32, max_height=32)
    assert verify_called["count"] == 0

    # Valid dimensions pass and call verify()
    fmt, w, h = validate_image_file(png, max_width=128, max_height=128)
    assert (fmt, w, h) == ("png", 64, 64)
    assert verify_called["count"] == 1
