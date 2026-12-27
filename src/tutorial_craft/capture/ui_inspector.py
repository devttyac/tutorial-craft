"""Headless Playwright UI inspector with strict SSRF, redirect, and untrusted-DOM guards."""

from __future__ import annotations

import importlib
import mimetypes
import os
import re
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from playwright.sync_api import BrowserContext, Page, Route, WebSocketRoute, sync_playwright

from tutorial_craft.security import (
    LOOPBACK_HOSTS,
    ParsedOrigin,
    SecurityError,
    build_sanitized_subprocess_env,
    sanitize_exception_message,
    sanitize_untrusted_text,
    validate_capture_url,
    validate_storage_state,
    wrap_untrusted_data,
)

_AUTH_HOOK_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_INLINE_SCHEMES = frozenset({"data", "blob"})
_MAX_REDIRECT_HOPS = 5
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_DOM_TITLE_LEN = 256
_MAX_DOM_SELECTOR_LEN = 256
_MAX_DOM_TAG_LEN = 64
_MAX_DOM_ROLE_LEN = 64
_UNTRUSTED_BREAKOUT_RE = re.compile(r"</?untrusted_[a-z0-9_]*>?", re.IGNORECASE)
_CONTROL_BIDI_ANGLE_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f<>"
    r"\u0085\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff"
    r"\U000e0000-\U000e007f]"
)


def _strip_lone_surrogates(text: str) -> str:
    return text.encode("utf-8", errors="ignore").decode("utf-8")


def _sanitize_dom_token(
    value: object,
    *,
    fallback: str = "",
    max_len: int | None = None,
) -> str:
    cleaned = _strip_lone_surrogates(str(value or ""))
    cleaned = sanitize_untrusted_text(cleaned)
    cleaned = _UNTRUSTED_BREAKOUT_RE.sub("", cleaned)
    cleaned = _CONTROL_BIDI_ANGLE_RE.sub("", cleaned)
    cleaned = sanitize_untrusted_text(cleaned).strip()
    if max_len is not None:
        cleaned = cleaned[:max_len].strip()
    return cleaned or fallback


class CaptureBlockedError(SecurityError):
    """Raised when Playwright capture encounters a disallowed URL, subresource, or redirect."""


def resolve_auth_hook(
    auth_hook: str | None,
    allowed_auth_hooks: Sequence[str] | None = None,
) -> Callable[[Page, BrowserContext], Any] | None:
    """Resolve an optional auth_hook strictly against the startup allowlist."""
    if auth_hook is None:
        return None
    cleaned = auth_hook.strip()
    if not cleaned:
        return None

    if allowed_auth_hooks is not None:
        allowlist = {item.strip() for item in allowed_auth_hooks if item.strip()}
    else:
        raw_env = os.environ.get("TUTORIAL_CRAFT_ALLOWED_AUTH_HOOKS", "")
        allowlist = {item.strip() for item in raw_env.split(",") if item.strip()}

    if cleaned not in allowlist:
        raise SecurityError(
            f"auth_hook {cleaned!r} is disabled: not present in startup allowed_auth_hooks"
        )
    if not _AUTH_HOOK_RE.fullmatch(cleaned):
        raise SecurityError(f"Invalid auth_hook format {cleaned!r}: expected 'module:callable'")

    module_name, func_name = cleaned.split(":", 1)
    try:
        mod = importlib.import_module(module_name)
        fn = getattr(mod, func_name)
    except (ImportError, AttributeError) as exc:
        raise SecurityError(f"Failed to load allowlisted auth_hook {cleaned!r}: {exc}") from exc
    if not callable(fn):
        raise SecurityError(f"auth_hook {cleaned!r} is not callable")
    return fn


def _has_non_loopback_origin(allowed_origins: Sequence[str] | None) -> bool:
    if allowed_origins is None:
        return False
    for raw_entry in allowed_origins:
        cleaned = str(raw_entry).strip()
        if not cleaned:
            continue
        parsed = urllib.parse.urlsplit(cleaned)
        hostname = (parsed.hostname or "").lower()
        if hostname and hostname not in LOOPBACK_HOSTS:
            return True
    return False


def resolve_pinned_capture_hosts(
    url: str,
    *,
    allowed_origins: Sequence[str] | None = None,
    allow_file_roots: Sequence[Path] | None = None,
) -> tuple[dict[str, str], dict[str, tuple[str, ...]]]:
    """Validate url and non-loopback allowed_origins once before launch, returning pinned host IPs."""
    pinned_hosts: dict[str, str] = {}
    pinned_host_ips: dict[str, tuple[str, ...]] = {}

    initial_origin = validate_capture_url(
        url,
        allowed_origins=allowed_origins,
        allow_file_roots=allow_file_roots,
    )
    if (
        not initial_origin.is_file
        and initial_origin.hostname not in LOOPBACK_HOSTS
        and initial_origin.resolved_ips
    ):
        pinned_hosts[initial_origin.hostname] = initial_origin.resolved_ips[0]
        pinned_host_ips[initial_origin.hostname] = initial_origin.resolved_ips

    if allowed_origins:
        for raw_origin in allowed_origins:
            cleaned = str(raw_origin).strip()
            if not cleaned:
                continue
            parsed = urllib.parse.urlsplit(cleaned)
            hostname = (parsed.hostname or "").lower()
            if not hostname or hostname in LOOPBACK_HOSTS or hostname in pinned_host_ips:
                continue
            origin_info = validate_capture_url(
                cleaned,
                allowed_origins=allowed_origins,
                allow_file_roots=None,
            )
            if origin_info.resolved_ips:
                pinned_hosts[origin_info.hostname] = origin_info.resolved_ips[0]
                pinned_host_ips[origin_info.hostname] = origin_info.resolved_ips

    return pinned_hosts, pinned_host_ips


def _verify_pinned_ips(
    origin_info: ParsedOrigin,
    pinned_host_ips: Mapping[str, Sequence[str] | str] | None,
) -> None:
    if pinned_host_ips is None or origin_info.is_file or origin_info.hostname in LOOPBACK_HOSTS:
        return
    expected_raw = pinned_host_ips.get(origin_info.hostname)
    if expected_raw is None:
        raise SecurityError(
            f"Non-loopback host {origin_info.hostname!r} is missing from pinned_host_ips"
        )
    expected_set = {expected_raw} if isinstance(expected_raw, str) else set(expected_raw)
    if not origin_info.resolved_ips or not set(origin_info.resolved_ips).issubset(expected_set):
        raise SecurityError(
            f"DNS rebinding detected for {origin_info.hostname!r}: resolved IPs outside pinned set"
        )


def build_chromium_launch_args(
    allowed_origins: Sequence[str] | None,
    *,
    pinned_hosts: Mapping[str, str] | None = None,
) -> list[str]:
    """Return Chromium launch flags; loopback-only mode forces non-loopback traffic to a dead proxy."""
    args: list[str] = []
    if not _has_non_loopback_origin(allowed_origins):
        args.extend(
            [
                "--proxy-server=http://127.0.0.1:9",
                "--proxy-bypass-list=127.0.0.1,localhost,[::1]",
            ]
        )
    if pinned_hosts:
        rules: list[str] = []
        for host, ip in pinned_hosts.items():
            clean_host = sanitize_untrusted_text(host).strip().lower()
            clean_ip = sanitize_untrusted_text(ip).strip()
            if not clean_host or not clean_ip:
                continue
            if any(ch.isspace() or ch in ",;" for ch in clean_host + clean_ip):
                raise SecurityError("Invalid host resolver pinning entry")
            formatted_ip = (
                f"[{clean_ip}]"
                if ":" in clean_ip and not clean_ip.startswith("[")
                else clean_ip
            )
            rules.append(f"MAP {clean_host} {formatted_ip}")
        if rules:
            args.append(f"--host-resolver-rules={','.join(rules)}")
    return args


def install_ssrf_route_guard(
    context: BrowserContext,
    *,
    allowed_origins: Sequence[str] | None = None,
    allow_file_roots: Sequence[Path] | None = None,
    primary_page: Page | None = None,
    pinned_host_ips: Mapping[str, Sequence[str] | str] | None = None,
) -> list[SecurityError]:
    """Intercept all context requests, WebSockets, popups, file:// loads, and HTTP redirects."""
    violations: list[SecurityError] = []

    def _record_and_abort(route: Route, err: SecurityError) -> None:
        violations.append(err)
        try:
            route.abort("blockedbyclient")
        except Exception:
            pass

    def _handle_route(route: Route) -> None:
        req = route.request
        req_url = req.url

        if req.redirected_from is not None:
            try:
                redir_origin = validate_capture_url(
                    req_url,
                    allowed_origins=allowed_origins,
                    allow_file_roots=allow_file_roots,
                )
                _verify_pinned_ips(redir_origin, pinned_host_ips)
            except SecurityError as exc:
                _record_and_abort(
                    route,
                    CaptureBlockedError(
                        f"Blocked redirected URL: {sanitize_exception_message(exc)}"
                    ),
                )
                return

        parsed_scheme = urllib.parse.urlsplit(req_url).scheme.lower()
        if req_url == "about:blank":
            route.continue_()
            return
        if parsed_scheme in _SAFE_INLINE_SCHEMES and not req.is_navigation_request():
            route.continue_()
            return

        try:
            origin_info = validate_capture_url(
                req_url,
                allowed_origins=allowed_origins,
                allow_file_roots=allow_file_roots,
            )
            _verify_pinned_ips(origin_info, pinned_host_ips)
        except SecurityError as exc:
            _record_and_abort(
                route,
                CaptureBlockedError(
                    f"Blocked request: {sanitize_exception_message(exc)}"
                ),
            )
            return

        if origin_info.is_file:
            assert origin_info.file_path is not None
            ctype = mimetypes.guess_type(origin_info.file_path.name)[0] or "application/octet-stream"
            try:
                body = origin_info.file_path.read_bytes()
                route.fulfill(status=200, body=body, content_type=ctype)
            except OSError as exc:
                _record_and_abort(route, CaptureBlockedError(f"Failed reading allowed file: {exc}"))
            return

        try:
            response = route.fetch(max_redirects=0)
        except Exception:
            try:
                route.abort("failed")
            except Exception:
                pass
            return

        current_url = req_url
        current_method = req.method
        hops = 0
        while response.status in _REDIRECT_STATUSES:
            headers_lower = {k.lower(): v for k, v in response.headers.items()}
            location = headers_lower.get("location")
            if not location:
                break
            hops += 1
            if hops > _MAX_REDIRECT_HOPS:
                _record_and_abort(
                    route,
                    CaptureBlockedError(
                        f"Blocked redirect chain exceeding {_MAX_REDIRECT_HOPS} hops"
                    ),
                )
                return

            next_url = urllib.parse.urljoin(current_url, location)
            try:
                next_origin = validate_capture_url(
                    next_url,
                    allowed_origins=allowed_origins,
                    allow_file_roots=allow_file_roots,
                )
                _verify_pinned_ips(next_origin, pinned_host_ips)
            except SecurityError as exc:
                _record_and_abort(
                    route,
                    CaptureBlockedError(
                        f"Blocked HTTP {response.status} redirect: {sanitize_exception_message(exc)}"
                    ),
                )
                return

            if next_origin.is_file:
                assert next_origin.file_path is not None
                ctype = mimetypes.guess_type(next_origin.file_path.name)[0] or "application/octet-stream"
                try:
                    body = next_origin.file_path.read_bytes()
                    route.fulfill(status=200, body=body, content_type=ctype)
                except OSError as exc:
                    _record_and_abort(
                        route,
                        CaptureBlockedError(f"Failed reading redirected allowed file: {exc}"),
                    )
                return

            next_method = "GET" if response.status in {301, 302, 303} else current_method
            try:
                response = route.fetch(url=next_url, max_redirects=0, method=next_method)
            except Exception:
                try:
                    route.abort("failed")
                except Exception:
                    pass
                return
            current_url = next_url
            current_method = next_method

        try:
            route.fulfill(response=response)
        except Exception:
            try:
                route.abort("failed")
            except Exception:
                pass

    def _handle_ws_route(ws_route: WebSocketRoute) -> None:
        ws_url = ws_route.url
        parsed = urllib.parse.urlsplit(ws_url)
        ws_scheme = parsed.scheme.lower()
        if ws_scheme == "ws":
            mapped_scheme = "http"
        elif ws_scheme == "wss":
            mapped_scheme = "https"
        else:
            violations.append(CaptureBlockedError(f"Blocked WebSocket scheme: {ws_scheme!r}"))
            try:
                ws_route.close(code=1008, reason="Blocked by SSRF policy")
            except Exception:
                pass
            return

        mapped_url = urllib.parse.urlunsplit(
            (mapped_scheme, parsed.netloc, parsed.path, parsed.query, parsed.fragment)
        )
        try:
            origin_info = validate_capture_url(
                mapped_url,
                allowed_origins=allowed_origins,
                allow_file_roots=None,
            )
            _verify_pinned_ips(origin_info, pinned_host_ips)
        except SecurityError as exc:
            violations.append(
                CaptureBlockedError(
                    f"Blocked WebSocket connection: {sanitize_exception_message(exc)}"
                )
            )
            try:
                ws_route.close(code=1008, reason="Blocked by SSRF policy")
            except Exception:
                pass
            return

        ws_route.connect_to_server()

    def _handle_popup(popup: Page) -> None:
        if primary_page is not None and popup is primary_page:
            return
        violations.append(CaptureBlockedError("Blocked unexpected popup page in browser context"))
        try:
            popup.close()
        except Exception:
            pass

    context.route("**/*", _handle_route)
    context.route_web_socket("**/*", _handle_ws_route)
    context.on("page", _handle_popup)
    return violations


def inspect_ui_targets(
    url: str,
    *,
    allowed_origins: Sequence[str] | None = None,
    allow_file_roots: Sequence[Path] | None = None,
    storage_state: Path | None = None,
    auth_hook: str | None = None,
    allowed_auth_hooks: Sequence[str] | None = None,
    max_elements: int = 50,
    viewport_width: int = 1280,
    viewport_height: int = 720,
    timeout_ms: int = 15000,
    workspace_root: Path | None = None,
    frame_output: bool = True,
) -> dict[str, Any]:
    """Inspect visible interactive DOM targets on a capture-safe page and frame untrusted text."""
    if max_elements < 1 or max_elements > 200:
        raise ValueError("max_elements must be between 1 and 200")

    pinned_hosts, pinned_host_ips = resolve_pinned_capture_hosts(
        url,
        allowed_origins=allowed_origins,
        allow_file_roots=allow_file_roots,
    )

    resolved_storage: Path | None = None
    if storage_state is not None:
        roots = [workspace_root] if workspace_root is not None else [Path.cwd()]
        resolved_storage = validate_storage_state(
            storage_state,
            allowed_roots=roots,
            allowed_origins=allowed_origins,
        )

    auth_fn = resolve_auth_hook(auth_hook, allowed_auth_hooks=allowed_auth_hooks)
    launch_args = build_chromium_launch_args(
        allowed_origins,
        pinned_hosts=pinned_hosts or None,
    )

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            args=launch_args,
            env=build_sanitized_subprocess_env(),
        )
        try:
            ctx_kwargs: dict[str, Any] = {
                "viewport": {"width": viewport_width, "height": viewport_height},
                "service_workers": "block",
            }
            if resolved_storage is not None:
                ctx_kwargs["storage_state"] = str(resolved_storage)
            context = browser.new_context(**ctx_kwargs)
            page = context.new_page()
            violations = install_ssrf_route_guard(
                context,
                allowed_origins=allowed_origins,
                allow_file_roots=allow_file_roots,
                primary_page=page,
                pinned_host_ips=pinned_host_ips,
            )

            try:
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            except Exception as exc:
                if violations:
                    raise violations[0] from exc
                raise

            if violations:
                raise violations[0]

            if auth_fn is not None:
                auth_fn(page, context)
                if violations:
                    raise violations[0]

            page.wait_for_timeout(150)
            if violations:
                raise violations[0]
            raw_title = page.title()
            raw_elements = page.evaluate(
                """(maxItems) => {
                    const selectorQuery = "button, a, input, select, textarea, [role='button'], [data-testid], [id]";
                    const nodes = Array.from(document.querySelectorAll(selectorQuery));
                    const results = [];
                    const seenSelectors = new Set();

                    function safeCodepointSlice(val, maxLen) {
                        const str = String(val || "");
                        const wellFormed = typeof str.toWellFormed === "function" ? str.toWellFormed() : str;
                        return Array.from(wellFormed).slice(0, maxLen).join("");
                    }

                    function isSafeAttr(val) {
                        return Boolean(val) && !/[<>\\r\\n]/.test(val) && !/<\\/?untrusted_/i.test(val);
                    }

                    function buildSelector(el) {
                        const testId = el.getAttribute("data-testid");
                        if (isSafeAttr(testId)) {
                            return `[data-testid='${testId.replace(/'/g, "\\\\'")}']`;
                        }
                        if (isSafeAttr(el.id)) {
                            return `#${CSS.escape(el.id)}`;
                        }
                        const tag = el.tagName.toLowerCase();
                        const parent = el.parentElement;
                        if (parent) {
                            const siblings = Array.from(parent.children).filter(
                                (c) => c.tagName === el.tagName
                            );
                            const idx = siblings.indexOf(el) + 1;
                            if (isSafeAttr(parent.id)) {
                                return `#${CSS.escape(parent.id)} > ${tag}:nth-of-type(${idx})`;
                            }
                            return `${tag}:nth-of-type(${idx})`;
                        }
                        return tag;
                    }

                    for (const el of nodes) {
                        if (results.length >= maxItems) break;
                        const style = window.getComputedStyle(el);
                        if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
                            continue;
                        }
                        const rect = el.getBoundingClientRect();
                        if (rect.width <= 0 || rect.height <= 0) {
                            continue;
                        }
                        const selector = buildSelector(el);
                        if (seenSelectors.has(selector)) continue;
                        seenSelectors.add(selector);

                        const tag = el.tagName.toLowerCase();
                        const inferredRole = (
                            tag === "a" ? "link" :
                            tag === "button" ? "button" :
                            tag === "select" ? "combobox" :
                            tag === "textarea" ? "textbox" :
                            tag === "input" ? (el.getAttribute("type") || "textbox") :
                            "region"
                        );
                        const rawRole = el.getAttribute("role");
                        const role = isSafeAttr(rawRole) ? rawRole : inferredRole;
                        const rawLabel = safeCodepointSlice(
                            (
                                el.getAttribute("aria-label") ||
                                el.innerText ||
                                el.getAttribute("placeholder") ||
                                el.getAttribute("value") ||
                                el.getAttribute("title") ||
                                el.getAttribute("data-testid") ||
                                el.id ||
                                tag
                            ).replace(/\\s+/g, " ").trim(),
                            160
                        );

                        results.push({
                            selector,
                            tag,
                            role,
                            raw_label: rawLabel,
                            bbox: {
                                x: Math.round(rect.x * 100) / 100,
                                y: Math.round(rect.y * 100) / 100,
                                w: Math.round(rect.width * 100) / 100,
                                h: Math.round(rect.height * 100) / 100,
                            },
                        });
                    }
                    return results;
                }""",
                max_elements,
            )

            output_elements: list[dict[str, Any]] = []
            for item in raw_elements:
                safe_tag = _sanitize_dom_token(
                    item.get("tag", ""),
                    fallback="element",
                    max_len=_MAX_DOM_TAG_LEN,
                )
                safe_selector = _sanitize_dom_token(
                    item.get("selector", ""),
                    fallback=safe_tag,
                    max_len=_MAX_DOM_SELECTOR_LEN,
                )
                safe_role = _sanitize_dom_token(
                    item.get("role", ""),
                    fallback="region",
                    max_len=_MAX_DOM_ROLE_LEN,
                )
                safe_label = sanitize_untrusted_text(
                    _strip_lone_surrogates(str(item.get("raw_label") or ""))
                )
                output_elements.append(
                    {
                        "selector": wrap_untrusted_data(
                            "dom_selector", safe_selector, max_len=_MAX_DOM_SELECTOR_LEN
                        )
                        if frame_output
                        else safe_selector,
                        "tag": wrap_untrusted_data(
                            "dom_tag", safe_tag, max_len=_MAX_DOM_TAG_LEN
                        )
                        if frame_output
                        else safe_tag,
                        "role": wrap_untrusted_data(
                            "dom_role", safe_role, max_len=_MAX_DOM_ROLE_LEN
                        )
                        if frame_output
                        else safe_role,
                        "label": wrap_untrusted_data("dom_label", safe_label)
                        if frame_output
                        else safe_label,
                        "bbox": item.get("bbox", {}),
                    }
                )

            context.close()
        finally:
            browser.close()

    safe_url = sanitize_untrusted_text(_strip_lone_surrogates(str(url)))
    safe_title = sanitize_untrusted_text(
        _strip_lone_surrogates(str(raw_title or "")),
        max_len=_MAX_DOM_TITLE_LEN,
    )
    return {
        "url": wrap_untrusted_data("dom_url", safe_url) if frame_output else safe_url,
        "title": wrap_untrusted_data("page_title", safe_title, max_len=_MAX_DOM_TITLE_LEN)
        if frame_output
        else safe_title,
        "viewport": {"width": viewport_width, "height": viewport_height},
        "elements": output_elements,
    }
