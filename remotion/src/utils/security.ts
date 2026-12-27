const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const SAFE_DEFAULT_HEX = '#2563eb';
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost']);

/**
 * Validate a CSS color as strict #RRGGBB hex, returning `fallback` on invalid input.
 */
export function sanitizeHexColor(
  value: string | null | undefined,
  fallback: string
): string {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (HEX_COLOR_RE.test(trimmed)) {
      return trimmed;
    }
  }
  const trimmedFallback = typeof fallback === 'string' ? fallback.trim() : '';
  return HEX_COLOR_RE.test(trimmedFallback) ? trimmedFallback : SAFE_DEFAULT_HEX;
}

function hasTraversalSegment(rawPath: string): boolean {
  const pathOnly = rawPath.split(/[?#]/, 1)[0];
  for (const segment of pathOnly.split('/')) {
    if (segment === '..') {
      return true;
    }
    try {
      if (decodeURIComponent(segment) === '..') {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}

/**
 * Allow only relative media paths without `..` traversal or loopback HTTP URLs
 * (`http://127.0.0.1[:port]/...` or `http://localhost[:port]/...`).
 * Returns an empty string for rejected inputs.
 */
export function sanitizeMediaSrc(src: string | null | undefined): string {
  if (typeof src !== 'string') {
    return '';
  }
  const trimmed = src.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed) || trimmed.includes('\\')) {
    return '';
  }
  if (trimmed.startsWith('//') || trimmed.startsWith('/')) {
    return '';
  }

  if (trimmed.includes('://')) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return '';
    }
    if (parsed.protocol !== 'http:') {
      return '';
    }
    if (parsed.username || parsed.password) {
      return '';
    }
    if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
      return '';
    }
    if (parsed.port) {
      if (!/^\d+$/.test(parsed.port)) {
        return '';
      }
      const portNum = Number(parsed.port);
      if (portNum < 1 || portNum > 65535) {
        return '';
      }
    }
    const afterAuthority = trimmed.slice(trimmed.indexOf('://') + 3);
    const slashIdx = afterAuthority.indexOf('/');
    const rawPathname = slashIdx >= 0 ? afterAuthority.slice(slashIdx) : '/';
    if (hasTraversalSegment(rawPathname) || hasTraversalSegment(parsed.pathname)) {
      return '';
    }
    return parsed.toString();
  }

  if (SCHEME_PREFIX_RE.test(trimmed) || trimmed.includes(':')) {
    return '';
  }
  if (hasTraversalSegment(trimmed)) {
    return '';
  }
  return trimmed;
}
