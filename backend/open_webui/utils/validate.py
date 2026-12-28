"""Validation utilities for user-supplied input."""

import ipaddress
import os
import posixpath
import re
import socket
from urllib.parse import quote, unquote, urlparse, urlunparse

# Known static asset paths used as default profile images
_ALLOWED_STATIC_PATHS = (
    '/user.png',
    '/static/favicon.png',
)

_SAFE_PATH_SEGMENT_RE = re.compile(r'^[A-Za-z0-9._-]+$')


def validate_profile_image_url(url: str) -> str:
    """
    Pydantic-compatible validator for profile image URLs.

    Allowed formats:
    - Empty string (falls back to default avatar)
    - data:image/* URIs (base64-encoded uploads from the frontend)
    - Known static asset paths (/user.png, /static/favicon.png)

    Returns the url unchanged if valid, raises ValueError otherwise.
    """
    if not url:
        return url

    _ALLOWED_DATA_PREFIXES = (
        'data:image/png',
        'data:image/jpeg',
        'data:image/gif',
        'data:image/webp',
    )
    if any(url.startswith(prefix) for prefix in _ALLOWED_DATA_PREFIXES):
        return url

    if url in _ALLOWED_STATIC_PATHS:
        return url

    raise ValueError('Invalid profile image URL: only data URIs and default avatars are allowed.')


def validate_url_path_segment(segment: str, name: str = 'parameter') -> str:
    """Validate a single URL path segment (e.g. resource ID) to prevent path/SSRF injection."""
    if not isinstance(segment, str) or not segment or segment in ('.', '..'):
        raise ValueError(f'Invalid {name}')
    if not _SAFE_PATH_SEGMENT_RE.match(segment):
        raise ValueError(f'Invalid {name}')
    return quote(segment, safe='')


def validate_proxy_path(path: str) -> str:
    """Validate and normalize a relative proxy path to prevent traversal or authority injection."""
    if not isinstance(path, str):
        raise ValueError('Invalid path')
    if '\x00' in path or '\\' in path or '://' in path or '@' in path or '?' in path or '#' in path:
        raise ValueError('Invalid path')

    decoded = unquote(path)
    if '\x00' in decoded or '\\' in decoded or '://' in decoded or '@' in decoded or '?' in decoded or '#' in decoded:
        raise ValueError('Invalid path')

    had_trailing_slash = decoded.endswith('/')
    normalized = posixpath.normpath(decoded)
    cleaned = normalized.lstrip('/')

    if cleaned.startswith('..') or cleaned == '.':
        raise ValueError('Invalid path')

    if had_trailing_slash and cleaned and not cleaned.endswith('/'):
        cleaned += '/'
    return cleaned


def _check_ip_safety(ip_str: str, block_private_ips: bool) -> None:
    ip_obj = ipaddress.ip_address(ip_str)
    # Always block link-local (e.g. cloud metadata 169.254.169.254), unspecified, multicast, reserved
    if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_reserved:
        raise ValueError('URL resolves to a restricted IP address')
    if block_private_ips and (ip_obj.is_private or ip_obj.is_loopback):
        raise ValueError('URL resolves to a private or loopback IP address')


def validate_outbound_url(
    url: str,
    allowed_schemes: tuple[str, ...] = ('http', 'https'),
    block_private_ips: bool = False,
) -> str:
    """Validate an outbound URL against scheme, authority, and IP-range SSRF checks."""
    if not isinstance(url, str):
        raise ValueError('Invalid URL')

    cleaned = url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError('Invalid URL')

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f'Unsupported URL scheme: {parsed.scheme}')
    if not parsed.hostname:
        raise ValueError('URL must include a valid hostname')
    if parsed.username is not None or parsed.password is not None:
        raise ValueError('URL must not contain embedded credentials')

    # Validate port if present
    _ = parsed.port

    hostname = parsed.hostname.lower()

    # Optional environment-configured host allowlist
    allowed_hosts_env = os.getenv('OUTBOUND_URL_ALLOWED_HOSTS', '').strip()
    if allowed_hosts_env:
        allowed_hosts = {h.strip().lower() for h in allowed_hosts_env.split(',') if h.strip()}
        if hostname not in allowed_hosts:
            raise ValueError('URL hostname is not in OUTBOUND_URL_ALLOWED_HOSTS')

    # Check literal IP or resolve hostname
    try:
        _check_ip_safety(hostname, block_private_ips=block_private_ips)
    except ValueError as ip_err:
        # Either not an IP literal (try DNS resolution) or explicitly blocked
        try:
            ipaddress.ip_address(hostname)
            # It was an IP literal and failed the safety check
            raise ip_err
        except ValueError as not_ip:
            if not_ip is ip_err:
                raise
            try:
                addr_info = socket.getaddrinfo(hostname, None)
                for info in addr_info:
                    _check_ip_safety(info[4][0], block_private_ips=block_private_ips)
            except socket.gaierror:
                # Hostname may only be resolvable via configured HTTP proxy or internal DNS
                if block_private_ips:
                    raise ValueError('Unable to resolve URL hostname')

    return urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path,
            parsed.params,
            parsed.query,
            '',
        )
    )


def build_safe_upstream_url(
    base_url: str,
    path_suffix: str = '',
    allowed_schemes: tuple[str, ...] = ('http', 'https'),
    query: str = '',
    block_private_ips: bool = False,
) -> str:
    """Safely combine a validated base URL with a relative path and optional query string."""
    validated_base = validate_outbound_url(
        base_url,
        allowed_schemes=allowed_schemes,
        block_private_ips=block_private_ips,
    )
    base_parsed = urlparse(validated_base)

    base_path = base_parsed.path.rstrip('/')
    suffix = path_suffix.lstrip('/')
    combined_path = f'{base_path}/{suffix}' if suffix else (base_path or '/')

    final_url = urlunparse(
        (
            base_parsed.scheme,
            base_parsed.netloc,
            combined_path,
            '',
            query,
            '',
        )
    )
    final_parsed = urlparse(final_url)
    if final_parsed.scheme != base_parsed.scheme or final_parsed.netloc != base_parsed.netloc:
        raise ValueError('Constructed URL authority mismatch')

    return final_url
