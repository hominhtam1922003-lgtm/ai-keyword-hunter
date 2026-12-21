"""Hardened security layer: multi-IP DNS-pinned SSRF guard, bounded decompression, defusedxml RSS, PDF/OCR guards, sanitizers."""

from __future__ import annotations

import gzip
import inspect
import ipaddress
import re
import socket
import ssl
import zlib
from typing import Any
from urllib.parse import urljoin, urlparse

import certifi
import defusedxml.ElementTree as DET
import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.poolmanager import PoolManager

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_ALLOWED_PORTS = frozenset({80, 443})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
DEFAULT_MAX_DECOMPRESS_RATIO = 50
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

_TESSERACT_LANG_RE = re.compile(r"^[a-zA-Z]{2,4}(?:\+[a-zA-Z]{2,4}){0,3}$")
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(api[_-]?key|token|secret|password|authorization|bearer)\s*[:=]\s*['\"]?([A-Za-z0-9._\-+/=]{8,})['\"]?"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-+/=]{12,}"),
)
_MD_REMOTE_IMG_RE = re.compile(r"!\[([^\]]*)\]\(\s*(?:https?:)?//[^\)]+\)", re.I)
_MD_UNSAFE_LINK_RE = re.compile(r"\[([^\]]+)\]\(\s*(?:javascript|data|vbscript):[^\)]*\)", re.I)
_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|font-size\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*;|\s*$))",
    re.I,
)


class SSRFSecurityError(ValueError):
    """Raised when a URL fails scheme, port, userinfo, DNS, IP, or redirect SSRF validation."""


class DecompressionBombError(ValueError):
    """Raised when compressed HTTP response exceeds raw byte cap or decompression ratio."""


class TarpitTimeoutError(TimeoutError):
    """Raised when total HTTP request wall-clock deadline (monotonic) is exceeded."""


def is_public_ip(ip_str: str) -> bool:
    """Return True strictly for globally routable unicast public IP addresses.

    Safely unpacks IPv4-mapped IPv6 (::ffff:a.b.c.d) and NAT64 Well-Known Prefix
    (64:ff9b::a.b.c.d, RFC 6052) so Vietnamese NAT64/DNS64 ISPs work while private,
    loopback, link-local, CGNAT, and metadata targets remain strictly blocked.
    """
    if not ip_str:
        return False
    cleaned = ip_str.strip()
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in ipaddress.ip_network("64:ff9b::/96"):
            # RFC 6052 NAT64 well-known prefix embeds target IPv4 in low 32 bits
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            return False
        if ip in ipaddress.ip_network("0.0.0.0/8"):
            return False
        # Fake-IP / benchmarking range often returned by VPN/AdGuard/DNS proxies (198.18.0.0/15)
        if ip in ipaddress.ip_network("198.18.0.0/15"):
            return False
    return bool(ip.is_global)


def _is_forbidden_hostname(hostname: str) -> bool:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return True
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return True
    if host.endswith(".internal") or host.endswith(".home.arpa"):
        return True
    if host in {"metadata.google.internal", "169.254.169.254"}:
        return True
    return False


def is_hostport_allowlisted(url: str, allowlist: list[str] | tuple[str, ...] | set[str]) -> bool:
    """Check whether URL's host:port matches an explicit local service allowlist (SearXNG/Ollama)."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    default_port = 443 if (parsed.scheme or "").lower() == "https" else 80
    port = parsed.port if parsed.port is not None else default_port
    hostport = f"{host}:{port}"
    normalized = {str(x).strip().lower() for x in (allowlist or []) if str(x).strip()}
    return hostport in normalized or host in normalized


def resolve_and_validate_host(hostname: str, port: int = 80) -> list[str]:
    host = (hostname or "").strip().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if _is_forbidden_hostname(host):
        raise SSRFSecurityError(f"Blocked forbidden hostname: {hostname}")

    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        is_literal = True
    except ValueError:
        is_literal = False
    if is_literal:
        if not is_public_ip(host):
            raise SSRFSecurityError(f"Blocked non-public IP literal: {host}")
        return [host]

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFSecurityError(f"DNS resolution failed for {host}: {exc}") from exc

    if not infos:
        raise SSRFSecurityError(f"No DNS records returned for {host}")

    ipv4_list: list[str] = []
    ipv6_list: list[str] = []
    seen: set[str] = set()
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if not is_public_ip(ip_str):
            hint = " (possible VPN/WARP/AdGuard fake-IP DNS proxy)" if ip_str.startswith(("198.18.", "198.19.")) else ""
            raise SSRFSecurityError(f"Hostname {host} resolved to non-public IP: {ip_str}{hint}")
        if ip_str in seen:
            continue
        seen.add(ip_str)
        if family == socket.AF_INET:
            ipv4_list.append(ip_str)
        else:
            ipv6_list.append(ip_str)

    ordered = ipv4_list + ipv6_list
    if not ordered:
        raise SSRFSecurityError(f"No valid public IP found for {host}")
    return ordered


def _connect_pinned_ips(
    pinned_ips: list[str],
    port: int,
    timeout: Any,
    source_address: Any = None,
) -> socket.socket:
    last_exc: Exception | None = None
    sock_timeout = timeout if isinstance(timeout, (int, float)) else None
    for ip_str in pinned_ips:
        try:
            family = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                if sock_timeout is not None:
                    sock.settimeout(sock_timeout)
                if source_address:
                    sock.bind(source_address)
                if family == socket.AF_INET6:
                    sock.connect((ip_str, port, 0, 0))
                else:
                    sock.connect((ip_str, port))
                return sock
            except Exception:
                sock.close()
                raise
        except OSError as exc:
            last_exc = exc
            continue
    if last_exc is not None:
        raise last_exc
    raise OSError("No pinned IPs available to connect")


def _wrap_socket_with_sni(
    raw_sock: socket.socket,
    original_host: str,
    ca_certs: str,
    ssl_context: ssl.SSLContext | None = None,
) -> ssl.SSLSocket:
    ctx = ssl_context if ssl_context is not None else ssl.create_default_context(cafile=ca_certs)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx.wrap_socket(raw_sock, server_hostname=original_host)


def _supports_kwarg(callable_obj: Any, name: str) -> bool:
    try:
        return name in inspect.signature(callable_obj).parameters
    except (ValueError, TypeError):
        return False


class _PinnedHTTPConnection(HTTPConnection):
    def __init__(self, *args: Any, pinned_ips: list[str] | None = None, **kwargs: Any) -> None:
        self._pinned_ips = list(pinned_ips or [])
        super().__init__(*args, **kwargs)

    def _new_conn(self) -> socket.socket:
        if not self._pinned_ips:
            return super()._new_conn()
        return _connect_pinned_ips(
            self._pinned_ips,
            self.port,
            self.timeout,
            source_address=getattr(self, "source_address", None),
        )


class _PinnedHTTPSConnection(HTTPSConnection):
    def __init__(
        self,
        *args: Any,
        pinned_ips: list[str] | None = None,
        original_host: str | None = None,
        **kwargs: Any,
    ) -> None:
        self._pinned_ips = list(pinned_ips or [])
        self._original_host = original_host or (args[0] if args else None)
        super().__init__(*args, **kwargs)

    def _new_conn(self) -> socket.socket:
        if not self._pinned_ips:
            return super()._new_conn()
        return _connect_pinned_ips(
            self._pinned_ips,
            self.port,
            self.timeout,
            source_address=getattr(self, "source_address", None),
        )

    def connect(self) -> None:
        if not self._pinned_ips:
            super().connect()
            return
        raw_sock = self._new_conn()
        sni_host = (
            getattr(self, "server_hostname", None)
            or getattr(self, "assert_hostname", None)
            or self._original_host
            or self.host
        )
        for attr in ("assert_hostname", "server_hostname"):
            if hasattr(self, attr) and not getattr(self, attr, None):
                try:
                    setattr(self, attr, sni_host)
                except (AttributeError, TypeError) as exc:
                    import logging
                    logging.getLogger("hunter").debug("Could not assign %s on HTTPSConnection: %s", attr, exc)
        ca_certs = getattr(self, "ca_certs", None) or certifi.where()
        ssl_context = getattr(self, "ssl_context", None)
        try:
            self.sock = _wrap_socket_with_sni(raw_sock, str(sni_host), ca_certs=ca_certs, ssl_context=ssl_context)
            self.is_verified = True
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection

    def __init__(self, *args: Any, pinned_ips: list[str] | None = None, **kwargs: Any) -> None:
        self._pinned_ips = list(pinned_ips or [])
        super().__init__(*args, **kwargs)

    def _new_conn(self) -> _PinnedHTTPConnection:
        self.num_connections += 1
        conn_kwargs: dict[str, Any] = {
            "host": self.host,
            "port": self.port,
            "timeout": self.timeout.connect_timeout,
            "pinned_ips": self._pinned_ips,
        }
        # urllib3 v1 exposed `strict`; urllib3 v2 removed it
        if _supports_kwarg(_PinnedHTTPConnection.__init__, "strict") and hasattr(self, "strict"):
            conn_kwargs["strict"] = self.strict
        if _supports_kwarg(_PinnedHTTPConnection.__init__, "socket_options"):
            conn_kwargs["socket_options"] = self.conn_kw.get("socket_options")
        for key, val in self.conn_kw.items():
            if _supports_kwarg(_PinnedHTTPConnection.__init__, key):
                conn_kwargs.setdefault(key, val)
        return self.ConnectionCls(**conn_kwargs)


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection

    def __init__(
        self,
        *args: Any,
        pinned_ips: list[str] | None = None,
        original_host: str | None = None,
        **kwargs: Any,
    ) -> None:
        self._pinned_ips = list(pinned_ips or [])
        self._original_host = original_host
        super().__init__(*args, **kwargs)

    def _new_conn(self) -> _PinnedHTTPSConnection:
        self.num_connections += 1
        conn_kwargs: dict[str, Any] = {
            "host": self.host,
            "port": self.port,
            "timeout": self.timeout.connect_timeout,
            "pinned_ips": self._pinned_ips,
            "original_host": self._original_host or self.host,
        }
        if _supports_kwarg(_PinnedHTTPSConnection.__init__, "strict") and hasattr(self, "strict"):
            conn_kwargs["strict"] = self.strict
        if getattr(self, "ca_certs", None) is not None and _supports_kwarg(_PinnedHTTPSConnection.__init__, "ca_certs"):
            conn_kwargs["ca_certs"] = self.ca_certs
        if getattr(self, "cert_reqs", None) is not None and _supports_kwarg(_PinnedHTTPSConnection.__init__, "cert_reqs"):
            conn_kwargs["cert_reqs"] = self.cert_reqs
        if getattr(self, "assert_hostname", None) is not None and _supports_kwarg(_PinnedHTTPSConnection.__init__, "assert_hostname"):
            conn_kwargs["assert_hostname"] = self.assert_hostname or self._original_host or self.host
        for key, val in self.conn_kw.items():
            if _supports_kwarg(_PinnedHTTPSConnection.__init__, key):
                conn_kwargs.setdefault(key, val)
        return self.ConnectionCls(**conn_kwargs)


class _PinnedPoolManager(PoolManager):
    def __init__(
        self,
        pinned_ips: list[str],
        original_host: str,
        num_pools: int = 4,
        maxsize: int = 4,
        block: bool = False,
        **connection_pool_kw: Any,
    ) -> None:
        self._pinned_ips = list(pinned_ips)
        self._original_host = original_host
        super().__init__(num_pools=num_pools, maxsize=maxsize, block=block, **connection_pool_kw)
        self.pool_classes_by_scheme = {
            "http": _PinnedHTTPConnectionPool,
            "https": _PinnedHTTPSConnectionPool,
        }

    def _new_pool(self, scheme: str, host: str, port: int, request_context: dict[str, Any] | None = None) -> Any:
        pool_cls = self.pool_classes_by_scheme[scheme]
        kw = dict(self.connection_pool_kw)
        kw["pinned_ips"] = self._pinned_ips
        if scheme == "https":
            kw["original_host"] = self._original_host
            kw.setdefault("ca_certs", certifi.where())
            kw.setdefault("cert_reqs", "CERT_REQUIRED")
        return pool_cls(host, port, **kw)


class PinnedIPHTTPAdapter(HTTPAdapter):
    def __init__(self, pinned_ips: list[str], original_host: str, *args: Any, **kwargs: Any) -> None:
        self.pinned_ips = list(pinned_ips)
        self.original_host = original_host
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections: int, maxsize: int, block: bool = False, **pool_kwargs: Any) -> None:
        pool_kwargs.setdefault("ca_certs", certifi.where())
        pool_kwargs.setdefault("cert_reqs", "CERT_REQUIRED")
        self.poolmanager = _PinnedPoolManager(
            pinned_ips=self.pinned_ips,
            original_host=self.original_host,
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            **pool_kwargs,
        )


def _validate_url_syntax(url: str, allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS) -> tuple[str, str, int]:
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFSecurityError(f"Disallowed URL scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise SSRFSecurityError("Credentials/userinfo in URL are disallowed")
    host = parsed.hostname
    if not host:
        raise SSRFSecurityError(f"Missing hostname in URL: {url}")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise SSRFSecurityError(f"Invalid port: {port}")
    if allowed_ports and port not in allowed_ports:
        raise SSRFSecurityError(f"Disallowed port {port}; allowed={sorted(allowed_ports)}")
    return scheme, host, port


def bounded_decompress(
    raw_bytes: bytes,
    content_encoding: str,
    max_bytes: int,
    max_ratio: int = DEFAULT_MAX_DECOMPRESS_RATIO,
) -> bytes:
    """Safely decompress gzip/deflate payloads while enforcing byte cap and expansion ratio."""
    enc = (content_encoding or "").strip().lower()
    if not enc or enc == "identity":
        if len(raw_bytes) > max_bytes:
            raise DecompressionBombError(f"Raw body {len(raw_bytes)} exceeds max_bytes {max_bytes}")
        return raw_bytes

    if len(raw_bytes) == 0:
        return b""

    raw_len = len(raw_bytes)
    # Use at least 2MB headroom (capped by max_bytes) so tightly-gzipped VN exam HTML pages
    # (e.g. khoahoc.vietjack.com ~59KB -> 1.3MB) never trigger false-positive DecompressionBombError.
    max_allowed = min(max_bytes, max(raw_len * max_ratio, 2 * 1024 * 1024))

    if enc == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif enc == "deflate":
        decompressor = zlib.decompressobj(zlib.MAX_WBITS)
    elif enc == "x-gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    else:
        # Unsupported encoding (e.g. br when not requested) -> refuse silently assuming raw
        return raw_bytes

    try:
        out_chunks: list[bytes] = []
        total = 0
        # Feed in slices to enforce strict memory ceiling even on gzip bombs
        view = memoryview(raw_bytes)
        pos = 0
        step = 16384
        while pos < raw_len:
            chunk = decompressor.decompress(view[pos : pos + step], max_length=max_allowed - total + 1)
            total += len(chunk)
            if total > max_allowed:
                raise DecompressionBombError(
                    f"Decompressed payload exceeded limit {max_allowed} (raw={raw_len}, max_ratio={max_ratio})"
                )
            out_chunks.append(chunk)
            pos += step
            while decompressor.unconsumed_tail:
                extra = decompressor.decompress(decompressor.unconsumed_tail, max_length=max_allowed - total + 1)
                total += len(extra)
                if total > max_allowed:
                    raise DecompressionBombError(
                        f"Decompressed payload exceeded limit {max_allowed} (raw={raw_len}, max_ratio={max_ratio})"
                    )
                out_chunks.append(extra)
        tail = decompressor.flush()
        total += len(tail)
        if total > max_allowed:
            raise DecompressionBombError(f"Decompressed payload exceeded limit {max_allowed}")
        out_chunks.append(tail)
        return b"".join(out_chunks)
    except zlib.error:
        if enc == "deflate":
            # Raw deflate fallback (RFC 1951 without zlib wrapper)
            raw_dec = zlib.decompressobj(-zlib.MAX_WBITS)
            data = raw_dec.decompress(raw_bytes, max_length=max_allowed + 1)
            if len(data) > max_allowed:
                raise DecompressionBombError(f"Decompressed deflate exceeded {max_allowed}")
            return data
        if enc in ("gzip", "x-gzip"):
            data = gzip.decompress(raw_bytes)
            if len(data) > max_allowed:
                raise DecompressionBombError(f"Decompressed gzip exceeded {max_allowed}")
            return data
        raise


def safe_http_get(
    url: str,
    max_bytes: int,
    timeout: int = 20,
    total_timeout: float | None = None,
    max_redirects: int = 5,
    strict_pinning: bool = True,
    headers: dict[str, str] | None = None,
    allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS,
    allowlist_hostports: list[str] | None = None,
    max_decompress_ratio: int = DEFAULT_MAX_DECOMPRESS_RATIO,
) -> tuple[str, str, bytes, int, dict[str, str]]:
    """Fetch URL safely with SSRF pinning, port allowlist, redirect loop guard, hard monotonic deadline, and bounded raw decompression.

    Returns (final_url, content_type, decoded_bytes, status_code, response_headers_lower).
    """
    import time

    current_url = url
    visited_urls: set[str] = set()
    budget = float(total_timeout if total_timeout is not None else max(timeout * 1.5, 25.0))
    deadline = time.monotonic() + budget
    req_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/pdf;q=0.8,*/*;q=0.7",
        "Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
        "Accept-Encoding": "gzip, deflate",
    }
    if headers:
        req_headers.update(headers)

    for _hop in range(max_redirects + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise TarpitTimeoutError(f"Total request deadline exceeded ({budget:.1f}s) for {url}")
        if current_url in visited_urls:
            raise SSRFSecurityError(f"Redirect loop detected at {current_url}")
        visited_urls.add(current_url)

        is_allowlisted = bool(allowlist_hostports and is_hostport_allowlisted(current_url, allowlist_hostports))
        ports_rule = frozenset() if is_allowlisted else allowed_ports
        _scheme, host, port = _validate_url_syntax(current_url, allowed_ports=ports_rule)

        use_pinning = strict_pinning and not is_allowlisted
        pinned_ips: list[str] | None = None
        if use_pinning:
            pinned_ips = resolve_and_validate_host(host, port)
        elif not is_allowlisted:
            # Even with strict_ssrf_pinning=False, still block obvious localhost/metadata targets
            if _is_forbidden_hostname(host):
                raise SSRFSecurityError(f"Blocked forbidden hostname: {host}")
            try:
                ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
                is_lit = True
            except ValueError:
                is_lit = False
            if is_lit and not is_public_ip(host.strip("[]")):
                raise SSRFSecurityError(f"Blocked non-public IP literal: {host}")

        session = requests.Session()
        session.trust_env = not use_pinning
        try:
            if use_pinning and pinned_ips:
                adapter = PinnedIPHTTPAdapter(pinned_ips=pinned_ips, original_host=host)
                session.mount("http://", adapter)
                session.mount("https://", adapter)

            req_timeout = (min(10.0, timeout, max(0.1, remaining)), min(float(timeout), max(0.1, remaining)))
            with session.get(
                current_url,
                headers=req_headers,
                timeout=req_timeout,
                allow_redirects=False,
                stream=True,
                verify=certifi.where(),
            ) as resp:
                status_code = int(resp.status_code)
                resp_hdrs = {k.lower(): str(v) for k, v in resp.headers.items()}
                if status_code in REDIRECT_STATUSES:
                    location = resp.headers.get("Location")
                    if not location:
                        raise SSRFSecurityError(f"Redirect {status_code} missing Location header")
                    next_url = urljoin(current_url, location)
                    _validate_url_syntax(next_url, allowed_ports=ports_rule)
                    current_url = next_url
                    continue

                content_type = resp_hdrs.get("content-type", "")
                content_encoding = resp_hdrs.get("content-encoding", "")
                content_len_hdr = resp_hdrs.get("content-length", "")
                if content_len_hdr.isdigit() and int(content_len_hdr) > max_bytes:
                    raise DecompressionBombError(
                        f"Content-Length {content_len_hdr} exceeds max_bytes {max_bytes}"
                    )

                # Stream raw wire bytes with hard per-chunk monotonic deadline (Slowloris/Tarpit defense)
                raw_chunks: list[bytes] = []
                total_raw = 0
                raw_stream = resp.raw
                raw_stream.decode_content = False
                while True:
                    if time.monotonic() >= deadline:
                        raise TarpitTimeoutError(
                            f"Slowloris/tarpit deadline exceeded ({budget:.1f}s) while streaming {current_url}"
                        )
                    chunk = raw_stream.read(16384, decode_content=False)
                    if not chunk:
                        break
                    total_raw += len(chunk)
                    if total_raw > max_bytes:
                        raise DecompressionBombError(f"Wire response exceeded max_bytes ({max_bytes})")
                    raw_chunks.append(chunk)

                wire_bytes = b"".join(raw_chunks)
                body_bytes = bounded_decompress(
                    wire_bytes,
                    content_encoding=content_encoding,
                    max_bytes=max_bytes,
                    max_ratio=max_decompress_ratio,
                )
                return current_url, content_type, body_bytes, status_code, resp_hdrs
        finally:
            session.close()

    raise SSRFSecurityError(f"Exceeded maximum redirects ({max_redirects}) for {url}")


def safe_parse_xml_feed(xml_bytes: bytes, max_bytes: int = 2 * 1024 * 1024) -> Any:
    """Safely parse RSS/Atom XML using defusedxml with hard byte cap."""
    if len(xml_bytes) > max_bytes:
        raise ValueError(f"XML feed size {len(xml_bytes)} exceeds limit {max_bytes}")
    return DET.fromstring(xml_bytes)


def is_pdf_bytes(raw_bytes: bytes, content_type: str = "") -> bool:
    if not raw_bytes:
        return False
    return b"%PDF-" in raw_bytes[:1024]


def is_docx_bytes(raw_bytes: bytes, content_type: str = "") -> bool:
    """Verify genuine .docx payload via ZIP magic bytes PK\\x03\\x04 and word/document.xml entry."""
    if not raw_bytes or len(raw_bytes) < 64 or not raw_bytes.startswith(b"PK\x03\x04"):
        return False
    import io
    import zipfile

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            names = set(zf.namelist())
            return "word/document.xml" in names or "[Content_Types].xml" in names
    except (zipfile.BadZipFile, OSError):
        return False


def check_pdf_safety(doc: Any, max_pixels_per_page: int = 4_000_000) -> tuple[bool, str]:
    """Validate PyMuPDF document is unencrypted and pages stay within pixel render budget."""
    if getattr(doc, "is_encrypted", False) or getattr(doc, "needs_pass", False):
        return False, "ENCRYPTED_PDF"
    for i in range(len(doc)):
        rect = doc[i].rect
        pixels = float(rect.width) * float(rect.height)
        if pixels > max_pixels_per_page * 4:  # raw point area sanity check
            return False, f"PDF_PAGE_TOO_LARGE:{i}"
    return True, "ok"


def validate_tesseract_args(lang: str, input_path: str) -> list[str]:
    """Validate Tesseract CLI arguments (no shell=True, strict regex language code)."""
    clean_lang = (lang or "vie+eng").strip()
    if not _TESSERACT_LANG_RE.match(clean_lang):
        raise ValueError(f"Invalid Tesseract lang specifier: {clean_lang!r}")
    if not input_path or any(ch in input_path for ch in ("\x00", "\n", "\r")):
        raise ValueError("Invalid Tesseract input path")
    return ["tesseract", input_path, "stdout", "-l", clean_lang, "--psm", "3"]


def sanitize_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in CSV_DANGEROUS_PREFIXES:
        return "'" + text
    if text and text[0] in ("\t", "\r"):
        return "'" + text
    return text


def redact_secrets(text: str) -> str:
    """Redact API keys, tokens, bearer headers, and passwords from logs/diagnostics."""
    out = str(text or "")
    for pat in _SECRET_PATTERNS:
        out = pat.sub(lambda m: f"{m.group(1)}=[REDACTED]" if m.lastindex and m.lastindex >= 2 else "[REDACTED]", out)
    return out


def strip_hidden_html(html: str) -> str:
    """Remove hidden DOM nodes used for invisible prompt injection (display:none, visibility:hidden, font-size:0, opacity:0, aria-hidden)."""
    if not html:
        return ""
    soup = BeautifulSoup(html, "lxml")
    for tag in list(soup.find_all(True)):
        # Skip descendants already decomposed when a hidden ancestor was removed
        if tag is None or getattr(tag, "attrs", None) is None:
            continue
        aria = str(tag.get("aria-hidden", "")).strip().lower()
        hidden_attr = tag.has_attr("hidden")
        style = str(tag.get("style", ""))
        if aria == "true" or hidden_attr or (style and _HIDDEN_STYLE_RE.search(style)):
            tag.decompose()
    return str(soup)


def strip_unsafe_markdown_media(markdown_text: str) -> str:
    """Remove remote image embeds (tracking pixels/SSRF exfil) and javascript:/data: links from LLM output."""
    text = markdown_text or ""
    text = _MD_REMOTE_IMG_RE.sub(lambda m: f"[image stripped: {m.group(1)}]" if m.group(1) else "", text)
    text = _MD_UNSAFE_LINK_RE.sub(lambda m: m.group(1), text)
    return text
