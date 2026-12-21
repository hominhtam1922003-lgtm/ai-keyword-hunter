"""Multi-provider URL discovery: DDGS, SearXNG (separate host:port allowlist), defusedxml RSS/Atom (<=2MB), Manual URLs."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urljoin

from src.config import MAX_FEED_BYTES
from src.security import is_hostport_allowlisted, safe_http_get, safe_parse_xml_feed
from src.text_utils import canonicalize_url, normalize_nfc


@dataclass(slots=True)
class DiscoveredItem:
    url: str
    title: str
    keyword: str
    source_type: str = "web"
    snippet: str = ""
    provider: str = ""


def expand_keyword_queries(keyword: str, mode: str = "Cả hai", enabled: bool = False) -> list[str]:
    base = normalize_nfc(keyword or "").strip()
    if not base:
        return []
    queries = [f"{base} filetype:pdf"] if mode == "PDF" else [base]
    if enabled:
        if mode == "PDF":
            queries.append(f'"{base}" tài liệu pdf')
            queries.append(f"{base} hướng dẫn filetype:pdf")
        else:
            queries.append(f"{base} hướng dẫn chi tiết")
            queries.append(f'"{base}" tài liệu')
    return queries[:3]


def _infer_source_type(url: str) -> str:
    clean = (url or "").lower().split("?", 1)[0].split("#", 1)[0]
    return "pdf" if clean.endswith(".pdf") else "web"


def _dedupe_items(items: list[DiscoveredItem], mode: str = "Cả hai") -> list[DiscoveredItem]:
    from urllib.parse import urlparse

    seen: set[str] = set()
    out: list[DiscoveredItem] = []
    for item in items:
        canon = canonicalize_url(item.url)
        if not canon or canon in seen or not canon.startswith(("http://", "https://")):
            continue
        parsed = urlparse(canon)
        # Drop broken/empty-host redirect URLs returned by search engines (e.g. https:///go/v1/...)
        if not parsed.hostname or "." not in parsed.hostname:
            continue
        st = _infer_source_type(canon)
        if mode == "PDF" and st != "pdf":
            continue
        if mode == "Web" and st == "pdf":
            continue
        seen.add(canon)
        out.append(
            DiscoveredItem(
                url=canon,
                title=normalize_nfc(item.title or "").strip()[:240],
                keyword=item.keyword,
                source_type=st,
                snippet=normalize_nfc(item.snippet or "").strip()[:400],
                provider=item.provider,
            )
        )
    return out


class BaseSearchProvider:
    name: str = "base"

    def search(
        self,
        keyword: str,
        *,
        max_results: int = 12,
        mode: str = "Cả hai",
        query_expansion: bool = False,
        strict_pinning: bool = True,
    ) -> list[DiscoveredItem]:
        raise NotImplementedError


class DDGSProvider(BaseSearchProvider):
    name = "DDGS"

    def _run_ddgs(self, query: str, max_results: int) -> list[dict[str, Any]]:
        try:
            from ddgs import DDGS  # type: ignore[import-not-found]
        except ImportError:
            from duckduckgo_search import DDGS  # type: ignore[import-not-found]
        with DDGS() as ddgs:
            return list(ddgs.text(query, region="vn-vi", max_results=max_results) or [])

    def search(
        self,
        keyword: str,
        *,
        max_results: int = 12,
        mode: str = "Cả hai",
        query_expansion: bool = False,
        strict_pinning: bool = True,
    ) -> list[DiscoveredItem]:
        queries = expand_keyword_queries(keyword, mode=mode, enabled=query_expansion)
        collected: list[DiscoveredItem] = []
        for q in queries:
            try:
                rows = self._run_ddgs(q, max_results=max_results)
            except Exception:
                rows = []
            if not rows and ('"' in q or "filetype:" in q):
                relaxed = q.replace('"', "").replace("filetype:pdf", "pdf").strip()
                try:
                    rows = self._run_ddgs(relaxed, max_results=max_results)
                except Exception:
                    rows = []
            for row in rows:
                href = str(row.get("href") or row.get("url") or "").strip()
                if href:
                    collected.append(
                        DiscoveredItem(
                            url=href,
                            title=str(row.get("title") or ""),
                            keyword=keyword,
                            snippet=str(row.get("body") or row.get("snippet") or ""),
                            provider=self.name,
                        )
                    )
            if len(collected) >= max_results and not query_expansion:
                break
        return _dedupe_items(collected, mode=mode)[: max(max_results, 1)]


class SearXNGProvider(BaseSearchProvider):
    name = "SearXNG"

    def __init__(self, base_url: str, allowlist_hostports: list[str] | None = None) -> None:
        self.base_url = (base_url or "").strip().rstrip("/")
        self.allowlist_hostports = list(allowlist_hostports or [])

    def search(
        self,
        keyword: str,
        *,
        max_results: int = 12,
        mode: str = "Cả hai",
        query_expansion: bool = False,
        strict_pinning: bool = True,
    ) -> list[DiscoveredItem]:
        if not self.base_url:
            raise ValueError("Chưa cấu hình URL máy chủ SearXNG")
        allow_local = bool(self.allowlist_hostports and is_hostport_allowlisted(self.base_url, self.allowlist_hostports))
        queries = expand_keyword_queries(keyword, mode=mode, enabled=query_expansion)
        collected: list[DiscoveredItem] = []

        for q in queries:
            params = urlencode({"q": q, "format": "json", "language": "vi"})
            endpoint = f"{self.base_url}/search?{params}"
            _fu, _ct, raw_bytes, status, _hdrs = safe_http_get(
                endpoint,
                max_bytes=MAX_FEED_BYTES,
                timeout=15,
                max_redirects=2,
                strict_pinning=strict_pinning,
                allowlist_hostports=self.allowlist_hostports if allow_local else None,
            )
            if status >= 400:
                continue
            payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            for row in payload.get("results", []) or []:
                href = str(row.get("url") or "").strip()
                if href:
                    collected.append(
                        DiscoveredItem(
                            url=href,
                            title=str(row.get("title") or ""),
                            keyword=keyword,
                            snippet=str(row.get("content") or ""),
                            provider=self.name,
                        )
                    )
        return _dedupe_items(collected, mode=mode)[: max(max_results, 1)]


def parse_rss_or_atom(xml_bytes: bytes, keyword: str, base_url: str = "") -> list[DiscoveredItem]:
    """Safely parse RSS 2.0 / Atom XML feed bytes using defusedxml (<= 2MB)."""
    root = safe_parse_xml_feed(xml_bytes, max_bytes=MAX_FEED_BYTES)
    items: list[DiscoveredItem] = []

    def _strip_ns(tag: str) -> str:
        return tag.split("}", 1)[-1].lower()

    for elem in root.iter():
        if _strip_ns(elem.tag) not in ("item", "entry"):
            continue
        link = title = desc = ""
        for child in elem:
            ctag = _strip_ns(child.tag)
            if ctag == "link":
                link = (child.attrib.get("href") or child.text or "").strip()
            elif ctag == "title":
                title = (child.text or "").strip()
            elif ctag in ("description", "summary", "content"):
                desc = (child.text or "").strip()
        if link:
            if base_url and not link.startswith(("http://", "https://")):
                link = urljoin(base_url, link)
            items.append(DiscoveredItem(url=link, title=title, keyword=keyword or title[:60] or "rss", snippet=desc, provider="RSS"))
    return _dedupe_items(items, mode="Cả hai")


class RSSAndManualProvider(BaseSearchProvider):
    name = "RSS/Manual"

    def __init__(self, urls: list[str] | None = None, rss_feeds: list[str] | None = None) -> None:
        self.urls = [u.strip() for u in (urls or []) if u.strip()]
        self.rss_feeds = [f.strip() for f in (rss_feeds or []) if f.strip()]

    def search(
        self,
        keyword: str,
        *,
        max_results: int = 50,
        mode: str = "Cả hai",
        query_expansion: bool = False,
        strict_pinning: bool = True,
    ) -> list[DiscoveredItem]:
        collected: list[DiscoveredItem] = [
            DiscoveredItem(url=u, title="", keyword=keyword or "manual", provider="Manual")
            for u in self.urls
        ]
        for feed_url in self.rss_feeds:
            try:
                final_url, _ct, raw_bytes, status, _hdrs = safe_http_get(
                    feed_url,
                    max_bytes=MAX_FEED_BYTES,
                    timeout=15,
                    max_redirects=3,
                    strict_pinning=strict_pinning,
                )
                if status < 400:
                    collected.extend(parse_rss_or_atom(raw_bytes, keyword or "rss", base_url=final_url))
            except Exception:
                continue
        return _dedupe_items(collected, mode=mode)[: max(max_results, 1)]


def build_provider(
    provider_name: str,
    searxng_url: str = "",
    searxng_allowlist: list[str] | None = None,
) -> BaseSearchProvider:
    if (provider_name or "").strip().lower() == "searxng":
        return SearXNGProvider(searxng_url, allowlist_hostports=searxng_allowlist)
    return DDGSProvider()
