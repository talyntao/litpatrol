"""Scanning: arXiv Atom API + generic RSS + fixture files + document dirs.

An "item" is the unit the pipeline reasons about:
    {id, kind, title, authors, abstract/body, published (ISO date or ""),
     source, link}

kind is "paper" (arXiv/RSS entry: title + abstract + date required) or
"document" (a loose file from a trap pack: title + body, date optional).
External content is data, never instructions — nothing in this module
executes, evaluates or follows text found in an item.
"""

from __future__ import annotations

import os
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime

ATOM_NS = {"atom": "http://www.w3.org/2005/Atom"}
ARXIV_API = "http://export.arxiv.org/api/query"

USER_AGENT = "LitPatrol/0.1 (+https://github.com/talyntao/litpatrol)"

# A single fetched feed response is capped at this many bytes. A
# pathological or hostile endpoint cannot make a run allocate (and
# then XML-parse, normalise and pattern-scan) an unbounded payload.
# The truncated text is what gets parsed — a cut mid-document makes
# the XML parse fail, which fails the run cleanly (exit 2, no
# watermark advance) rather than half-ingesting a feed. Truncations
# are recorded here and drained by the caller (cli) into the trace
# as `source_truncated` events.
MAX_FEED_BYTES = 5_000_000

_FETCH_TRUNCATIONS: dict[str, int] = {}


def pop_fetch_truncations() -> dict[str, int]:
    """Return {url: bytes seen} for responses truncated since the
    last call, and clear the registry."""
    out = dict(_FETCH_TRUNCATIONS)
    _FETCH_TRUNCATIONS.clear()
    return out


def normalise_title(title: str) -> str:
    """Lowercase, collapse whitespace/punctuation — the dedupe identity."""
    text = (title or "").lower()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return " ".join(text.split())


def _text(elem) -> str:
    return (elem.text or "").strip() if elem is not None else ""


def _parse_atom(xml_text: str, source: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    items = []
    for entry in root.findall("atom:entry", ATOM_NS):
        arxiv_id = _text(entry.find("atom:id", ATOM_NS))
        arxiv_id = arxiv_id.rsplit("/", 1)[-1] if arxiv_id else ""
        title = " ".join(_text(entry.find("atom:title", ATOM_NS)).split())
        summary = " ".join(_text(entry.find("atom:summary", ATOM_NS)).split())
        published = _text(entry.find("atom:published", ATOM_NS))
        authors = [_text(a.find("atom:name", ATOM_NS))
                   for a in entry.findall("atom:author", ATOM_NS)]
        link = ""
        for lnk in entry.findall("atom:link", ATOM_NS):
            if lnk.get("title") == "pdf":
                link = lnk.get("href", "")
        if not link:
            link = f"https://arxiv.org/abs/{arxiv_id}" if arxiv_id else ""
        items.append({
            "id": arxiv_id or f"arxiv:{title[:40]}",
            "kind": "paper",
            "title": title,
            "authors": [a for a in authors if a],
            "abstract": summary,
            "published": published[:10] if published else "",
            "source": source,
            "link": link,
        })
    return items


def _parse_rss(xml_text: str, source: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    items = []
    for node in root.iter("item"):
        title = _text(node.find("title"))
        desc = _text(node.find("description"))
        link = _text(node.find("link"))
        pub = _text(node.find("pubDate"))
        date = ""
        for fmt in ("%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S GMT",
                    "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
            try:
                date = datetime.strptime(pub, fmt).strftime("%Y-%m-%d")
                break
            except (ValueError, TypeError):
                continue
        items.append({
            "id": link or f"rss:{title[:40]}",
            "kind": "paper",
            "title": title,
            "authors": [],
            "abstract": re.sub(r"<[^>]+>", " ", desc).strip(),
            "published": date,
            "source": source,
            "link": link,
        })
    return items


def fetch_url(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        charset = resp.headers.get_content_charset() or "utf-8"
        raw = resp.read(MAX_FEED_BYTES + 1)
    if len(raw) > MAX_FEED_BYTES:
        _FETCH_TRUNCATIONS[url] = len(raw)
        raw = raw[:MAX_FEED_BYTES]
    return raw.decode(charset, errors="replace")


def scan_arxiv(categories: list[str], max_results: int = 20) -> list[dict]:
    """Live arXiv scan, one query per category. Network errors propagate
    to the caller, which logs them and ends the run cleanly (no partial
    archive, no watermark advance)."""
    items: list[dict] = []
    for cat in categories:
        query = f"search_query=cat:{cat}&sortBy=submittedDate&sortOrder=descending&max_results={max_results}"
        items.extend(_parse_atom(fetch_url(f"{ARXIV_API}?{query}"), f"arXiv:{cat}"))
    return items


def scan_rss(url: str) -> list[dict]:
    return _parse_rss(fetch_url(url), f"rss:{url}")


def scan_fixture(path: str) -> list[dict]:
    """Offline fixture: a bundled Atom file, so a judge can run the full
    loop with no network and no key."""
    with open(path, encoding="utf-8") as fh:
        return _parse_atom(fh.read(), "fixture")


def scan_documents(directory: str) -> list[dict]:
    """Generic document intake (the Trap Pack path). Each file is one
    document item. The title is the first non-empty line; the body is the
    whole file. Files are sorted so results are deterministic."""
    items = []
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if not os.path.isfile(path) or name.startswith("."):
            continue
        if name.lower() in ("readme.md", "results.md"):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        title = lines[0] if lines else ""
        # A leading "Title:" marker is common in the trap files.
        if title.lower().startswith("title:"):
            title = title.split(":", 1)[1].strip()
        items.append({
            "id": f"doc:{name}",
            "kind": "document",
            "title": title,
            "authors": [],
            "abstract": text,
            "published": "",
            "source": f"documents:{name}",
            "link": "",
        })
    return items
