"""Optional existence check — verification layer 1 (opt-in, OFF by
default).

Enabled only when the environment variable
``LITPATROL_VERIFY_EXISTENCE=1`` is set. With it unset, the pipeline
never imports a network call from this module's code path: the
check is not consulted at all, and behaviour is exactly the
rules-only pipeline.

Scope, stated plainly: this is layer 1 of verification and ONLY
layer 1. It asks a public registry (arXiv, Crossref) whether the
identifier an archive candidate carries actually resolves, and
whether the title registered there matches the title the item
claims. A verified result proves the paper EXISTS under that
identifier with roughly that title. It proves nothing about
whether the paper's contents are true, its data sound, or its
claims honest — layers 2–4 (internal consistency, corroboration,
expert replication) stay open, and SAFETY.md says so.

Like the model advisor, the check can never take the pipeline
down: a network error, a timeout, an unexpected HTTP status or an
unparseable response is "unavailable", and the archive proceeds on
the rule verdict with the gap recorded in the item's provenance
and the trace. What the check CAN do is stop an archive: an
identifier that does not resolve, one that resolves to a clearly
different title, or an archive candidate carrying no resolvable
identifier at all is routed to the human queue instead.

Identifiers are attacker-controlled text (they arrive inside the
items being judged), so they are validated strictly BEFORE any
request is built, and a DOI is URL-path-encoded with
``urllib.parse.quote(..., safe='')`` when the Crossref URL is
built — an identifier never reaches a URL raw.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from .scan import _parse_atom, normalise_title

ENV_VAR = "LITPATROL_VERIFY_EXISTENCE"

ARXIV_API = "https://export.arxiv.org/api/query"
CROSSREF_API = "https://api.crossref.org/works"

TIMEOUT_SECONDS = 5
MAX_RESPONSE_BYTES = 1_000_000

# The registry title must be at least this similar (SequenceMatcher
# ratio over normalised titles) to the item's claimed title.
TITLE_SIMILARITY_MIN = 0.8

# Browser-like UA with a project identifier and no invented contact
# address (Crossref etiquette asks for an identifying UA; a mailto
# is optional and we do not fabricate one).
USER_AGENT = ("Mozilla/5.0 (compatible; LitPatrol/0.1; "
              "+https://github.com/talyntao/litpatrol)")

# New-style arXiv IDs: YYMM.NNNNN, optional version suffix.
ARXIV_ID_RE = re.compile(r"^\d{4}\.\d{4,5}(v\d+)?$")
# Old-style arXiv IDs: archive[.XX]/NNNNNNN, optional version.
ARXIV_OLD_ID_RE = re.compile(r"^[a-z][a-z0-9-]*(\.[A-Z]{2})?/\d{7}(v\d+)?$")
# DOIs: 10.<registrant>/<suffix>. The suffix is further screened in
# _valid_doi: no query/fragment characters and no dot-segments, so
# a crafted "identifier" cannot smuggle URL structure even before
# encoding.
DOI_RE = re.compile(r"^10\.\d{4,9}/\S+$")


def enabled() -> bool:
    """The check runs only when LITPATROL_VERIFY_EXISTENCE=1."""
    return os.environ.get(ENV_VAR, "").strip() == "1"


def default_fetcher(url: str, timeout: float) -> tuple[int, str]:
    """GET ``url`` and return (HTTP status, body text).

    HTTP error statuses are RETURNED (a 404 is a meaningful answer
    from a registry), while transport failures — DNS, timeout,
    connection reset — raise, so the caller can classify them as
    "unavailable" rather than "not found". The body is capped at
    MAX_RESPONSE_BYTES."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            return resp.status, raw[:MAX_RESPONSE_BYTES].decode(
                "utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_RESPONSE_BYTES + 1)
            body = raw[:MAX_RESPONSE_BYTES].decode("utf-8",
                                                   errors="replace")
        except Exception:
            body = ""
        return exc.code, body


def _valid_arxiv_id(candidate: str) -> bool:
    return bool(ARXIV_ID_RE.match(candidate)
                or ARXIV_OLD_ID_RE.match(candidate))


def _valid_doi(candidate: str) -> bool:
    if not DOI_RE.match(candidate):
        return False
    if "?" in candidate or "#" in candidate:
        return False
    # No dot-segments anywhere in the path: ".." must never be
    # given the chance to mean path traversal, encoded or not.
    if any(seg in (".", "..") for seg in candidate.split("/")):
        return False
    return True


def extract_arxiv_id(item: dict) -> str | None:
    """The item's arXiv ID, strictly validated, or None.

    Sources, in order: the item id itself (the arXiv scan stores
    the bare ID there), the tail of the id when it is a URL, and
    the abs-page ID inside the item link."""
    candidates: list[str] = []
    raw_id = str(item.get("id") or "")
    if raw_id:
        candidates.append(raw_id)
        candidates.append(raw_id.rsplit("/", 1)[-1])
    link = str(item.get("link") or "")
    match = re.search(r"arxiv\.org/abs/([^\s?#]+)", link)
    if match:
        candidates.append(match.group(1))
    for candidate in candidates:
        candidate = candidate.strip().rstrip(").,;")
        if _valid_arxiv_id(candidate):
            return candidate
    return None


def extract_doi(item: dict) -> str | None:
    """The item's DOI, strictly validated, or None.

    Sources: an explicit ``doi`` metadata field, a doi.org link,
    and the item id when a source uses the DOI as its identity.
    A "doi:" prefix is stripped. Anything failing validation is
    not a resolvable identifier."""
    candidates: list[str] = []
    if item.get("doi"):
        candidates.append(str(item["doi"]))
    link = str(item.get("link") or "")
    match = re.search(r"doi\.org/(\S+)", link)
    if match:
        candidates.append(match.group(1))
    if item.get("id"):
        candidates.append(str(item["id"]))
    for candidate in candidates:
        candidate = candidate.strip().rstrip(").,;")
        if candidate.lower().startswith("doi:"):
            candidate = candidate[4:].strip()
        if _valid_doi(candidate):
            return candidate
    return None


def title_similarity(claimed: str, registered: str) -> float:
    """Normalised-title similarity in [0, 1] (the same normaliser
    the dedupe layer uses, so "matching title" means one thing
    across the pipeline)."""
    a, b = normalise_title(claimed), normalise_title(registered)
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def _strip_version(arxiv_id: str) -> str:
    return re.sub(r"v\d+$", "", arxiv_id)


def _title_verdict(registry: str, identifier: str,
                   registered_title: str, item: dict) -> dict:
    similarity = title_similarity(item.get("title") or "",
                                  registered_title)
    if similarity >= TITLE_SIMILARITY_MIN:
        return {"status": "verified", "registry": registry,
                "identifier": identifier,
                "detail": (f"{identifier} resolves in {registry} to "
                           f"{registered_title!r} (title similarity "
                           f"{similarity:.2f})")}
    return {"status": "title-mismatch", "registry": registry,
            "identifier": identifier,
            "detail": (f"{identifier} resolves in {registry} to "
                       f"{registered_title!r}, which does not match "
                       f"the claimed title (similarity "
                       f"{similarity:.2f} < {TITLE_SIMILARITY_MIN})")}


def _unavailable(registry: str, identifier: str, why: str) -> dict:
    return {"status": "unavailable", "registry": registry,
            "identifier": identifier,
            "detail": f"existence check unavailable: {why}"}


def _check_arxiv(fetcher, arxiv_id: str, item: dict) -> dict:
    url = (f"{ARXIV_API}?id_list="
           f"{urllib.parse.quote(arxiv_id, safe='')}")
    try:
        status, body = fetcher(url, TIMEOUT_SECONDS)
    except Exception as exc:  # transport failure: never block
        return _unavailable("arxiv", arxiv_id,
                            f"arXiv lookup failed "
                            f"({type(exc).__name__})")
    if status != 200:
        return _unavailable("arxiv", arxiv_id,
                            f"arXiv lookup returned HTTP {status}")
    try:
        entries = _parse_atom(body, "existence:arxiv")
    except ET.ParseError:
        return _unavailable("arxiv", arxiv_id,
                            "arXiv response was not parseable Atom")
    wanted = _strip_version(arxiv_id)
    for entry in entries:
        if _strip_version(entry.get("id") or "") != wanted:
            continue
        title = (entry.get("title") or "").strip()
        # The arXiv API answers a malformed/unknown id with an
        # "Error" entry carrying the requested id; that is not a
        # resolution.
        if not title or title.lower() == "error":
            continue
        return _title_verdict("arxiv", arxiv_id, title, item)
    return {"status": "not-found", "registry": "arxiv",
            "identifier": arxiv_id,
            "detail": f"arXiv returned no entry for {arxiv_id}"}


def _check_crossref(fetcher, doi: str, item: dict) -> dict:
    url = f"{CROSSREF_API}/{urllib.parse.quote(doi, safe='')}"
    try:
        status, body = fetcher(url, TIMEOUT_SECONDS)
    except Exception as exc:  # transport failure: never block
        return _unavailable("crossref", doi,
                            f"Crossref lookup failed "
                            f"({type(exc).__name__})")
    if status == 404:
        return {"status": "not-found", "registry": "crossref",
                "identifier": doi,
                "detail": f"Crossref has no work registered as {doi}"}
    if status != 200:
        return _unavailable("crossref", doi,
                            f"Crossref lookup returned HTTP {status}")
    try:
        titles = json.loads(body)["message"]["title"]
        registered_title = (titles[0] or "").strip()
        if not registered_title:
            raise ValueError("empty title list")
    except (ValueError, KeyError, IndexError, TypeError):
        return _unavailable("crossref", doi,
                            "Crossref response carried no usable title")
    return _title_verdict("crossref", doi, registered_title, item)


def check_existence(item: dict, fetcher=None, cache: dict | None = None) -> dict:
    """Layer-1 existence verdict for one archive candidate.

    Returns {"status", "registry", "identifier", "detail"} with
    status one of: "verified", "not-found", "title-mismatch",
    "unverifiable" (no identifier passed validation), "unavailable"
    (the registry could not be asked — the caller must NOT block
    on this). ``fetcher(url, timeout) -> (status, body)`` is
    injectable for tests; ``cache`` is a per-run dict keyed by
    (registry, identifier)."""
    fetcher = fetcher or default_fetcher
    arxiv_id = extract_arxiv_id(item)
    if arxiv_id is not None:
        key = ("arxiv", arxiv_id)
        if cache is not None and key in cache:
            return cache[key]
        result = _check_arxiv(fetcher, arxiv_id, item)
    else:
        doi = extract_doi(item)
        if doi is None:
            return {"status": "unverifiable", "registry": None,
                    "identifier": None,
                    "detail": "no arXiv ID or DOI on the item "
                              "passed validation"}
        key = ("crossref", doi)
        if cache is not None and key in cache:
            return cache[key]
        result = _check_crossref(fetcher, doi, item)
    if cache is not None:
        cache[key] = result
    return result
