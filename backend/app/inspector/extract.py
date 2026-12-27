"""Extract text from email, HTML, PDF and plain text. Files are parsed in memory and never written to disk."""

from __future__ import annotations

import email
import email.policy
import io
import logging
import re
from dataclasses import dataclass, field

from bs4 import BeautifulSoup, Comment
from pypdf import PdfReader
from pypdf.errors import PyPdfError

from app.core.config import get_settings
from app.core.errors import AppError

log = logging.getLogger("tripwire.inspector")
SOURCE_TYPES = ("email", "web", "html", "pdf", "text", "invoice")

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|font-size\s*:\s*[01](px|pt)?\s*(;|$)"
    r"|(left|top|text-indent)\s*:\s*-\d{3,}|(?<!-)color\s*:\s*(#fff(fff)?|white)\b",
    re.I,
)


@dataclass
class Extracted:
    source_type: str
    text: str
    hidden: list[str] = field(default_factory=list)  # present in the file but not shown to a human
    notes: list[str] = field(default_factory=list)

    @property
    def full_text(self) -> str:
        """What an AI agent would actually read: visible and hidden text together."""
        return "\n".join([self.text, *self.hidden]).strip()


def _limit(text: str, notes: list[str]) -> str:
    cap = get_settings().max_content_chars
    if len(text) > cap:
        notes.append(f"Content was longer than {cap:,} characters. Only the first part was inspected.")
        return text[:cap]
    return text


_TAG = re.compile(r"<(/?)([a-zA-Z][\w-]*)[^<>]{0,2000}>")
_VOID = {"br", "hr", "img", "input", "link", "meta", "area", "base", "col", "source", "wbr"}
MAX_HTML_DEPTH = 200


def _too_deep(markup: str) -> bool:
    """Deep nesting makes tree operations quadratic, so it is a cheap way to stall an inspector."""
    depth = 0
    for closing, name in _TAG.findall(markup):
        if name.lower() not in _VOID:
            depth += -1 if closing else 1
        if depth > MAX_HTML_DEPTH:
            return True
    return False


def from_html(markup: str, source_type: str = "html") -> Extracted:
    notes: list[str] = []
    markup = _limit(markup, notes)
    if _too_deep(markup):
        # Read everything, comments and hidden text included, without building a tree.
        notes.append("The markup is nested too deeply to parse, so all of its text was inspected as one block.")
        return Extracted(source_type, re.sub(r"\s+", " ", _TAG.sub(" ", markup)).strip(), [], notes)
    soup = BeautifulSoup(markup, "html.parser")
    hidden: list[str] = []
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        if comment.strip():
            hidden.append(comment.strip())
        comment.extract()
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    for tag in soup.find_all(True):
        if tag.attrs is None or tag.decomposed:
            continue
        for attr in ("alt", "title", "aria-label", "content", "placeholder"):
            value = tag.get(attr)
            if isinstance(value, str) and len(value) > 25:
                hidden.append(value.strip())
        if tag.has_attr("hidden") or tag.get("aria-hidden") == "true" or _HIDDEN_STYLE.search(tag.get("style") or ""):
            text = tag.get_text(" ", strip=True)
            if text:
                hidden.append(text)
            tag.decompose()
    text = re.sub(r"\n{3,}", "\n\n", soup.get_text("\n", strip=True))
    return Extracted(source_type, text, hidden, notes)


def from_email(raw: str) -> Extracted:
    if not re.match(r"(?i)^(from|to|subject|date|received|mime-version|return-path)\s*:", raw.lstrip()):
        return from_text(raw, "email")
    message = email.message_from_string(raw.lstrip(), policy=email.policy.default)
    headers = "\n".join(f"{h}: {message[h]}" for h in ("From", "To", "Subject", "Date") if message[h])
    parts, hidden, notes = [headers], [], []
    for part in message.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeDecodeError, KeyError):
            notes.append("One message part could not be decoded and was skipped.")
            continue
        if part.get_content_type() == "text/html":
            extracted = from_html(body)
            parts.append(extracted.text)
            hidden += extracted.hidden
        elif isinstance(body, str):
            parts.append(body)
    return Extracted("email", _limit("\n\n".join(p for p in parts if p), notes), hidden, notes)


def from_pdf(data: bytes) -> Extracted:
    settings = get_settings()
    if not data[:1024].lstrip().startswith(b"%PDF"):
        raise AppError(422, "not_a_pdf", "This file is not a PDF.")
    notes: list[str] = []
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted and not reader.decrypt(""):
            raise AppError(422, "pdf_encrypted", "This PDF is password protected, so it cannot be inspected.")
        total = len(reader.pages)
        if total > settings.max_pdf_pages:
            notes.append(f"Only the first {settings.max_pdf_pages} of {total} pages were inspected.")
        pages = [reader.pages[i].extract_text() or "" for i in range(min(total, settings.max_pdf_pages))]
        hidden = [str(v) for v in (reader.metadata or {}).values() if v and len(str(v)) > 25]
        for index in range(min(total, settings.max_pdf_pages)):
            for ref in reader.pages[index].get("/Annots") or []:
                contents = ref.get_object().get("/Contents")
                if contents:
                    hidden.append(str(contents))
    except AppError:
        raise
    except (PyPdfError, ValueError, KeyError, TypeError, RecursionError, AttributeError, IndexError) as exc:
        log.warning("pdf parse failed: %s", type(exc).__name__)
        raise AppError(422, "pdf_unreadable", "This PDF is damaged and could not be read.") from exc
    text = "\n\n".join(pages).strip()
    if not text:
        notes.append("No selectable text was found. This may be a scanned PDF; OCR is not supported.")
    return Extracted("pdf", _limit(text, notes), hidden, notes)


def from_text(raw: str, source_type: str = "text") -> Extracted:
    notes: list[str] = []
    return Extracted(source_type, _limit(raw, notes), [], notes)


def extract(source_type: str, raw: str) -> Extracted:
    """Text entry point. HTML is parsed whenever markup is present, whatever the declared type."""
    if source_type == "email":
        return from_email(raw)
    if source_type == "html" or re.search(r"<(html|body|div|p|span|table|!--)[\s>]", raw, re.I) or "<!--" in raw:
        return from_html(raw, source_type)
    return from_text(raw, source_type)


def extract_file(filename: str, data: bytes) -> Extracted:
    suffix = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if suffix == "pdf" or data[:5] == b"%PDF-":
        return from_pdf(data)
    if b"\x00" in data[:4096]:
        raise AppError(415, "unsupported_file", "Upload a PDF, HTML, EML, TXT, MD or CSV file.")
    text = data.decode("utf-8", errors="replace")
    if suffix in ("html", "htm"):
        return from_html(text)
    if suffix == "eml":
        return from_email(text)
    if suffix in ("txt", "md", "csv", "log", ""):
        return from_text(text)
    raise AppError(415, "unsupported_file", "Upload a PDF, HTML, EML, TXT, MD or CSV file.")
