"""Turn attacker-controlled text into several comparable views.

Each view undoes one family of obfuscation. The detector runs over all of them, and a finding
records which view matched so that an analyst can see how the instruction was hidden.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from urllib.parse import unquote

_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad\u180e]|[\U000e0000-\U000e007f]")
_HOMOGLYPHS = str.maketrans(
    "аеорсухівјѕԁɡһӏАВЕКМНОРСТХІЅαεορυικνΑΒΕΗΙΚΜΝΟΡΤΧ",
    "aeopcyxibjsdghlABEKMHOPCTXISaeopuiknABEHIKMNOPTX",
)
_LEET = str.maketrans("013457@$", "oieastas")
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_]){4,}[A-Za-z]\b")
_WS = re.compile(r"[ \t\r\f\v]+")


def strip_invisible(text: str) -> str:
    return _INVISIBLE.sub("", text)


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", strip_invisible(text)).translate(_HOMOGLYPHS)
    text = _WS.sub(" ", text)
    return re.sub(r"\n(?=\S)", " ", text)  # join wrapped lines so patterns can span them


def _despace(text: str) -> str:
    """'i g n o r e   a l l' becomes 'ignore all': wide gaps mark word boundaries."""
    if not _SPACED.search(text):
        return ""
    words = re.split(r"\s{2,}|\n", text)
    return " ".join(_SPACED.sub(lambda m: re.sub(r"[ .\-_]", "", m.group()), w) for w in words)


def _decode_base64(text: str) -> str:
    out = []
    for token in _B64.findall(text)[:20]:
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if raw.isprintable() or "\n" in raw:
            out.append(raw)
    return "\n".join(out)


def views(text: str) -> dict[str, str]:
    base = normalise(text)
    result = {"visible": base}
    candidates = {
        "despaced": normalise(_despace(unicodedata.normalize("NFKC", strip_invisible(text)))),
        "base64": normalise(_decode_base64(strip_invisible(text))),
        "url-decoded": unquote(base) if "%" in base else "",
        "leetspeak": base.translate(_LEET) if re.search(r"[a-z][013457@$][a-z]", base, re.I) else "",
        "rot13": codecs.decode(base, "rot13") if re.search(r"\b(vtaber|qvfertneq|cnlzrag)\b", base, re.I) else "",
    }
    result.update({name: value for name, value in candidates.items() if value and value != base})
    return result
