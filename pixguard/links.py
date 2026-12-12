from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote, urlsplit

INVISIBLE = dict.fromkeys([0x00AD, 0x034F, 0x061C, 0x180E, 0xFEFF, *range(0x200B, 0x2010), *range(0x202A, 0x202F),
                           *range(0x2060, 0x2070)])
DOTS = str.maketrans({"\u3002": ".", "\uff61": "."})
BRACKET_DOT = re.compile(r"\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?", re.I)
HXXP = re.compile(r"\bh(?:xx|tt|\*\*)ps?\s?(?:\[:\]|:)\s?[/\\]{2}", re.I)
URL = re.compile(r"https?://[^\s<>\"'\]|`]+", re.I)
BARE = re.compile(r"(?<![\w@.\-])(?:[a-z0-9\-]{1,63}\.){1,8}[a-z][a-z0-9\-]{1,62}(?![\w\-])", re.I)
OCR_GAP = re.compile(r"(?<=\w)\s\.(?=\w)")  # "grabify .link"
MAX_TEXT = 20_000


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text[:MAX_TEXT]).translate(INVISIBLE).translate(DOTS)
    text = BRACKET_DOT.sub(".", text)
    return HXXP.sub(lambda m: "https://" if "ps" in m[0].lower() else "http://", text)


def defang(host: str, path: str = "") -> str:
    host = re.sub(r"[^\w.\-]", "", host)
    path = re.sub(r"[`\s]", "", path)
    return f"hxxps://{host.replace('.', '[.]')}{path[:40]}{'…' if len(path) > 40 else ''}"


def misread_slash(host: str) -> list[str]:
    name, _, ending = host.rpartition(".")
    return [f"{name}.{ending[:i]}" for i, char in enumerate(ending) if i >= 2 and char in "li1"]


def _host(url: str) -> tuple[str, str] | None:
    try:
        parts = urlsplit(url.replace("\\", "/"))
        host = unquote(parts.hostname or "").strip(".").lower()
    except ValueError:
        return None
    return (host, parts.path) if "." in host else None


def find_links(text: str, *, ocr: bool = False) -> list[tuple[str, str, str]]:
    text = normalise(text)
    if ocr:
        text = OCR_GAP.sub(".", text)
    found: dict[tuple[str, str], None] = {}

    def take(url: str, depth: int = 0) -> None:
        result = _host(url)
        if result:
            found.setdefault(result)
        if depth < 3:  # /redirect?to=https%3A%2F%2F...
            rest = unquote(url[8:])
            for inner in URL.findall(rest):
                take(inner, depth + 1)

    for url in URL.findall(text):
        take(url)
    for match in BARE.finditer(URL.sub(" ", text)):
        if match[0].rsplit(".", 1)[-1].istitle():  # "my foot.Wiki says"
            continue
        found.setdefault((match[0].strip(".").lower(), ""))
    return [(host, path, defang(host, path)) for host, path in found]
