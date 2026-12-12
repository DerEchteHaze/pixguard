from __future__ import annotations

import io
import re
import zipfile

IMAGE_EXT = {"png", "jpg", "jpeg", "jfif", "gif", "webp", "bmp", "tif", "tiff", "heic", "heif", "avif", "svg", "ico"}
PROGRAM_EXT = {"exe", "scr", "com", "bat", "cmd", "pif", "msi", "msix", "ps1", "vbs", "vbe", "jse", "wsf", "hta", "jar",
               "lnk", "apk", "dll", "reg"}
PROGRAMS = {"windows program", "linux program", "mac program", "windows shortcut", "script"}
ARCHIVES = {"zip archive", "rar archive", "7z archive"}
PIXEL_IMAGES = {"png", "jpeg", "gif", "webp", "bmp", "tiff"}
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")


def detect(data: bytes) -> str:
    head = data[:16]
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head.startswith((b"II*\0", b"MM\0*")):
        return "tiff"
    if head.startswith(b"MZ") and len(data) >= 64:
        offset = int.from_bytes(data[60:64], "little")
        if data[offset:offset + 4] == b"PE\0\0":
            return "windows program"
    if head.startswith(b"\x7fELF"):
        return "linux program"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe"):
        return "mac program"
    if head.startswith(b"L\0\0\0\x01\x14\x02\0"):
        return "windows shortcut"
    if head.startswith(b"#!/"):
        return "script"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip archive"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar archive"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z archive"
    if head.startswith(b"BM") and int.from_bytes(data[2:6], "little") in (0, len(data)):
        return "bmp"
    start = data[:2048].decode("utf-8", "ignore").lstrip("\ufeff \t\r\n").lower()
    if start.startswith(("<!doctype html", "<html", "<script", "<body", "<head", "<iframe")):
        return "html"
    if start.startswith(("<?xml", "<svg", "<!--", "<!doctype svg")) and "<svg" in start:
        return "svg"
    return ""


def extensions(filename: str) -> list[str]:
    return [p.strip().lower() for p in BIDI.sub("", filename).split(".")[1:]]


def has_direction_marks(filename: str) -> bool:
    return bool(BIDI.search(filename))


def hidden_archive(data: bytes, kind: str) -> bool:
    if kind not in PIXEL_IMAGES:
        return False
    if b"Rar!\x1a\x07" in data or b"7z\xbc\xaf\x27\x1c" in data:
        return True
    if b"PK\x05\x06" not in data[-66_000:]:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return bool(archive.namelist())
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return False


def svg_has_script(data: bytes) -> bool:
    text = data[:2_000_000].decode("utf-8", "ignore").lower()
    return "<script" in text or "javascript:" in text or re.search(r"\son[a-z]{3,20}\s*=", text) is not None
