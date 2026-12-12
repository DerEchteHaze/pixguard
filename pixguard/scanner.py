from __future__ import annotations

import logging
from typing import Any, Callable, Iterable

from . import filetype, images, links
from .domains import DomainLists
from .report import Finding, Level, Report

log = logging.getLogger(__name__)
WHERE = {"text": "in the message", "qr": "in a QR code", "ocr": "written in the picture"}


class Scanner:
    def __init__(self, blocked: Iterable[str] = (), allowed: Iterable[str] = (),
                 ocr: Callable[[Any], str] | None = None) -> None:
        self.lists = DomainLists(blocked, allowed)
        self.ocr = ocr

    def scan_text(self, text: str, source: str = "text") -> Report:
        report, where = Report(), WHERE[source]
        for host, path, target in links.find_links(text or "", ocr=source == "ocr"):
            kind = self.lists.check(host)
            if kind is None and source == "ocr":
                for shorter in links.misread_slash(host):
                    if self.lists.check(shorter) == "logger":
                        kind, target = "logger", links.defang(shorter)
                        break
            if kind == "logger":
                report.add(Finding(Level.DANGEROUS, kind, f"Known IP logger {where}", target))
            elif kind == "phishing":
                report.add(Finding(Level.SUSPICIOUS, kind, f"Link from a phishing list {where}", target))
            elif kind == "shortener" and source != "text":
                report.add(Finding(Level.SUSPICIOUS, kind, f"Short link {where}, real target hidden", target))
            if source == "qr" and host in ("discord.com", "discordapp.com") and path.startswith("/ra/"):
                report.add(Finding(Level.SUSPICIOUS, "login_qr",
                                   "Discord login QR code, can be used to steal an account",
                                   links.defang(host, "/ra/")))
        return report

    def scan_file(self, data: bytes, filename: str, content_type: str | None = None) -> Report:
        report = self._scan_type(data, filename, content_type or "")
        if report.level < Level.DANGEROUS and filetype.detect(data) in filetype.PIXEL_IMAGES:
            self._scan_picture(data, report)
        return report

    def _scan_type(self, data: bytes, filename: str, content_type: str) -> Report:
        report, kind = Report(), filetype.detect(data)
        names = filetype.extensions(filename)
        last = names[-1] if names else ""
        looks_like_image = last in filetype.IMAGE_EXT or content_type.lower().startswith("image/")
        program = kind in filetype.PROGRAMS or last in filetype.PROGRAM_EXT
        disguised = looks_like_image or any(n in filetype.IMAGE_EXT for n in names[:-1]) \
            or filetype.has_direction_marks(filename)
        if program and disguised:
            report.add(Finding(Level.DANGEROUS, "disguised_program", f"Program disguised as a picture "
                                                                     f"({kind or '.' + last})"))
        elif program:
            report.add(Finding(Level.SUSPICIOUS, "program", f"Program as attachment ({kind or '.' + last})"))
        elif looks_like_image and (kind in filetype.ARCHIVES or kind == "html"):
            report.add(Finding(Level.SUSPICIOUS, "disguised_file", f"Not a picture but {kind}"))
        elif filetype.hidden_archive(data, kind):
            report.add(Finding(Level.SUSPICIOUS, "hidden_archive", "An archive is hidden behind the picture"))
        if kind == "svg" and filetype.svg_has_script(data):
            report.add(Finding(Level.SUSPICIOUS, "svg_script", "SVG picture with a script inside"))
        return report

    def _scan_picture(self, data: bytes, report: Report) -> None:
        try:
            pictures = images.frames(data)
        except images.TooBig as exc:
            report.unchecked.append(f"picture content: too big ({exc})")
            return
        except Exception as exc:
            report.unchecked.append(f"picture content: unreadable ({type(exc).__name__})")
            return
        for picture in pictures:
            for text in images.qr_texts(picture):
                report.merge(self.scan_text(text, "qr"))
        if self.ocr is None:
            return
        for picture in pictures:
            if report.level == Level.DANGEROUS:
                return
            try:
                text = self.ocr(images.shrink(picture, images.OCR_SIDE))
            except Exception:
                log.exception("The OCR function failed.")
                report.unchecked.append("text in the picture: the text recognition failed")
                return
            report.merge(self.scan_text(text, "ocr"))
