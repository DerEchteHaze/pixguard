import io
import unittest
import zipfile

import cv2
import numpy as np
from PIL import Image

from pixguard import Level, Scanner, images

PE = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0" + bytes(50)
LOGGER = "https://grabify.link/ABC123"


def save(image, kind="PNG", **kw):
    out = io.BytesIO()
    image.save(out, kind, **kw)
    return out.getvalue()


def qr(text=LOGGER, scale=6):
    code = cv2.resize(cv2.QRCodeEncoder.create().encode(text), None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST)
    return Image.fromarray(cv2.copyMakeBorder(code, 30, 30, 30, 30, cv2.BORDER_CONSTANT, value=255)).convert("L")


def archive():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("a.txt", "x")
    return out.getvalue()


PLAIN = save(Image.new("RGB", (200, 100), "navy"))


class Case(unittest.TestCase):
    def check(self, data, name, level, content_type=None, **kw):
        report = Scanner(**kw).scan_file(data, name, content_type)
        self.assertEqual(report.level, level, (name, report))
        return report


class Files(Case):
    def test_programs(self):
        self.check(PE, "cat.png", Level.DANGEROUS)
        self.check(PE, "cat", Level.DANGEROUS, "image/png")
        self.check(PE, "photo.png.exe", Level.DANGEROUS)
        self.check(b"anything", "photo.jpg.scr", Level.DANGEROUS)
        self.check(PE, "photo\u202egnp.exe", Level.DANGEROUS)
        self.check(PE, "setup.exe", Level.SUSPICIOUS)
        self.check(PE, "notes.txt", Level.SUSPICIOUS)

    def test_other_disguises(self):
        self.check(b"<!DOCTYPE html><html></html>", "cat.png", Level.SUSPICIOUS)
        self.check(archive(), "cat.png", Level.SUSPICIOUS)
        self.check(PLAIN + archive(), "cat.png", Level.SUSPICIOUS)
        self.check(b"<svg onload='x()'></svg>", "a.svg", Level.SUSPICIOUS)
        self.check(b"<svg><script>1</script></svg>", "a.svg", Level.SUSPICIOUS)

    def test_harmless(self):
        self.check(PLAIN, "cat.png", Level.SAFE)
        self.check(PLAIN, "cat.jpg", Level.SAFE)
        self.check(PLAIN, "my.holiday.2026.png", Level.SAFE)
        self.check(archive(), "mods.zip", Level.SAFE)
        self.check(b"MZ is a text", "notes.txt", Level.SAFE)
        self.check(b"", "empty.png", Level.SAFE)
        self.check(b"<svg><path d='M0 0'/></svg>", "a.svg", Level.SAFE)
        for kind in ("JPEG", "GIF", "WEBP", "BMP", "TIFF"):
            self.check(save(Image.new("RGB", (50, 50), "red"), kind), "a." + kind.lower(), Level.SAFE)
        self.check(save(qr("https://example.com/menu")), "menu.png", Level.SAFE)


class Pictures(Case):
    def test_qr_variants(self):
        code = qr()
        shot = Image.new("RGB", (1920, 1080), (40, 40, 60))
        shot.paste(code, (700, 300))
        alpha_black, alpha_white = (Image.new("RGBA", code.size, c) for c in ("black", "white"))
        for picture in (alpha_black, alpha_white):
            picture.putalpha(code.point(lambda v: 255 - v))
        for name, picture in {"plain": code, "screenshot": shot, "inverted": code.point(lambda v: 255 - v),
                              "rotated": code.rotate(12, expand=True, fillcolor=255), "transparent black": alpha_black,
                              "transparent white": alpha_white, "small": qr(scale=3)}.items():
            with self.subTest(name):
                self.check(save(picture), "a.png", Level.DANGEROUS)
        self.check(save(shot, "JPEG", quality=70), "a.jpg", Level.DANGEROUS)

    def test_last_frame_of_an_animation(self):
        code = qr()
        blank = [Image.new("L", code.size, 200 + i) for i in range(5)]
        data = save(blank[0], "GIF", save_all=True, append_images=[*blank[1:], code], duration=50)
        self.check(data, "a.gif", Level.DANGEROUS)

    def test_ocr(self):
        self.check(PLAIN, "a.png", Level.DANGEROUS, ocr=lambda image: "click grabify.link/abc")
        self.check(PLAIN, "a.png", Level.SAFE, ocr=lambda image: "hello")
        report = self.check(PLAIN, "a.png", Level.SAFE, ocr=lambda image: 1 / 0)
        self.assertTrue(report.unchecked)

    def test_ocr_is_skipped_after_a_hit(self):
        self.check(save(qr()), "a.png", Level.DANGEROUS, ocr=lambda image: self.fail("not needed"))

    def test_unreadable_is_not_called_checked(self):
        self.assertTrue(self.check(PLAIN[:60], "a.png", Level.SAFE).unchecked)
        self.assertTrue(self.check(b"\x89PNG\r\n\x1a\n" + b"\xff" * 50, "a.png", Level.SAFE).unchecked)
        old, images.MAX_PIXELS = images.MAX_PIXELS, 100
        try:
            self.assertTrue(self.check(PLAIN, "a.png", Level.SAFE).unchecked)
        finally:
            images.MAX_PIXELS = old


if __name__ == "__main__":
    unittest.main()
