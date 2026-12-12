from __future__ import annotations

import io
import warnings

import cv2
import numpy as np
from PIL import Image

MAX_PIXELS = 50_000_000
MAX_ANIMATION_PIXELS = 300_000_000
QR_SIDE, OCR_SIDE = 2400, 1600
FORMATS = ("PNG", "JPEG", "GIF", "WEBP", "BMP", "TIFF")


class TooBig(ValueError):
    pass


def frames(data: bytes) -> list[np.ndarray]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", Image.DecompressionBombWarning)
        with Image.open(io.BytesIO(data), formats=FORMATS) as image:
            pixels = image.width * image.height
            if pixels > MAX_PIXELS:
                raise TooBig(f"{image.width} × {image.height} pixels")
            count = getattr(image, "n_frames", 1)
            if count > 1 and pixels * count > MAX_ANIMATION_PIXELS:
                raise TooBig(f"animation with {count} frames")
            result = []
            for index in sorted({0, count // 2, count - 1}):
                if count > 1:
                    image.seek(index)
                picture = image.convert("RGBA")
                transparent = picture.getextrema()[3][0] < 255
                for colour in ("white", "black") if transparent else ("white",):
                    canvas = Image.new("RGBA", picture.size, colour)
                    canvas.alpha_composite(picture)
                    result.append(np.asarray(canvas.convert("RGB")))
            return result


def shrink(frame: np.ndarray, side: int) -> np.ndarray:
    longest = max(frame.shape[:2])
    if longest <= side:
        return frame
    scale = side / longest
    size = (max(1, round(frame.shape[1] * scale)), max(1, round(frame.shape[0] * scale)))
    return cv2.resize(frame, size, interpolation=cv2.INTER_AREA)


def qr_texts(frame: np.ndarray) -> list[str]:
    grey = cv2.cvtColor(shrink(frame, QR_SIDE), cv2.COLOR_RGB2GRAY)
    grey = cv2.copyMakeBorder(grey, 20, 20, 20, 20, cv2.BORDER_REPLICATE)
    texts: dict[str, None] = {}
    for picture in (grey, 255 - grey):
        try:
            _ok, decoded, _points, _codes = cv2.QRCodeDetectorAruco().detectAndDecodeMulti(picture)
        except cv2.error:
            continue
        for text in decoded or ():
            if text:
                texts.setdefault(text)
    return list(texts)
