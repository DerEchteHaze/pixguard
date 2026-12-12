# pixguard

Python library that checks messages, pictures and files for IP loggers. Built for Discord bots, but works without Discord.

Everything runs locally. Links are never opened and nothing is uploaded.

## What it detects

Dangerous:
- known IP loggers (Grabify, IPLogger, ...) as a link, in a QR code or written in a picture
- programs disguised as pictures, like `cat.png` that is really an exe, or `photo.png.exe`

Suspicious:
- links from a phishing list
- short links inside pictures
- Discord login QR codes
- archives or HTML pages with a picture extension, archives hidden behind a picture
- SVG files with scripts
- programs as attachments

It also sees through `hxxp`, `grabify[.]link`, invisible characters, `https://discord.com@...` and redirect links.

## Install

```
pip install https://github.com/DerEchteHaze/pixguard/archive/refs/heads/main.zip
```

## Usage

```python
from pixguard import Level, Scanner

scanner = Scanner(blocked=["evil.example"], allowed=["bit.ly"])

report = scanner.scan_text("https://grabify.link/ABC123")
report = scanner.scan_file(data, "cat.png", "image/png")

if report.level == Level.DANGEROUS:
    for finding in report.findings:
        print(finding.reason, finding.target)
```

`report.unchecked` lists what could not be scanned, for example pictures that are too big.

Scanning blocks, so use `asyncio.to_thread` in async code.

To read text in pictures, pass your own OCR function as `ocr=`. It gets an RGB numpy array and returns a string.

There is a small bot in [examples/discord_bot.py](examples/discord_bot.py). It needs `discord.py`, the message content intent, the Manage Messages permission and the environment variables `DISCORD_TOKEN` and `LOG_CHANNEL_ID`.

## Limits

- `SAFE` only means nothing was found. New or private loggers are not on any list.
- This is not a virus scanner.

## Tests

```
python -m unittest discover -s tests -t .
```

`python tools/update_lists.py` downloads the domain lists again. Check the diff before committing.

## License

MIT. Sources of the domain lists: [THIRD_PARTY.md](THIRD_PARTY.md)
