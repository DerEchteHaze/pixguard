from __future__ import annotations

import re
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "pixguard" / "data"
PHISHINDEX = "https://raw.githubusercontent.com/PhishIndex/phishindex-blocklist/HEAD/Data/"
SOURCES = {
    "ip_loggers": [PHISHINDEX + "IP%20Logger%20Domains/ip_logger_domains.txt",
                   "https://gist.githubusercontent.com/JonasLong/82e98e4072ba592f130edc53cdaa386d/raw/"
                   "DeGrabify%2520Plain%2520Domain%2520Blocklist"],
    "shorteners": [PHISHINDEX + "URL%20Shorteners/url_shorteners.txt"],
    "phishing": ["https://raw.githubusercontent.com/nikolaischunk/discord-phishing-links/HEAD/txt/domain-list.txt"],
}
DOMAIN = re.compile(r"^(?:[a-z0-9_\-]+\.)+[a-z][a-z0-9\-]+$")
NEVER = {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "steamcommunity.com", "steampowered.com",
         "youtube.com", "youtu.be", "google.com", "github.com", "github.io", "twitch.tv", "tenor.com", "imgur.com",
         "x.com", "twitter.com", "reddit.com", "web.app", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com",
         "blogspot.com", "weebly.com", "wixsite.com", "workers.dev", "firebaseapp.com", "000webhostapp.com"}


def main() -> None:
    for name, urls in SOURCES.items():
        domains: set[str] = set()
        for url in urls:
            request = urllib.request.Request(url, headers={"User-Agent": "pixguard-list-update"})
            lines = urllib.request.urlopen(request, timeout=30).read().decode("utf-8").splitlines()
            good = {d for d in (line.strip().lower().removeprefix("www.") for line in lines) if DOMAIN.match(d)}
            if not good:
                raise SystemExit(f"No domains in {url}. {name}.txt was not changed.")
            domains |= good
        dropped = sorted(domains & NEVER)
        domains -= NEVER
        text = "# Sources and licences: THIRD_PARTY.md\n" + "\n".join(sorted(domains)) + "\n"
        (DATA / f"{name}.txt").write_text(text, encoding="utf-8", newline="\n")
        print(f"{name}: {len(domains)} domains" + (f", left out: {', '.join(dropped)}" if dropped else ""))


if __name__ == "__main__":
    main()
