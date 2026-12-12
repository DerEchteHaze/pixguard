from __future__ import annotations

from functools import lru_cache
from importlib import resources
from typing import Iterable


def clean_domain(value: str) -> str:
    value = value.strip().lower()
    value = value.split("://", 1)[-1]
    for separator in "/?#":
        value = value.split(separator, 1)[0]
    value = value.rsplit("@", 1)[-1].split(":", 1)[0].strip(".").removeprefix("*.")
    return value.removeprefix("www.")


@lru_cache(maxsize=None)
def load(name: str) -> frozenset[str]:
    text = resources.files("pixguard").joinpath("data", f"{name}.txt").read_text(encoding="utf-8")
    return frozenset(line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#"))


def parents(host: str) -> list[str]:
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


class DomainLists:
    def __init__(self, blocked: Iterable[str] = (), allowed: Iterable[str] = ()) -> None:
        self.blocked = frozenset(d for d in map(clean_domain, blocked) if d)
        self.allowed = frozenset(d for d in map(clean_domain, allowed) if d)

    def check(self, host: str) -> str | None:
        names = parents(host)
        if any(n in self.allowed for n in names):
            return None
        for kind, entries in (("logger", self.blocked), ("logger", load("ip_loggers")),
                              ("phishing", load("phishing")), ("shortener", load("shorteners"))):
            if any(n in entries for n in names):
                return kind
        return None
