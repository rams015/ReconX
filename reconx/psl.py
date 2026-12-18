from __future__ import annotations

from functools import lru_cache
from pathlib import Path

PSL_SNAPSHOT_DATE = "2026-12-17"
PSL_PATH = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"


def _to_ascii_rule(rule: str) -> str | None:
    try:
        parts = rule.split(".")
        ascii_parts = [
            part if part == "*" else part.encode("idna").decode("ascii").lower() for part in parts
        ]
        return ".".join(ascii_parts)
    except UnicodeError:
        return None


@lru_cache(maxsize=1)
def _load_psl() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    exact: set[str] = set()
    wildcards: set[str] = set()
    exceptions: set[str] = set()

    text = PSL_PATH.read_text(encoding="utf-8")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        token = line.split()[0]
        if token.startswith("!"):
            ascii_rule = _to_ascii_rule(token[1:])
            if ascii_rule:
                exceptions.add(ascii_rule)
        elif token.startswith("*."):
            ascii_rule = _to_ascii_rule(token[2:])
            if ascii_rule:
                wildcards.add(ascii_rule)
        else:
            ascii_rule = _to_ascii_rule(token)
            if ascii_rule:
                exact.add(ascii_rule)

    return frozenset(exact), frozenset(wildcards), frozenset(exceptions)


def is_public_suffix(hostname: str) -> bool:
    """Return True if the normalized ASCII hostname is a public suffix (including private)."""
    exact, wildcards, exceptions = _load_psl()
    if hostname in exceptions:
        return False
    if hostname in exact:
        return True
    if "." in hostname:
        _, parent = hostname.split(".", 1)
        if parent in wildcards:
            return True
    return False
