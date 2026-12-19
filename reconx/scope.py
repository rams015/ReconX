from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from reconx.models import Program, ScopeRule, format_utc
from reconx.psl import is_public_suffix

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

_FORBIDDEN_HOST_CHARS = frozenset("/:@?#[]\\*")
_LABEL_NO_UNDERSCORE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_LABEL_WITH_UNDERSCORE_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_FINAL_LABEL_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_SPECIAL_V4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)

_SPECIAL_V6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.IPv6Network(cidr)
    for cidr in (
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "100::/64",
        "2001:db8::/32",
        "2002::/16",
        "2001::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

_EXEMPT_V4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
    )
)

_EXEMPT_V6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.IPv6Network(cidr)
    for cidr in (
        "::1/128",
        "fc00::/7",
    )
)


class InvalidTargetError(ValueError):
    """Raised when a target cannot be normalized."""


class RulePatternError(ValueError):
    """Raised when a scope rule pattern is invalid or disallowed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ProgramNotFoundError(LookupError):
    """Raised when the requested program does not exist."""


@dataclass(frozen=True, slots=True)
class NormalizedTarget:
    value: str
    target_type: Literal["host", "ip"]
    ip: IPAddr | None


@dataclass(frozen=True, slots=True)
class ParsedRule:
    kind: Literal["host", "wildcard", "ip", "cidr"]
    value: str


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    allowed: bool
    reason_code: str | None
    normalized_target: str
    target_type: Literal["host", "ip"]
    matched_rule_id: int | None


def _reject_non_ascii_or_control(value: str) -> None:
    if not value:
        raise InvalidTargetError("Target must not be empty")
    for ch in value:
        code = ord(ch)
        if code > 127:
            raise InvalidTargetError(
                "Target must contain ASCII characters only; supply IDNs as punycode"
            )
        if code < 32 or code == 127 or ch in " \t\r\n":
            raise InvalidTargetError("Target must not contain whitespace or control characters")


def normalize_target(raw: str, *, allow_underscore: bool = False) -> NormalizedTarget:
    value = raw.strip(" \t\r\n")
    _reject_non_ascii_or_control(value)
    value = value.lower()

    if "%" in value:
        raise InvalidTargetError("Target must not contain a zone ID or percent encoding")

    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        addr = None

    if addr is not None:
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            raise InvalidTargetError("IPv4-mapped IPv6 addresses are not allowed")
        return NormalizedTarget(value=addr.compressed, target_type="ip", ip=addr)

    if any(ch in _FORBIDDEN_HOST_CHARS for ch in value):
        raise InvalidTargetError("Target contains forbidden characters")

    if value.endswith("."):
        value = value[:-1]

    if not value or len(value) > 253:
        raise InvalidTargetError("Hostname length must be between 1 and 253 characters")

    labels = value.split(".")
    if len(labels) < 2:
        raise InvalidTargetError("Hostname must contain at least two labels")

    non_final_re = _LABEL_WITH_UNDERSCORE_RE if allow_underscore else _LABEL_NO_UNDERSCORE_RE
    for label in labels[:-1]:
        if not non_final_re.fullmatch(label):
            raise InvalidTargetError("Invalid hostname label")

    if not _FINAL_LABEL_RE.fullmatch(labels[-1]):
        raise InvalidTargetError("Invalid final hostname label")

    return NormalizedTarget(value=value, target_type="host", ip=None)


def is_forbidden_ip(addr: IPAddr, *, allow_nonglobal_ips: bool) -> bool:
    if isinstance(addr, ipaddress.IPv4Address):
        if allow_nonglobal_ips and any(addr in net for net in _EXEMPT_V4_NETWORKS):
            return False
        return any(addr in net for net in _SPECIAL_V4_NETWORKS)
    if allow_nonglobal_ips and any(addr in net for net in _EXEMPT_V6_NETWORKS):
        return False
    return any(addr in net for net in _SPECIAL_V6_NETWORKS)


def is_forbidden_network(net: IPNet, *, allow_nonglobal_ips: bool) -> bool:
    if isinstance(net, ipaddress.IPv4Network):
        if allow_nonglobal_ips and any(net.subnet_of(ex) for ex in _EXEMPT_V4_NETWORKS):
            return False
        return any(net.overlaps(sp) for sp in _SPECIAL_V4_NETWORKS)
    if allow_nonglobal_ips and any(net.subnet_of(ex) for ex in _EXEMPT_V6_NETWORKS):
        return False
    return any(net.overlaps(sp) for sp in _SPECIAL_V6_NETWORKS)


def parse_rule_pattern(
    pattern: str,
    effect: Literal["include", "exclude"],
    *,
    allow_nonglobal_ips: bool = False,
) -> ParsedRule:
    cleaned = pattern.strip(" \t\r\n")
    try:
        _reject_non_ascii_or_control(cleaned)
    except InvalidTargetError as exc:
        raise RulePatternError("invalid_pattern", str(exc)) from exc

    cleaned = cleaned.lower()
    allow_underscore = effect == "exclude"

    if cleaned.startswith("*."):
        rest = cleaned[2:]
        try:
            norm = normalize_target(rest, allow_underscore=allow_underscore)
        except InvalidTargetError as exc:
            raise RulePatternError("invalid_pattern", str(exc)) from exc
        if norm.target_type != "host":
            raise RulePatternError("invalid_pattern", "Wildcard base must be a hostname")
        if effect == "include" and is_public_suffix(norm.value):
            raise RulePatternError(
                "public_suffix", "Include wildcard base must not be a public suffix"
            )
        return ParsedRule(kind="wildcard", value=norm.value)

    if "/" in cleaned:
        if "%" in cleaned:
            raise RulePatternError("invalid_pattern", "CIDR must not contain a zone ID")
        try:
            net = ipaddress.ip_network(cleaned, strict=True)
        except ValueError as exc:
            raise RulePatternError("invalid_pattern", f"Invalid CIDR pattern: {exc}") from exc
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None:
            raise RulePatternError("invalid_pattern", "IPv4-mapped IPv6 CIDR is not allowed")

        if effect == "include":
            min_prefix = 16 if isinstance(net, ipaddress.IPv4Network) else 48
            if net.prefixlen < min_prefix:
                raise RulePatternError(
                    "range_too_broad",
                    f"Include CIDR must be /{min_prefix} or narrower",
                )
            if is_forbidden_network(net, allow_nonglobal_ips=allow_nonglobal_ips):
                raise RulePatternError(
                    "nonglobal_range",
                    "Include CIDR overlaps a forbidden special-purpose range",
                )
        return ParsedRule(kind="cidr", value=net.compressed)

    try:
        norm = normalize_target(cleaned, allow_underscore=allow_underscore)
    except InvalidTargetError as exc:
        raise RulePatternError("invalid_pattern", str(exc)) from exc

    if norm.target_type == "ip":
        assert norm.ip is not None
        if effect == "include" and is_forbidden_ip(
            norm.ip, allow_nonglobal_ips=allow_nonglobal_ips
        ):
            raise RulePatternError(
                "nonglobal_range",
                "Include IP falls inside a forbidden special-purpose range",
            )
        return ParsedRule(kind="ip", value=norm.value)

    if effect == "include" and is_public_suffix(norm.value):
        raise RulePatternError("public_suffix", "Include hostname must not be a public suffix")
    return ParsedRule(kind="host", value=norm.value)


def _match_exclude_host(rule: ScopeRule, target: str) -> bool:
    if rule.kind == "host":
        return target == rule.value or target.endswith(f".{rule.value}")
    if rule.kind == "wildcard":
        return target.endswith(f".{rule.value}")
    return False


def _match_exclude_ip(rule: ScopeRule, target_ip: IPAddr) -> bool:
    if rule.kind == "ip":
        return ipaddress.ip_address(rule.value) == target_ip
    if rule.kind == "cidr":
        return target_ip in ipaddress.ip_network(rule.value, strict=True)
    return False


def _match_include_host(rule: ScopeRule, target: str) -> bool:
    if rule.kind == "host":
        return target == rule.value
    if rule.kind == "wildcard":
        return target.endswith(f".{rule.value}")
    return False


def _match_include_ip(rule: ScopeRule, target_ip: IPAddr) -> bool:
    if rule.kind == "ip":
        return ipaddress.ip_address(rule.value) == target_ip
    if rule.kind == "cidr":
        return target_ip in ipaddress.ip_network(rule.value, strict=True)
    return False


def _include_rank(rule: ScopeRule, target_type: Literal["host", "ip"]) -> tuple[int, int, int]:
    if target_type == "host":
        tier = 0 if rule.kind == "host" else 1
        return (tier, -len(rule.value), rule.id)
    if rule.kind == "ip":
        return (0, -128, rule.id)
    prefix_len = ipaddress.ip_network(rule.value, strict=True).prefixlen
    return (1, -prefix_len, rule.id)


def decide_scope(
    session: Session,
    program_id: int,
    raw_target: str,
    *,
    allow_nonglobal_ips: bool,
    now: datetime | None = None,
) -> ScopeDecision:
    norm = normalize_target(raw_target, allow_underscore=False)

    program = session.get(Program, program_id)
    if program is None:
        raise ProgramNotFoundError(f"Program {program_id} not found")

    now_str = format_utc(now or datetime.now(UTC))
    if program.deactivated_at is not None or not (
        program.valid_from <= now_str
        and (program.valid_until is None or now_str < program.valid_until)
    ):
        return ScopeDecision(
            allowed=False,
            reason_code="program_inactive",
            normalized_target=norm.value,
            target_type=norm.target_type,
            matched_rule_id=None,
        )

    if norm.target_type == "ip":
        assert norm.ip is not None
        if is_forbidden_ip(norm.ip, allow_nonglobal_ips=allow_nonglobal_ips):
            return ScopeDecision(
                allowed=False,
                reason_code="nonglobal_target",
                normalized_target=norm.value,
                target_type="ip",
                matched_rule_id=None,
            )

    excludes = session.scalars(
        select(ScopeRule)
        .where(ScopeRule.effect == "exclude", ScopeRule.revoked_at.is_(None))
        .order_by(ScopeRule.id.asc())
    ).all()

    for rule in excludes:
        matched = (
            _match_exclude_host(rule, norm.value)
            if norm.target_type == "host"
            else _match_exclude_ip(rule, norm.ip)  # type: ignore[arg-type]
        )
        if matched:
            return ScopeDecision(
                allowed=False,
                reason_code="excluded",
                normalized_target=norm.value,
                target_type=norm.target_type,
                matched_rule_id=rule.id,
            )

    includes = session.scalars(
        select(ScopeRule)
        .where(
            ScopeRule.program_id == program.id,
            ScopeRule.effect == "include",
            ScopeRule.revoked_at.is_(None),
        )
        .order_by(ScopeRule.id.asc())
    ).all()

    matching_includes = [
        rule
        for rule in includes
        if (
            _match_include_host(rule, norm.value)
            if norm.target_type == "host"
            else _match_include_ip(rule, norm.ip)  # type: ignore[arg-type]
        )
    ]

    if not matching_includes:
        return ScopeDecision(
            allowed=False,
            reason_code="not_in_scope",
            normalized_target=norm.value,
            target_type=norm.target_type,
            matched_rule_id=None,
        )

    best = min(matching_includes, key=lambda r: _include_rank(r, norm.target_type))
    return ScopeDecision(
        allowed=True,
        reason_code=None,
        normalized_target=norm.value,
        target_type=norm.target_type,
        matched_rule_id=best.id,
    )
