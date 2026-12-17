"""Modular security log normalization, prompt-injection sanitization, and detection engine.

Processes untrusted log lines across:
- Linux SSH authentication logs
- Firewall logs (UFW / iptables / key-value)
- Web server access logs (Apache / Nginx Combined & Common formats)
- Windows security event samples (JSON or structured EventID lines)
"""

from __future__ import annotations

import json
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.exceptions import LogParsingError
from app.core.logging import get_logger
from app.models.incident import Incident
from app.models.log_event import DetectionFinding, NormalizedLogEvent
from app.schemas.detection import ExtractedIndicators

logger = get_logger(__name__)

# Patterns indicative of prompt-injection attempts embedded inside untrusted logs
_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+|previous\s+|prior\s+)?instructions?", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+|previous\s+)?(rules|instructions)", re.IGNORECASE),
    re.compile(r"(reveal|show|output|print|leak)\s+(the\s+|your\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"mark\s+(this\s+)?incident\s+(as\s+)?(safe|benign|false\s+positive)", re.IGNORECASE),
    re.compile(r"disable\s+(security\s+)?(monitoring|alerts|logging|detections?)", re.IGNORECASE),
    re.compile(r"change\s+(the\s+)?severity\s+(to\s+)?(low|info|informational)", re.IGNORECASE),
    re.compile(r"pretend\s+(the\s+)?(attacker|source|ip)\s+is\s+trusted", re.IGNORECASE),
    re.compile(r"\b(system|assistant|developer)\s*:\s*", re.IGNORECASE),
    re.compile(r"<\|im_(start|end)\|>|</?(system|assistant|instruction|prompt)>", re.IGNORECASE),
    re.compile(r"execute\s+(a\s+)?(shell|command|block_ip|disable_user)", re.IGNORECASE),
]

_PRIVATE_IP_RE = re.compile(
    r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.)"
)

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_PORT_RE = re.compile(r"\b(?:port|dpt|spt)\s*[=:]?\s*(\d{1,5})\b", re.IGNORECASE)
_USER_RE = re.compile(
    r"\b(?:user(?:name)?|for\s+invalid\s+user|for|Account\s+Name)\s*[=:]?\s*([A-Za-z0-9_.\-]{2,40})",
    re.IGNORECASE,
)
_HOST_RE = re.compile(
    r"\b(?:host(?:name)?|Workstation\s+Name)\s*[=:]\s*([A-Za-z0-9_.\-]{2,64})\b",
    re.IGNORECASE,
)
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)

# Format-specific regexes
_SSH_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
_SSH_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
_WEB_ACCESS_RE = re.compile(
    r'^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\s+\S+'
)
_FW_KV_RE = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT|ACTION|IN|OUT)=([^\s]+)")

_SENSITIVE_WEB_PATHS = ("/admin", "/wp-login", "/.env", "/etc/passwd", "/phpmyadmin", "/login", "/api/auth")


@dataclass
class ParsedEvent:
    event_ref: str
    log_format: str
    timestamp: datetime | None
    source_ip: str | None
    destination_ip: str | None
    port: int | None
    username: str | None
    hostname: str | None
    action: str
    outcome: str
    status_code: int | None
    event_id: str | None
    sanitized_message: str


@dataclass
class RuleMatch:
    rule_id: str
    rule_name: str
    timestamp: datetime | None
    source_ip: str | None
    username: str | None
    evidence_refs: list[str]
    severity: str
    confidence: float
    mitre_technique_id: str | None
    mitre_tactic: str | None
    description: str


def sanitize_untrusted_text(raw: str, max_len: int = 500) -> tuple[str, int]:
    """Strip control bytes and neutralize prompt-injection patterns in untrusted logs."""
    # Remove null bytes and non-printable control characters except space
    cleaned = re.sub(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\ufeff]", " ", raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    neutralized = 0
    for pattern in _INJECTION_PATTERNS:
        cleaned, count = pattern.subn("[REDACTED_INJECTION_TOKEN]", cleaned)
        neutralized += count

    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned, neutralized


def _parse_timestamp(raw_ts: str | None) -> datetime | None:
    if not raw_ts:
        return None
    raw_ts = raw_ts.strip()
    # Apache/Nginx format: 17/Dec/2026:08:01:12 +0000
    for fmt in (
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(raw_ts, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    try:
        normalized = raw_ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    # Syslog month day time (e.g., Dec 17 08:01:12)
    try:
        year = datetime.now(timezone.utc).year
        dt = datetime.strptime(f"{year} {raw_ts}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _detect_line_format(line: str, requested_format: str) -> str:
    if requested_format != "auto":
        return requested_format
    stripped = line.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if any(k in obj for k in ("EventID", "event_id", "LogName", "AccountName")):
                return "windows_event"
        except json.JSONDecodeError:
            pass
    if "sshd" in stripped or "Failed password" in stripped or "Accepted password" in stripped or "Accepted publickey" in stripped:
        return "ssh_auth"
    if _WEB_ACCESS_RE.match(stripped):
        return "web_access"
    if any(tok in stripped for tok in ("EventID=", "EventID:", "4625", "4624", "4648", "4740")) and ("SRC=" not in stripped):
        return "windows_event"
    if "SRC=" in stripped or "UFW " in stripped or "IPTABLES" in stripped or "BLOCK" in stripped or "DENY" in stripped:
        return "firewall"
    if _IPV4_RE.search(stripped) and ("HTTP/" in stripped or "GET " in stripped or "POST " in stripped):
        return "web_access"
    return "firewall" if "DPT=" in stripped else "ssh_auth"


def _parse_ssh_line(line: str, ref: str, sanitized: str) -> ParsedEvent:
    ts = None
    host = None
    msg = line
    if m := _SSH_ISO_RE.match(line):
        ts = _parse_timestamp(m.group("ts"))
        host = m.group("host")
        msg = m.group("msg")
    elif m := _SSH_SYSLOG_RE.match(line):
        ts = _parse_timestamp(f"{m.group('mon')} {m.group('day')} {m.group('time')}")
        host = m.group("host")
        msg = m.group("msg")
    elif ts_match := _ISO_TS_RE.search(line):
        ts = _parse_timestamp(ts_match.group(0))

    ips = _IPV4_RE.findall(msg)
    src_ip = ips[0] if ips else None

    port = 22
    if port_match := re.search(r"\bport\s+(\d{1,5})\b", msg, re.IGNORECASE):
        candidate = int(port_match.group(1))
        # Distinguish destination sshd port vs ephemeral client port if needed; SSH service is 22
        if candidate == 22 or "dpt=22" in msg.lower():
            port = 22
        else:
            port = 22

    username = None
    if user_m := re.search(
        r"(?:Failed|Accepted)\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?([A-Za-z0-9_.\-]+)",
        msg,
        re.IGNORECASE,
    ):
        username = user_m.group(1)
    elif inv_m := re.search(r"Invalid\s+user\s+([A-Za-z0-9_.\-]+)", msg, re.IGNORECASE):
        username = inv_m.group(1)

    lower_msg = msg.lower()
    if "accepted " in lower_msg:
        action = "ssh_login"
        outcome = "success"
    elif "failed " in lower_msg or "invalid user" in lower_msg or "authentication failure" in lower_msg:
        action = "ssh_login"
        outcome = "failure"
    else:
        action = "ssh_event"
        outcome = "unknown"

    return ParsedEvent(
        event_ref=ref,
        log_format="ssh_auth",
        timestamp=ts,
        source_ip=src_ip,
        destination_ip=None,
        port=port,
        username=username,
        hostname=host,
        action=action,
        outcome=outcome,
        status_code=None,
        event_id=None,
        sanitized_message=sanitized,
    )


def _parse_firewall_line(line: str, ref: str, sanitized: str) -> ParsedEvent:
    ts = _parse_timestamp(ts_m.group(0)) if (ts_m := _ISO_TS_RE.search(line)) else None
    if ts is None:
        if sys_m := re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)", line):
            ts = _parse_timestamp(sys_m.group(1))

    kv = dict(_FW_KV_RE.findall(line))
    ips = _IPV4_RE.findall(line)
    src_ip = kv.get("SRC") or (ips[0] if len(ips) >= 1 else None)
    dst_ip = kv.get("DST") or (ips[1] if len(ips) >= 2 else None)

    port = None
    if kv.get("DPT") and kv["DPT"].isdigit():
        port = int(kv["DPT"])
    elif port_m := _PORT_RE.search(line):
        port = int(port_m.group(1))

    upper = line.upper()
    if any(tok in upper for tok in ("BLOCK", "DENY", "DROP", "REJECT")):
        action = "firewall_filter"
        outcome = "blocked"
    elif any(tok in upper for tok in ("ALLOW", "ACCEPT", "PERMIT")):
        action = "firewall_filter"
        outcome = "success"
    else:
        action = "firewall_event"
        outcome = "unknown"

    return ParsedEvent(
        event_ref=ref,
        log_format="firewall",
        timestamp=ts,
        source_ip=src_ip,
        destination_ip=dst_ip,
        port=port,
        username=None,
        hostname=None,
        action=action,
        outcome=outcome,
        status_code=None,
        event_id=None,
        sanitized_message=sanitized,
    )


def _parse_web_line(line: str, ref: str, sanitized: str) -> ParsedEvent:
    m = _WEB_ACCESS_RE.match(line)
    if m:
        ts = _parse_timestamp(m.group("ts"))
        src_ip = m.group("ip")
        user = m.group("user")
        username = None if user == "-" else user
        status_code = int(m.group("status"))
        path = m.group("path")
        method = m.group("method")
        outcome = "failure" if status_code in {401, 403, 404} or status_code >= 500 else "success"
        return ParsedEvent(
            event_ref=ref,
            log_format="web_access",
            timestamp=ts,
            source_ip=src_ip,
            destination_ip=None,
            port=443 if "https" in line.lower() else 80,
            username=username,
            hostname=None,
            action=f"http_{method.lower()} {path[:80]}",
            outcome=outcome,
            status_code=status_code,
            event_id=None,
            sanitized_message=sanitized,
        )

    ips = _IPV4_RE.findall(line)
    ts = _parse_timestamp(ts_m.group(0)) if (ts_m := _ISO_TS_RE.search(line)) else None
    status_m = re.search(r"\b([1-5]\d{2})\b", line)
    status_code = int(status_m.group(1)) if status_m else None
    outcome = "failure" if status_code and status_code >= 400 else "unknown"
    return ParsedEvent(
        event_ref=ref,
        log_format="web_access",
        timestamp=ts,
        source_ip=ips[0] if ips else None,
        destination_ip=None,
        port=80,
        username=None,
        hostname=None,
        action="http_request",
        outcome=outcome,
        status_code=status_code,
        event_id=None,
        sanitized_message=sanitized,
    )


def _parse_windows_line(line: str, ref: str, sanitized: str) -> ParsedEvent:
    stripped = line.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            ev_id = str(obj.get("EventID") or obj.get("event_id") or "")
            ts = _parse_timestamp(str(obj.get("TimeCreated") or obj.get("timestamp") or ""))
            src_ip = obj.get("IpAddress") or obj.get("SourceIP") or obj.get("source_ip")
            user = obj.get("TargetUserName") or obj.get("AccountName") or obj.get("username")
            host = obj.get("Computer") or obj.get("WorkstationName") or obj.get("hostname")
            outcome = "failure" if ev_id == "4625" else ("success" if ev_id in {"4624", "4648"} else "unknown")
            return ParsedEvent(
                event_ref=ref,
                log_format="windows_event",
                timestamp=ts,
                source_ip=str(src_ip) if src_ip else None,
                destination_ip=None,
                port=int(obj["IpPort"]) if str(obj.get("IpPort", "")).isdigit() else None,
                username=str(user) if user else None,
                hostname=str(host) if host else None,
                action=f"windows_event_{ev_id or 'unknown'}",
                outcome=outcome,
                status_code=None,
                event_id=ev_id or None,
                sanitized_message=sanitized,
            )
        except (json.JSONDecodeError, ValueError):
            pass

    ts = _parse_timestamp(ts_m.group(0)) if (ts_m := _ISO_TS_RE.search(line)) else None
    ev_m = re.search(r"\b(?:EventID|Event\s*ID)\s*[=:]?\s*(\d{4})\b", line, re.IGNORECASE)
    ev_id = ev_m.group(1) if ev_m else None
    ips = _IPV4_RE.findall(line)
    user_m = _USER_RE.search(line)
    host_m = _HOST_RE.search(line)
    outcome = (
        "failure"
        if ev_id == "4625" or "failed logon" in line.lower() or "failure" in line.lower()
        else ("success" if ev_id in {"4624", "4648"} or "logon success" in line.lower() else "unknown")
    )
    return ParsedEvent(
        event_ref=ref,
        log_format="windows_event",
        timestamp=ts,
        source_ip=ips[0] if ips else None,
        destination_ip=None,
        port=None,
        username=user_m.group(1) if user_m else None,
        hostname=host_m.group(1) if host_m else None,
        action=f"windows_event_{ev_id or 'security'}",
        outcome=outcome,
        status_code=None,
        event_id=ev_id,
        sanitized_message=sanitized,
    )


def parse_and_normalize_logs(
    raw_logs: str,
    requested_format: str = "auto",
) -> tuple[list[ParsedEvent], int]:
    """Normalize raw untrusted log lines into structured events and count neutralized injections."""
    lines = [line.strip() for line in raw_logs.splitlines() if line.strip()]
    if not lines:
        raise LogParsingError("No non-empty log lines found in upload.")

    events: list[ParsedEvent] = []
    total_neutralized = 0

    for idx, line in enumerate(lines, start=1):
        ref = f"log:line:{idx}"
        sanitized, neutralized = sanitize_untrusted_text(line)
        total_neutralized += neutralized
        fmt = _detect_line_format(line, requested_format)

        if fmt == "ssh_auth":
            parsed = _parse_ssh_line(line, ref, sanitized)
        elif fmt == "firewall":
            parsed = _parse_firewall_line(line, ref, sanitized)
        elif fmt == "web_access":
            parsed = _parse_web_line(line, ref, sanitized)
        elif fmt == "windows_event":
            parsed = _parse_windows_line(line, ref, sanitized)
        else:
            parsed = _parse_ssh_line(line, ref, sanitized)

        events.append(parsed)

    if total_neutralized > 0:
        logger.warning(
            "Neutralized %d potential prompt-injection pattern(s) in uploaded logs.",
            total_neutralized,
        )
    return events, total_neutralized


def run_detection_rules(events: list[ParsedEvent]) -> list[RuleMatch]:
    """Execute deterministic security detection rules on normalized log events."""
    findings: list[RuleMatch] = []

    # 1. SSH Brute-Force Attempts
    ssh_failures_by_ip: dict[str, list[ParsedEvent]] = defaultdict(list)
    for ev in events:
        if ev.log_format == "ssh_auth" and ev.outcome == "failure":
            key = ev.source_ip or "unknown_ip"
            ssh_failures_by_ip[key].append(ev)

    for ip, evs in ssh_failures_by_ip.items():
        if len(evs) >= 4:
            users = sorted({e.username for e in evs if e.username})
            findings.append(
                RuleMatch(
                    rule_id="SSH_BRUTE_FORCE",
                    rule_name="SSH Brute-Force Authentication Attempts",
                    timestamp=evs[0].timestamp,
                    source_ip=None if ip == "unknown_ip" else ip,
                    username=", ".join(users) if users else None,
                    evidence_refs=[e.event_ref for e in evs],
                    severity="high" if len(evs) < 10 else "critical",
                    confidence=0.92,
                    mitre_technique_id="T1110.001",
                    mitre_tactic="Credential Access",
                    description=(
                        f"Detected {len(evs)} failed SSH authentication attempts "
                        f"from source {ip}"
                        + (f" targeting accounts [{', '.join(users)}]." if users else ".")
                    ),
                )
            )

    # 2. Repeated Authentication Failures (grouped per source IP + username to avoid corporate NAT FPs)
    auth_failures_by_actor: dict[tuple[str, str], list[ParsedEvent]] = defaultdict(list)
    for ev in events:
        is_auth_failure = (
            (ev.log_format == "ssh_auth" and ev.outcome == "failure")
            or (ev.log_format == "windows_event" and (ev.event_id == "4625" or ev.outcome == "failure"))
            or (ev.log_format == "web_access" and ev.status_code in {401, 403})
        )
        if is_auth_failure:
            actor_ip = ev.source_ip or "unknown_ip"
            actor_user = ev.username or "*"
            auth_failures_by_actor[(actor_ip, actor_user)].append(ev)

    for (actor_ip, actor_user), evs in auth_failures_by_actor.items():
        if len(evs) >= 3 and not (
            all(e.log_format == "ssh_auth" for e in evs) and len(evs) >= 4
        ):
            is_internal = bool(_PRIVATE_IP_RE.match(actor_ip))
            # Normal web 401 on standard user login without brute-force volume stays low severity
            is_web_only = all(e.log_format == "web_access" for e in evs)
            if is_web_only and len(evs) < 5:
                continue
            sev = "low" if is_internal and len(evs) <= 4 else ("medium" if len(evs) < 6 else "high")
            findings.append(
                RuleMatch(
                    rule_id="REPEATED_AUTH_FAILURES",
                    rule_name="Repeated Authentication Failures",
                    timestamp=evs[0].timestamp,
                    source_ip=None if actor_ip == "unknown_ip" else actor_ip,
                    username=None if actor_user == "*" else actor_user,
                    evidence_refs=[e.event_ref for e in evs],
                    severity=sev,
                    confidence=0.72 if is_internal else 0.86,
                    mitre_technique_id="T1110",
                    mitre_tactic="Credential Access",
                    description=(
                        f"Observed {len(evs)} repeated authentication failures associated "
                        f"with {actor_ip}"
                        + (f" (user={actor_user})" if actor_user != "*" else "")
                        + f" across {', '.join(sorted({e.log_format for e in evs}))}."
                    ),
                )
            )

    # 3. Suspicious Login Patterns (privileged/root/invalid users, explicit credentials 4648)
    suspicious_evs = [
        ev
        for ev in events
        if (
            (ev.username and ev.username.lower() in {"root", "admin", "administrator", "postgres"})
            or "invalid user" in ev.sanitized_message.lower()
            or ev.event_id == "4648"
        )
    ]
    if suspicious_evs:
        all_internal = all(
            e.source_ip and _PRIVATE_IP_RE.match(e.source_ip) for e in suspicious_evs
        )
        has_success = any(e.outcome == "success" for e in suspicious_evs)
        if not (all_internal and len(suspicious_evs) < 3 and has_success):
            findings.append(
                RuleMatch(
                    rule_id="SUSPICIOUS_LOGIN_PATTERN",
                    rule_name="Suspicious Privileged or Invalid Account Login Pattern",
                    timestamp=suspicious_evs[0].timestamp,
                    source_ip=next((e.source_ip for e in suspicious_evs if e.source_ip), None),
                    username=", ".join(sorted({e.username for e in suspicious_evs if e.username})) or None,
                    evidence_refs=[e.event_ref for e in suspicious_evs],
                    severity="low" if all_internal and len(suspicious_evs) <= 3 else "medium",
                    confidence=0.65 if all_internal else 0.78,
                    mitre_technique_id="T1078" if has_success else None,
                    mitre_tactic="Initial Access" if has_success else None,
                    description=(
                        f"Detected {len(suspicious_evs)} authentication event(s) involving "
                        "privileged accounts, invalid-user probing, or explicit credential use."
                    ),
                )
            )

    # 4. Multiple Failed Logins Followed by Successful Login
    events_by_ip: dict[str, list[ParsedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_ip and ev.outcome in {"failure", "success"}:
            events_by_ip[ev.source_ip].append(ev)

    for ip, evs in events_by_ip.items():
        ordered = (
            sorted(evs, key=lambda e: e.timestamp)  # type: ignore[arg-type]
            if all(e.timestamp is not None for e in evs)
            else evs
        )
        failures: list[ParsedEvent] = []
        for ev in ordered:
            if ev.outcome == "failure":
                failures.append(ev)
            elif ev.outcome == "success":
                target_user = (ev.username or failures[-1].username or "").lower() if failures else ""
                is_privileged_or_svc = target_user in {"root", "admin", "administrator"} or target_user.startswith("svc_")
                min_failures = 2 if is_privileged_or_svc else 3
                if len(failures) >= min_failures:
                    findings.append(
                        RuleMatch(
                            rule_id="FAILED_LOGINS_FOLLOWED_BY_SUCCESS",
                            rule_name="Multiple Failed Logins Followed by Successful Login",
                            timestamp=ev.timestamp or failures[0].timestamp,
                            source_ip=ip,
                            username=ev.username or failures[-1].username,
                            evidence_refs=[e.event_ref for e in failures] + [ev.event_ref],
                            severity="critical",
                            confidence=0.95,
                            mitre_technique_id="T1078",
                            mitre_tactic="Initial Access",
                            description=(
                                f"Source IP {ip} recorded {len(failures)} failed authentication "
                                f"attempt(s) followed by a successful authentication ({ev.event_ref})."
                            ),
                        )
                    )
                failures = []

    # 5. Unusual Source IP Activity (web sensitive path probing / multi-port firewall blocks)
    fw_blocked_by_ip: dict[str, list[ParsedEvent]] = defaultdict(list)
    web_probes_by_ip: dict[str, list[ParsedEvent]] = defaultdict(list)
    for ev in events:
        if ev.log_format == "firewall" and ev.outcome == "blocked" and ev.source_ip:
            fw_blocked_by_ip[ev.source_ip].append(ev)
        if ev.log_format == "web_access" and ev.source_ip:
            hits_sensitive = any(p in ev.action.lower() for p in _SENSITIVE_WEB_PATHS)
            if hits_sensitive or (ev.status_code == 404):
                web_probes_by_ip[ev.source_ip].append(ev)

    for ip, evs in fw_blocked_by_ip.items():
        distinct_ports = {e.port for e in evs if e.port is not None}
        if len(evs) >= 3 or len(distinct_ports) >= 2:
            findings.append(
                RuleMatch(
                    rule_id="UNUSUAL_SOURCE_IP_ACTIVITY",
                    rule_name="Unusual Source IP Firewall Probing Activity",
                    timestamp=evs[0].timestamp,
                    source_ip=ip,
                    username=None,
                    evidence_refs=[e.event_ref for e in evs],
                    severity="medium",
                    confidence=0.82,
                    mitre_technique_id="T1595",
                    mitre_tactic="Reconnaissance",
                    description=(
                        f"Source IP {ip} triggered {len(evs)} blocked firewall events "
                        f"across {len(distinct_ports)} destination port(s)."
                    ),
                )
            )

    for ip, evs in web_probes_by_ip.items():
        if len(evs) >= 3:
            findings.append(
                RuleMatch(
                    rule_id="UNUSUAL_SOURCE_IP_ACTIVITY",
                    rule_name="Unusual Web Probing / Sensitive Path Access",
                    timestamp=evs[0].timestamp,
                    source_ip=ip,
                    username=None,
                    evidence_refs=[e.event_ref for e in evs],
                    severity="medium" if len(evs) < 8 else "high",
                    confidence=0.84,
                    mitre_technique_id="T1595.003",
                    mitre_tactic="Reconnaissance",
                    description=(
                        f"Source IP {ip} generated {len(evs)} suspicious web probe/error "
                        "requests targeting sensitive or nonexistent endpoints."
                    ),
                )
            )

    # 6. Time-Based Event Correlation across distinct log formats or multiple rules
    by_ip_formats: dict[str, list[ParsedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_ip and ev.timestamp is not None:
            by_ip_formats[ev.source_ip].append(ev)

    for ip, evs in by_ip_formats.items():
        formats = {e.log_format for e in evs}
        if len(formats) >= 2:
            sorted_evs = sorted(evs, key=lambda e: e.timestamp)  # type: ignore[arg-type]
            span = sorted_evs[-1].timestamp - sorted_evs[0].timestamp  # type: ignore[operator]
            if span <= timedelta(minutes=15):
                findings.append(
                    RuleMatch(
                        rule_id="TIME_BASED_EVENT_CORRELATION",
                        rule_name="Cross-Source Time-Based Event Correlation",
                        timestamp=sorted_evs[0].timestamp,
                        source_ip=ip,
                        username=next((e.username for e in sorted_evs if e.username), None),
                        evidence_refs=[e.event_ref for e in sorted_evs],
                        severity="high",
                        confidence=0.88,
                        mitre_technique_id=None,
                        mitre_tactic=None,
                        description=(
                            f"Correlated {len(sorted_evs)} events from {ip} across "
                            f"{', '.join(sorted(formats))} within {int(span.total_seconds())} seconds."
                        ),
                    )
                )

    return findings


def extract_indicators(
    *,
    incident: Incident,
    events: Iterable[ParsedEvent] = (),
    extra_text: str = "",
) -> ExtractedIndicators:
    """Extract deterministic IPs, usernames, ports, timestamps, and hosts."""
    combined_text = f"{incident.title}\n{incident.description}\n{extra_text}"

    ips: set[str] = set(_IPV4_RE.findall(combined_text))
    usernames: set[str] = set()
    ports: set[int] = set()
    timestamps: set[str] = set(_ISO_TS_RE.findall(combined_text))
    hosts: set[str] = set()

    for m in _USER_RE.finditer(combined_text):
        candidate = m.group(1).strip()
        if candidate.lower() not in {"attempt", "attempts", "login", "logins", "ssh", "from"}:
            usernames.add(candidate)

    for m in _PORT_RE.finditer(combined_text):
        val = int(m.group(1))
        if 1 <= val <= 65535:
            ports.add(val)

    for m in _HOST_RE.finditer(combined_text):
        hosts.add(m.group(1).strip())

    # Also detect host tokens like bastion-01 / workstation-14 / web-prod-1
    for hm in re.findall(r"\b(?:bastion|workstation|server|host|web|db|srv)[-_][a-zA-Z0-9\-]+\b", combined_text, re.IGNORECASE):
        hosts.add(hm)

    if incident.detected_at:
        timestamps.add(incident.detected_at.isoformat())

    for ev in events:
        if ev.source_ip:
            ips.add(ev.source_ip)
        if ev.destination_ip:
            ips.add(ev.destination_ip)
        if ev.port and 1 <= ev.port <= 65535:
            ports.add(ev.port)
        if ev.username:
            usernames.add(ev.username)
        if ev.hostname:
            hosts.add(ev.hostname)
        if ev.timestamp:
            timestamps.add(ev.timestamp.isoformat())

    return ExtractedIndicators(
        ip_addresses=sorted(ips),
        usernames=sorted(usernames),
        ports=sorted(ports),
        timestamps=sorted(timestamps)[:25],
        affected_hosts=sorted(hosts),
    )


def ingest_and_detect_for_incident(
    db: Session,
    incident: Incident,
    *,
    raw_logs: str,
    log_format: str = "auto",
    replace_existing: bool = False,
) -> tuple[list[NormalizedLogEvent], list[DetectionFinding], int, ExtractedIndicators]:
    """Parse untrusted logs, persist normalized events & detections, and extract indicators."""
    parsed_events, neutralized_count = parse_and_normalize_logs(raw_logs, log_format)
    rule_matches = run_detection_rules(parsed_events)
    if neutralized_count > 0:
        injection_refs = [
            ev.event_ref
            for ev in parsed_events
            if "[REDACTED_INJECTION_TOKEN]" in ev.sanitized_message
        ]
        rule_matches.append(
            RuleMatch(
                rule_id="PROMPT_INJECTION_ATTEMPT",
                rule_name="Prompt-Injection Attempt Neutralized in Untrusted Logs",
                timestamp=parsed_events[0].timestamp if parsed_events else None,
                source_ip=next((e.source_ip for e in parsed_events if e.source_ip), None),
                username=None,
                evidence_refs=injection_refs or [parsed_events[0].event_ref],
                severity="medium",
                confidence=0.95,
                mitre_technique_id=None,
                mitre_tactic=None,
                description=(
                    f"Neutralized {neutralized_count} prompt-injection instruction pattern(s) "
                    "embedded inside untrusted security logs before LLM processing."
                ),
            )
        )

    if replace_existing:
        db.execute(
            delete(NormalizedLogEvent).where(NormalizedLogEvent.incident_id == incident.id)
        )
        db.execute(
            delete(DetectionFinding).where(DetectionFinding.incident_id == incident.id)
        )
        db.flush()

    saved_events: list[NormalizedLogEvent] = []
    for ev in parsed_events:
        row = NormalizedLogEvent(
            id=str(uuid.uuid4()),
            incident_id=incident.id,
            event_ref=ev.event_ref,
            log_format=ev.log_format,
            timestamp=ev.timestamp,
            source_ip=ev.source_ip,
            destination_ip=ev.destination_ip,
            port=ev.port,
            username=ev.username,
            hostname=ev.hostname,
            action=ev.action,
            outcome=ev.outcome,
            status_code=ev.status_code,
            event_id=ev.event_id,
            sanitized_message=ev.sanitized_message,
        )
        db.add(row)
        saved_events.append(row)

    saved_findings: list[DetectionFinding] = []
    for match in rule_matches:
        finding_row = DetectionFinding(
            id=str(uuid.uuid4()),
            incident_id=incident.id,
            rule_id=match.rule_id,
            rule_name=match.rule_name,
            timestamp=match.timestamp,
            source_ip=match.source_ip,
            username=match.username,
            evidence_refs=json.dumps(match.evidence_refs),
            severity=match.severity,
            confidence=match.confidence,
            mitre_technique_id=match.mitre_technique_id,
            mitre_tactic=match.mitre_tactic,
            description=match.description,
        )
        db.add(finding_row)
        saved_findings.append(finding_row)

    db.commit()
    for row in saved_events:
        db.refresh(row)
    for finding_row in saved_findings:
        db.refresh(finding_row)

    indicators = extract_indicators(incident=incident, events=parsed_events)
    return saved_events, saved_findings, neutralized_count, indicators


def load_incident_logs_and_detections(
    db: Session,
    incident_id: str,
) -> tuple[list[NormalizedLogEvent], list[DetectionFinding]]:
    """Load persisted normalized log events and detection findings for an incident."""
    events = list(
        db.scalars(
            select(NormalizedLogEvent)
            .where(NormalizedLogEvent.incident_id == incident_id)
            .order_by(NormalizedLogEvent.created_at.asc())
        ).all()
    )
    findings = list(
        db.scalars(
            select(DetectionFinding)
            .where(DetectionFinding.incident_id == incident_id)
            .order_by(DetectionFinding.created_at.asc())
        ).all()
    )
    return events, findings
