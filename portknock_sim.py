#!/usr/bin/env python3
"""PortKnockSim: TCP/UDP port-knocking client, listener, and replay simulator."""

import argparse
from collections import OrderedDict
import csv
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import selectors
import socket
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

LOGGER_NAME = "PortKnockSim"
logger = logging.getLogger(LOGGER_NAME)
if not logger.handlers:
    logger.addHandler(logging.NullHandler())

CSV_HEADER = (
    "Timestamp",
    "IP",
    "Port",
    "Protocol",
    "Sequence_Step",
    "Status",
    "Details",
)

# Client status values
STATUS_KNOCK_SENT = "KNOCK_SENT"
STATUS_KNOCK_TIMEOUT = "KNOCK_TIMEOUT"
STATUS_KNOCK_ERROR = "KNOCK_ERROR"

# Server and replay status values
STATUS_STEP_MATCHED = "STEP_MATCHED"
STATUS_ACCESS_GRANTED = "ACCESS_GRANTED"
STATUS_INVALID_KNOCK = "INVALID_KNOCK"
STATUS_SEQUENCE_TIMEOUT = "SEQUENCE_TIMEOUT"
STATUS_BRUTE_FORCE_DETECTED = "BRUTE_FORCE_DETECTED"
STATUS_BLOCKED = "BLOCKED"

DEFAULT_CONFIG_PATH = "config/knock_sequence.json"
DEFAULT_LOG_PATH = "logs/results.csv"
DEFAULT_MAX_TRACKED_CLIENTS = 10_000
UDP_RECV_BUFFER_SIZE = 1024

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def configure_logging(verbose: bool = False) -> logging.Logger:
    """Attach or update a single console stream handler on the package logger."""
    level = logging.DEBUG if verbose else logging.INFO
    logger.setLevel(logging.DEBUG)

    console_handler: Optional[logging.Handler] = None
    for handler in logger.handlers:
        if getattr(handler, "_portknock_console", False):
            console_handler = handler
            break

    if console_handler is None:
        console_handler = logging.StreamHandler()
        console_handler._portknock_console = True  # type: ignore[attr-defined]
        console_handler.setFormatter(
            logging.Formatter(
                "[%(levelname)s] %(asctime)s - %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        logger.addHandler(console_handler)

    console_handler.setLevel(level)
    return logger


# ---------------------------------------------------------------------------
# Validation & parsing helpers
# ---------------------------------------------------------------------------


def validate_port(value: Any) -> int:
    """Validate that value is an integer TCP/UDP port in 1..65535 (rejecting bool)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Port must be an integer, got {type(value).__name__}: {value!r}")
    if not (1 <= value <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got {value}")
    return value


def validate_protocol(value: Any) -> str:
    """Validate and normalize protocol to uppercase 'TCP' or 'UDP'."""
    if not isinstance(value, str):
        raise ValueError(f"Protocol must be a string, got {type(value).__name__}")
    proto = value.strip().upper()
    if proto not in ("TCP", "UDP"):
        raise ValueError(f"Protocol must be 'TCP' or 'UDP', got {value!r}")
    return proto


def _has_invalid_host_chars(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_ip(value: Any) -> str:
    """Validate an IPv4 or IPv6 address and return its canonical string form."""
    if not isinstance(value, str) or not value or _has_invalid_host_chars(value):
        raise ValueError(f"Invalid IP address: {value!r}")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {value!r}") from exc


def validate_host(value: Any) -> str:
    """Validate an IPv4/IPv6 address or RFC-compliant hostname (<= 253 chars)."""
    if not isinstance(value, str) or not value or _has_invalid_host_chars(value):
        raise ValueError(f"Invalid host: {value!r}")

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass

    if len(value) > 253 or value == "." or value.endswith(".."):
        raise ValueError(f"Invalid hostname: {value!r}")

    host = value[:-1] if value.endswith(".") else value
    if not host or len(host) > 253:
        raise ValueError(f"Invalid hostname: {value!r}")

    labels = host.split(".")
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ValueError(f"Invalid hostname label {label!r} in {value!r}")

    if labels[-1].isdigit():
        raise ValueError(f"Invalid hostname (numeric TLD): {value!r}")

    return value


def validate_positive_float(value: Any, field_name: str) -> float:
    """Validate that value is a finite number strictly greater than zero."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number, got {value!r}")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{field_name} must be > 0, got {value!r}")
    return result


def validate_non_negative_float(value: Any, field_name: str) -> float:
    """Validate that value is a finite number greater than or equal to zero."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number, got {value!r}")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{field_name} must be >= 0, got {value!r}")
    return result


def validate_positive_int(value: Any, field_name: str) -> int:
    """Validate that value is an integer strictly greater than zero."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, got {value!r}")
    if value <= 0:
        raise ValueError(f"{field_name} must be > 0, got {value!r}")
    return value


def normalize_timestamp(ts: Optional[datetime] = None) -> datetime:
    """Return a timezone-aware UTC datetime, treating naive inputs as UTC."""
    if ts is None:
        return datetime.now(timezone.utc)
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def parse_timestamp(ts_str: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(ts_str, str) or not ts_str.strip():
        raise ValueError(f"Invalid timestamp: {ts_str!r}")
    cleaned = ts_str.strip()
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp: {ts_str!r}") from exc
    return normalize_timestamp(parsed)


def format_utc_timestamp(ts: Optional[datetime] = None) -> str:
    """Format a datetime as UTC ISO-8601 with second precision."""
    return normalize_timestamp(ts).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Configuration & data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KnockStep:
    port: int
    protocol: str = "TCP"

    def __post_init__(self) -> None:
        object.__setattr__(self, "port", validate_port(self.port))
        object.__setattr__(self, "protocol", validate_protocol(self.protocol))

    def __str__(self) -> str:
        return f"{self.port}/{self.protocol}"


@dataclass(frozen=True)
class KnockSequence:
    name: str
    knocks: Tuple[KnockStep, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("Sequence name must be a non-empty string")
        object.__setattr__(self, "name", self.name.strip())
        steps = tuple(self.knocks)
        if not steps:
            raise ValueError(f"Sequence '{self.name}' must contain at least one knock")
        if not all(isinstance(step, KnockStep) for step in steps):
            raise ValueError(f"Sequence '{self.name}' contains invalid knock step entries")
        object.__setattr__(self, "knocks", steps)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "KnockSequence":
        """Build a KnockSequence from primary 'knocks' or legacy 'ports' config dict."""
        if not isinstance(data, dict):
            raise ValueError("Sequence entry must be a JSON object")

        name = data.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Sequence entry requires a non-empty 'name'")

        if "knocks" in data:
            raw_knocks = data["knocks"]
            if not isinstance(raw_knocks, list) or not raw_knocks:
                raise ValueError(f"Sequence '{name}' requires a non-empty 'knocks' list")
            steps: List[KnockStep] = []
            for idx, entry in enumerate(raw_knocks):
                if not isinstance(entry, dict) or "port" not in entry or "protocol" not in entry:
                    raise ValueError(
                        f"Sequence '{name}' knock #{idx + 1} must include 'port' and 'protocol'"
                    )
                steps.append(
                    KnockStep(
                        port=validate_port(entry["port"]),
                        protocol=validate_protocol(entry["protocol"]),
                    )
                )
            return cls(name=name, knocks=tuple(steps))

        if "ports" in data:
            raw_ports = data["ports"]
            if not isinstance(raw_ports, list) or not raw_ports:
                raise ValueError(f"Sequence '{name}' requires a non-empty 'ports' list")
            steps = [KnockStep(port=validate_port(p), protocol="TCP") for p in raw_ports]
            return cls(name=name, knocks=tuple(steps))

        raise ValueError(f"Sequence '{name}' must define 'knocks' or 'ports'")


def parse_knocks_spec(spec: str, name: str = "custom") -> KnockSequence:
    """Parse an ad-hoc knock specification such as '7001:TCP,8002:UDP,9003:TCP'."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError("Knock specification must not be empty")

    steps: List[KnockStep] = []
    for raw_token in spec.split(","):
        token = raw_token.strip()
        if not token:
            raise ValueError(f"Empty knock entry in specification: {spec!r}")
        parts = [part.strip() for part in token.split(":")]
        if len(parts) == 1:
            port_str, proto_str = parts[0], "TCP"
        elif len(parts) == 2 and parts[0] and parts[1]:
            port_str, proto_str = parts[0], parts[1]
        else:
            raise ValueError(f"Invalid knock token {token!r}; expected PORT:PROTOCOL")

        if not (port_str.isascii() and port_str.isdigit()):
            raise ValueError(f"Invalid port {port_str!r} in knock token {token!r}")
        steps.append(KnockStep(port=validate_port(int(port_str)), protocol=proto_str))

    return KnockSequence(name=name, knocks=tuple(steps))


@dataclass(frozen=True)
class ServerConfig:
    bind_host: str = "127.0.0.1"
    timeout_seconds: float = 10.0
    max_failed_attempts: int = 5
    block_duration_seconds: float = 60.0
    socket_timeout: float = 0.5

    def __post_init__(self) -> None:
        object.__setattr__(self, "bind_host", validate_host(self.bind_host))
        object.__setattr__(
            self,
            "timeout_seconds",
            validate_positive_float(self.timeout_seconds, "server.timeout_seconds"),
        )
        object.__setattr__(
            self,
            "max_failed_attempts",
            validate_positive_int(self.max_failed_attempts, "server.max_failed_attempts"),
        )
        object.__setattr__(
            self,
            "block_duration_seconds",
            validate_positive_float(
                self.block_duration_seconds, "server.block_duration_seconds"
            ),
        )
        object.__setattr__(
            self,
            "socket_timeout",
            validate_positive_float(self.socket_timeout, "server.socket_timeout"),
        )


@dataclass(frozen=True)
class ClientConfig:
    default_target: str = "127.0.0.1"
    default_sequence: Optional[str] = None
    delay_seconds: float = 0.3
    socket_timeout: float = 1.5
    udp_payload: str = "KNOCK"

    def __post_init__(self) -> None:
        object.__setattr__(self, "default_target", validate_host(self.default_target))
        if self.default_sequence is not None:
            if not isinstance(self.default_sequence, str) or not self.default_sequence.strip():
                raise ValueError("client.default_sequence must be a non-empty string")
            object.__setattr__(self, "default_sequence", self.default_sequence.strip())
        object.__setattr__(
            self,
            "delay_seconds",
            validate_non_negative_float(self.delay_seconds, "client.delay_seconds"),
        )
        object.__setattr__(
            self,
            "socket_timeout",
            validate_positive_float(self.socket_timeout, "client.socket_timeout"),
        )
        if not isinstance(self.udp_payload, str):
            raise ValueError("client.udp_payload must be a string")


@dataclass(frozen=True)
class ActionConfig:
    type: str = "log"
    message: str = "ACCESS_GRANTED for {ip} via sequence '{sequence}'"

    def __post_init__(self) -> None:
        if not isinstance(self.type, str) or not self.type.strip():
            raise ValueError("action.type must be a non-empty string")
        object.__setattr__(self, "type", self.type.strip().lower())
        if not isinstance(self.message, str):
            raise ValueError("action.message must be a string")


@dataclass(frozen=True)
class AppConfig:
    server: ServerConfig
    client: ClientConfig
    sequences: Tuple[KnockSequence, ...]
    action: ActionConfig

    def get_sequence(self, name: str) -> KnockSequence:
        for seq in self.sequences:
            if seq.name == name:
                return seq
        available = ", ".join(seq.name for seq in self.sequences)
        raise KeyError(f"Unknown sequence '{name}'. Available: {available}")


def load_config(path: str) -> AppConfig:
    """Load and strictly validate a JSON configuration file."""
    config_path = Path(path)
    with config_path.open("r", encoding="utf-8") as fh:
        raw = json.load(fh)

    if not isinstance(raw, dict):
        raise ValueError("Configuration root must be a JSON object")

    raw_server = raw.get("server", {})
    if not isinstance(raw_server, dict):
        raise ValueError("'server' section must be a JSON object")

    server_cfg = ServerConfig(
        bind_host=raw_server.get("bind_host", "127.0.0.1"),
        timeout_seconds=raw_server.get("timeout_seconds", raw.get("timeout_seconds", 10.0)),
        max_failed_attempts=raw_server.get(
            "max_failed_attempts", raw.get("max_retries", 5)
        ),
        block_duration_seconds=raw_server.get("block_duration_seconds", 60.0),
        socket_timeout=raw_server.get("socket_timeout", 0.5),
    )

    raw_client = raw.get("client", {})
    if not isinstance(raw_client, dict):
        raise ValueError("'client' section must be a JSON object")

    client_cfg = ClientConfig(
        default_target=raw_client.get("default_target", "127.0.0.1"),
        default_sequence=raw_client.get("default_sequence"),
        delay_seconds=raw_client.get("delay_seconds", 0.3),
        socket_timeout=raw_client.get("socket_timeout", 1.5),
        udp_payload=raw_client.get("udp_payload", "KNOCK"),
    )

    raw_sequences = raw.get("sequences")
    if not isinstance(raw_sequences, list) or not raw_sequences:
        raise ValueError("Configuration requires a non-empty 'sequences' list")

    sequences: List[KnockSequence] = []
    seen_names = set()
    for entry in raw_sequences:
        seq = KnockSequence.from_dict(entry)
        if seq.name in seen_names:
            raise ValueError(f"Duplicate sequence name in configuration: '{seq.name}'")
        seen_names.add(seq.name)
        sequences.append(seq)

    raw_action = raw.get("action", {})
    if not isinstance(raw_action, dict):
        raise ValueError("'action' section must be a JSON object")

    action_cfg = ActionConfig(
        type=raw_action.get("type", "log"),
        message=raw_action.get(
            "message", "ACCESS_GRANTED for {ip} via sequence '{sequence}'"
        ),
    )

    return AppConfig(
        server=server_cfg,
        client=client_cfg,
        sequences=tuple(sequences),
        action=action_cfg,
    )


# ---------------------------------------------------------------------------
# Structured CSV logging
# ---------------------------------------------------------------------------


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t")


def _sanitize_csv_cell(value: Any, *, allow_bare_dash: bool = False) -> Any:
    """Neutralize CSV newlines and spreadsheet formula prefixes."""
    if not isinstance(value, str):
        return value
    cleaned = value.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if allow_bare_dash and cleaned == "-":
        return cleaned
    if (
        cleaned[:1] in _CSV_FORMULA_PREFIXES
        or cleaned.lstrip(" ")[:1] in _CSV_FORMULA_PREFIXES
        or cleaned.lstrip()[:1] in _CSV_FORMULA_PREFIXES
    ):
        return "'" + cleaned
    return cleaned


class EventLogger:
    """Thread-safe structured CSV event writer with lazy directory creation."""

    def __init__(self, log_path: str = DEFAULT_LOG_PATH) -> None:
        self.log_path = Path(log_path)
        self._lock = threading.Lock()

    def log_event(
        self,
        ip: str,
        port: int,
        protocol: str,
        sequence_step: str,
        status: str,
        details: str = "",
        timestamp: Optional[datetime] = None,
    ) -> str:
        ts_str = format_utc_timestamp(timestamp)
        row = [
            _sanitize_csv_cell(ts_str),
            _sanitize_csv_cell(ip),
            port,
            _sanitize_csv_cell(protocol),
            _sanitize_csv_cell(sequence_step, allow_bare_dash=True),
            _sanitize_csv_cell(status),
            _sanitize_csv_cell(details),
        ]

        with self._lock:
            parent = self.log_path.parent
            if str(parent) not in ("", "."):
                parent.mkdir(parents=True, exist_ok=True)
            write_header = not self.log_path.exists() or self.log_path.stat().st_size == 0
            with self.log_path.open("a", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                if write_header:
                    writer.writerow(CSV_HEADER)
                writer.writerow(row)

        return ts_str


# ---------------------------------------------------------------------------
# Sequence tracker & brute-force detection
# ---------------------------------------------------------------------------


@dataclass
class ClientState:
    ip: str
    events: List[Tuple[KnockStep, datetime]] = field(default_factory=list)
    failed_attempts: int = 0
    blocked_until: Optional[datetime] = None
    last_seen: Optional[datetime] = None


@dataclass(frozen=True)
class KnockResult:
    timestamp: datetime
    ip: str
    port: int
    protocol: str
    sequence_step: str
    status: str
    details: str
    matched_sequence: Optional[str] = None


class KnockTracker:
    """Thread-safe sequence matcher with timing window and brute-force lockout."""

    def __init__(
        self,
        sequences: Sequence[KnockSequence],
        timeout_seconds: float = 10.0,
        max_failed_attempts: int = 5,
        block_duration_seconds: float = 60.0,
        action_config: Optional[ActionConfig] = None,
        event_logger: Optional[EventLogger] = None,
        max_tracked_clients: int = DEFAULT_MAX_TRACKED_CLIENTS,
    ) -> None:
        if not sequences:
            raise ValueError("KnockTracker requires at least one KnockSequence")
        self.sequences: Tuple[KnockSequence, ...] = tuple(sequences)
        self.timeout_seconds = validate_positive_float(timeout_seconds, "timeout_seconds")
        self.max_failed_attempts = validate_positive_int(
            max_failed_attempts, "max_failed_attempts"
        )
        self.block_duration_seconds = validate_positive_float(
            block_duration_seconds, "block_duration_seconds"
        )
        self.action_config = action_config or ActionConfig()
        self.event_logger = event_logger
        self.max_tracked_clients = validate_positive_int(
            max_tracked_clients, "max_tracked_clients"
        )
        self._states: "OrderedDict[str, ClientState]" = OrderedDict()
        self._lock = threading.Lock()

    @property
    def tracked_client_count(self) -> int:
        with self._lock:
            return len(self._states)

    def _get_or_create_state(self, ip: str, now: datetime) -> ClientState:
        state = self._states.get(ip)
        if state is not None:
            self._states.move_to_end(ip)
            if state.last_seen is None or now > state.last_seen:
                state.last_seen = now
            return state

        while len(self._states) >= self.max_tracked_clients:
            evict_key = None
            for key, candidate in self._states.items():
                if candidate.blocked_until is None or now >= candidate.blocked_until:
                    evict_key = key
                    break
            if evict_key is None:
                self._states.popitem(last=False)
            else:
                del self._states[evict_key]

        state = ClientState(ip=ip, last_seen=now)
        self._states[ip] = state
        return state

    def _record(
        self,
        ts: datetime,
        ip: str,
        step: KnockStep,
        sequence_step: str,
        status: str,
        details: str,
        matched_sequence: Optional[str] = None,
        log_level: int = logging.INFO,
    ) -> KnockResult:
        logger.log(
            log_level,
            "%s | %s -> %s | step=%s | %s",
            status,
            ip,
            step,
            sequence_step,
            details,
        )
        if self.event_logger is not None:
            self.event_logger.log_event(
                ip=ip,
                port=step.port,
                protocol=step.protocol,
                sequence_step=sequence_step,
                status=status,
                details=details,
                timestamp=ts,
            )
        return KnockResult(
            timestamp=ts,
            ip=ip,
            port=step.port,
            protocol=step.protocol,
            sequence_step=sequence_step,
            status=status,
            details=details,
            matched_sequence=matched_sequence,
        )

    def _match_sequences(
        self, candidate: List[KnockStep]
    ) -> Tuple[List[KnockSequence], List[KnockSequence]]:
        full_matches: List[KnockSequence] = []
        prefix_matches: List[KnockSequence] = []
        n = len(candidate)
        for seq in self.sequences:
            if len(seq.knocks) == n and list(seq.knocks) == candidate:
                full_matches.append(seq)
            elif len(seq.knocks) > n and list(seq.knocks[:n]) == candidate:
                prefix_matches.append(seq)
        return full_matches, prefix_matches

    @staticmethod
    def _format_prefix_step(step_index: int, matches: Sequence[KnockSequence]) -> str:
        if len(matches) == 1:
            seq = matches[0]
            return f"{step_index}/{len(seq.knocks)} ({seq.name})"
        names = ", ".join(seq.name for seq in matches)
        return f"{step_index}/{len(matches[0].knocks)} ({names})"

    def _trigger_action(self, ip: str, sequence_name: str) -> str:
        if self.action_config.type == "log":
            return (
                self.action_config.message.replace("{ip}", ip).replace(
                    "{sequence}", sequence_name
                )
            )
        if self.action_config.type == "script":
            logger.warning(
                "Action type 'script' is disabled in simulation mode; granting log-only access for %s (%s)",
                ip,
                sequence_name,
            )
            return (
                f"ACCESS_GRANTED for {ip} via sequence '{sequence_name}' "
                "(script execution disabled)"
            )
        logger.warning(
            "Unsupported action type '%s'; falling back to log-only grant",
            self.action_config.type,
        )
        return f"ACCESS_GRANTED for {ip} via sequence '{sequence_name}'"

    def _apply_failure(
        self,
        state: ClientState,
        ts: datetime,
        ip: str,
        step: KnockStep,
        reason: str,
        allow_restart: bool = False,
    ) -> KnockResult:
        state.failed_attempts += 1
        if state.failed_attempts >= self.max_failed_attempts:
            state.events.clear()
            block_anchor = max(ts, state.last_seen) if state.last_seen is not None else ts
            state.blocked_until = block_anchor + timedelta(
                seconds=self.block_duration_seconds
            )
            details = (
                f"Reached {state.failed_attempts} failed attempts; "
                f"blocked for {self.block_duration_seconds:g}s"
            )
            return self._record(
                ts,
                ip,
                step,
                "-",
                STATUS_BRUTE_FORCE_DETECTED,
                details,
                log_level=logging.WARNING,
            )

        details = f"{reason} (attempt {state.failed_attempts}/{self.max_failed_attempts})"
        if allow_restart:
            _, restart_prefixes = self._match_sequences([step])
            if restart_prefixes:
                state.events = [(step, ts)]
                restart_label = self._format_prefix_step(1, restart_prefixes)
                details = f"{details}; restarted at {restart_label}"

        return self._record(
            ts,
            ip,
            step,
            "-",
            STATUS_INVALID_KNOCK,
            details,
            log_level=logging.WARNING,
        )

    def process_knock(
        self,
        src_ip: str,
        port: int,
        protocol: str,
        timestamp: Optional[datetime] = None,
    ) -> KnockResult:
        """Process a single knock event and update client state."""
        ip = validate_ip(src_ip)
        step = KnockStep(port=validate_port(port), protocol=validate_protocol(protocol))
        ts = normalize_timestamp(timestamp)

        with self._lock:
            state = self._get_or_create_state(ip, ts)

            # 1. Check active lockout first
            if state.blocked_until is not None:
                if ts < state.blocked_until:
                    remaining = (state.blocked_until - ts).total_seconds()
                    return self._record(
                        ts,
                        ip,
                        step,
                        "-",
                        STATUS_BLOCKED,
                        f"IP blocked for {remaining:.1f}s more",
                        log_level=logging.WARNING,
                    )
                state.blocked_until = None
                state.failed_attempts = 0
                state.events.clear()

            # 2. Validate timing window against any in-progress sequence
            if state.events:
                first_ts = state.events[0][1]
                last_ts = state.events[-1][1]
                elapsed_from_first = (ts - first_ts).total_seconds()
                elapsed_from_last = (ts - last_ts).total_seconds()

                if elapsed_from_first < 0 or elapsed_from_last < 0:
                    return self._apply_failure(
                        state,
                        ts,
                        ip,
                        step,
                        reason="Out-of-order timestamp (negative delta)",
                        allow_restart=False,
                    )

                if elapsed_from_first > self.timeout_seconds:
                    state.events.clear()
                    state.failed_attempts += 1
                    timeout_details = (
                        f"Window expired ({elapsed_from_first:.1f}s > "
                        f"{self.timeout_seconds:.1f}s)"
                    )

                    if state.failed_attempts >= self.max_failed_attempts:
                        block_anchor = (
                            max(ts, state.last_seen)
                            if state.last_seen is not None
                            else ts
                        )
                        state.blocked_until = block_anchor + timedelta(
                            seconds=self.block_duration_seconds
                        )
                        self._record(
                            ts,
                            ip,
                            step,
                            "-",
                            STATUS_SEQUENCE_TIMEOUT,
                            timeout_details,
                            log_level=logging.WARNING,
                        )
                        return self._record(
                            ts,
                            ip,
                            step,
                            "-",
                            STATUS_BRUTE_FORCE_DETECTED,
                            (
                                f"Reached {state.failed_attempts} failed attempts; "
                                f"blocked for {self.block_duration_seconds:g}s"
                            ),
                            log_level=logging.WARNING,
                        )

                    full_single, prefix_single = self._match_sequences([step])
                    if prefix_single:
                        state.events = [(step, ts)]
                        restart_label = self._format_prefix_step(1, prefix_single)
                        timeout_details = (
                            f"{timeout_details}; restarted at {restart_label}"
                        )
                    elif full_single:
                        # Single-step sequence completes immediately after prior timeout
                        self._record(
                            ts,
                            ip,
                            step,
                            "-",
                            STATUS_SEQUENCE_TIMEOUT,
                            timeout_details,
                            log_level=logging.WARNING,
                        )
                        matched = full_single[0]
                        action_msg = self._trigger_action(ip, matched.name)
                        state.events.clear()
                        state.failed_attempts = 0
                        return self._record(
                            ts,
                            ip,
                            step,
                            f"1/1 ({matched.name})",
                            STATUS_ACCESS_GRANTED,
                            action_msg,
                            matched_sequence=matched.name,
                        )

                    return self._record(
                        ts,
                        ip,
                        step,
                        "-",
                        STATUS_SEQUENCE_TIMEOUT,
                        timeout_details,
                        log_level=logging.WARNING,
                    )

            # 3. Evaluate (port, protocol) prefix across all configured sequences
            had_partial = bool(state.events)
            candidate = [ev_step for ev_step, _ in state.events] + [step]
            full_matches, prefix_matches = self._match_sequences(candidate)

            if full_matches:
                matched = full_matches[0]
                step_label = f"{len(matched.knocks)}/{len(matched.knocks)} ({matched.name})"
                action_msg = self._trigger_action(ip, matched.name)
                state.events.clear()
                state.failed_attempts = 0
                state.blocked_until = None
                return self._record(
                    ts,
                    ip,
                    step,
                    step_label,
                    STATUS_ACCESS_GRANTED,
                    action_msg,
                    matched_sequence=matched.name,
                )

            if prefix_matches:
                state.events.append((step, ts))
                step_label = self._format_prefix_step(len(candidate), prefix_matches)
                return self._record(
                    ts,
                    ip,
                    step,
                    step_label,
                    STATUS_STEP_MATCHED,
                    f"Matched step {len(candidate)}",
                )

            # 4. Mismatch
            state.events.clear()
            reason = "Sequence broken" if had_partial else "Unexpected knock"
            return self._apply_failure(
                state,
                ts,
                ip,
                step,
                reason=reason,
                allow_restart=had_partial,
            )


# ---------------------------------------------------------------------------
# Server & replay mode
# ---------------------------------------------------------------------------


class PortKnockServer:
    """TCP/UDP selector-based knock listener and offline replay runner."""

    def __init__(
        self,
        config: AppConfig,
        event_logger: Optional[EventLogger] = None,
        bind_host: Optional[str] = None,
        window_seconds: Optional[float] = None,
    ) -> None:
        self.config = config
        self.bind_host = (
            validate_host(bind_host) if bind_host is not None else config.server.bind_host
        )
        self.timeout_seconds = (
            validate_positive_float(window_seconds, "window")
            if window_seconds is not None
            else config.server.timeout_seconds
        )
        self.socket_timeout = config.server.socket_timeout
        self.event_logger = event_logger or EventLogger(DEFAULT_LOG_PATH)
        self.tracker = KnockTracker(
            sequences=config.sequences,
            timeout_seconds=self.timeout_seconds,
            max_failed_attempts=config.server.max_failed_attempts,
            block_duration_seconds=config.server.block_duration_seconds,
            action_config=config.action,
            event_logger=self.event_logger,
        )
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._bound_endpoints: List[Tuple[int, str]] = []

    @property
    def bound_endpoints(self) -> List[Tuple[int, str]]:
        return list(self._bound_endpoints)

    def wait_until_ready(self, timeout: float = 5.0) -> bool:
        return self._ready_event.wait(timeout=timeout)

    def stop(self) -> None:
        self._stop_event.set()

    def _collect_unique_endpoints(self) -> List[Tuple[int, str]]:
        endpoints: List[Tuple[int, str]] = []
        seen = set()
        for seq in self.config.sequences:
            for step in seq.knocks:
                key = (step.port, step.protocol)
                if key not in seen:
                    seen.add(key)
                    endpoints.append(key)
        return endpoints

    def _bind_socket(self, port: int, protocol: str) -> socket.socket:
        sock_type = socket.SOCK_STREAM if protocol == "TCP" else socket.SOCK_DGRAM
        infos = socket.getaddrinfo(
            self.bind_host,
            port,
            socket.AF_UNSPEC,
            sock_type,
            0,
            socket.AI_PASSIVE,
        )
        if not infos:
            raise OSError(f"Unable to resolve bind address {self.bind_host!r}")

        family, resolved_type, proto, _, sockaddr = infos[0]
        sock = socket.socket(family, resolved_type, proto)
        try:
            # Skip SO_REUSEADDR on Windows to avoid dual-bind port-hijack semantics.
            if os.name != "nt":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(sockaddr)
            if protocol == "TCP":
                sock.listen(16)
            sock.setblocking(False)
        except OSError:
            sock.close()
            raise
        return sock

    def start_listening(self, duration: float = 0.0) -> None:
        """Bind all configured TCP/UDP knock ports and listen until stopped or expired."""
        duration = validate_non_negative_float(duration, "duration")
        self._stop_event.clear()
        self._ready_event.clear()

        endpoints = self._collect_unique_endpoints()
        selector = selectors.DefaultSelector()
        bound_sockets: List[socket.socket] = []

        try:
            for port, protocol in endpoints:
                try:
                    sock = self._bind_socket(port, protocol)
                except OSError as exc:
                    logger.error(
                        "Failed to bind %s %s:%d: %s",
                        protocol,
                        self.bind_host,
                        port,
                        exc,
                    )
                    raise
                bound_sockets.append(sock)
                selector.register(sock, selectors.EVENT_READ, data=(port, protocol))

            self._bound_endpoints = list(endpoints)
            self._ready_event.set()

            endpoint_summary = ", ".join(f"{port}/{proto}" for port, proto in endpoints)
            logger.info(
                "Listening on %s [%s] (window=%.1fs, max_failed=%d, block=%.0fs)",
                self.bind_host,
                endpoint_summary,
                self.timeout_seconds,
                self.config.server.max_failed_attempts,
                self.config.server.block_duration_seconds,
            )

            deadline = (time.monotonic() + duration) if duration > 0 else None
            while not self._stop_event.is_set():
                poll_timeout = min(self.socket_timeout, 0.5)
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        logger.info("Duration limit reached (%.1fs); stopping server.", duration)
                        break
                    poll_timeout = min(poll_timeout, remaining)

                events = selector.select(timeout=max(poll_timeout, 0.01))
                for key, _ in events:
                    sock = key.fileobj
                    port, protocol = key.data
                    if protocol == "TCP":
                        try:
                            conn, addr = sock.accept()
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError as exc:
                            logger.warning("TCP accept error on port %d: %s", port, exc)
                            continue
                        with conn:
                            src_ip = addr[0]
                        self.tracker.process_knock(src_ip, port, "TCP")
                    else:
                        try:
                            _, addr = sock.recvfrom(UDP_RECV_BUFFER_SIZE)
                        except (BlockingIOError, InterruptedError, ConnectionResetError):
                            continue
                        except OSError as exc:
                            logger.warning("UDP recv error on port %d: %s", port, exc)
                            continue
                        self.tracker.process_knock(addr[0], port, "UDP")
        except KeyboardInterrupt:
            logger.info("Server interrupted by user; shutting down.")
        finally:
            self._ready_event.clear()
            for sock in bound_sockets:
                try:
                    selector.unregister(sock)
                except Exception:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
            selector.close()
            self._bound_endpoints = []
            logger.info("Server stopped.")

    def run_replay(self, replay_path: str) -> List[KnockResult]:
        """Replay timestamped knock events from a text file without binding sockets."""
        path = Path(replay_path)
        logger.info("Replaying knock events from %s", path)
        results: List[KnockResult] = []

        with path.open("r", encoding="utf-8") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue

                parts = [part.strip() for part in line.split(",")]
                if len(parts) != 4:
                    logger.warning(
                        "Skipping malformed replay line %d (expected 4 fields): %s",
                        lineno,
                        line,
                    )
                    continue

                ts_str, ip_str, port_str, proto_str = parts
                try:
                    timestamp = parse_timestamp(ts_str)
                    src_ip = validate_ip(ip_str)
                    if not (port_str.isascii() and port_str.isdigit()):
                        raise ValueError(f"Invalid port: {port_str!r}")
                    port = validate_port(int(port_str))
                    protocol = validate_protocol(proto_str)
                except ValueError as exc:
                    logger.warning("Skipping invalid replay line %d: %s (%s)", lineno, line, exc)
                    continue

                results.append(
                    self.tracker.process_knock(src_ip, port, protocol, timestamp=timestamp)
                )

        logger.info("Replay completed (%d events processed).", len(results))
        return results


# ---------------------------------------------------------------------------
# Client mode
# ---------------------------------------------------------------------------


class PortKnockClient:
    """TCP/UDP port-knocking client with IPv4/IPv6 resolution and CSV logging."""

    def __init__(
        self,
        target: str,
        delay_seconds: float = 0.3,
        socket_timeout: float = 1.5,
        udp_payload: str = "KNOCK",
        event_logger: Optional[EventLogger] = None,
    ) -> None:
        self.target = validate_host(target)
        self.delay_seconds = validate_non_negative_float(delay_seconds, "delay_seconds")
        self.socket_timeout = validate_positive_float(socket_timeout, "socket_timeout")
        if not isinstance(udp_payload, str):
            raise ValueError("udp_payload must be a string")
        self.udp_payload = udp_payload.encode("utf-8")
        self.event_logger = event_logger or EventLogger(DEFAULT_LOG_PATH)

    def _resolve_target(self, first_step: KnockStep) -> Tuple[int, str]:
        sock_type = socket.SOCK_STREAM if first_step.protocol == "TCP" else socket.SOCK_DGRAM
        infos = socket.getaddrinfo(self.target, first_step.port, socket.AF_UNSPEC, sock_type)
        if not infos:
            raise socket.gaierror(f"No address records returned for {self.target!r}")
        family, _, _, _, sockaddr = infos[0]
        return family, sockaddr[0]

    def _log_step(
        self,
        ip: str,
        step: KnockStep,
        step_label: str,
        status: str,
        details: str,
        log_level: int = logging.INFO,
    ) -> KnockResult:
        now = datetime.now(timezone.utc)
        logger.log(
            log_level,
            "%s | %s -> %s | step=%s | %s",
            status,
            ip,
            step,
            step_label,
            details,
        )
        self.event_logger.log_event(
            ip=ip,
            port=step.port,
            protocol=step.protocol,
            sequence_step=step_label,
            status=status,
            details=details,
            timestamp=now,
        )
        return KnockResult(
            timestamp=now,
            ip=ip,
            port=step.port,
            protocol=step.protocol,
            sequence_step=step_label,
            status=status,
            details=details,
        )

    def _send_single_knock(
        self, family: int, resolved_ip: str, step: KnockStep, step_label: str
    ) -> KnockResult:
        sock_type = socket.SOCK_STREAM if step.protocol == "TCP" else socket.SOCK_DGRAM
        try:
            infos = socket.getaddrinfo(
                resolved_ip,
                step.port,
                family,
                sock_type,
                0,
                socket.AI_NUMERICHOST,
            )
            _, resolved_type, proto, _, sockaddr = infos[0]
        except OSError as exc:
            return self._log_step(
                resolved_ip,
                step,
                step_label,
                STATUS_KNOCK_ERROR,
                f"Address preparation failed: {exc}",
                log_level=logging.ERROR,
            )

        if step.protocol == "TCP":
            try:
                with socket.socket(family, resolved_type, proto) as sock:
                    sock.settimeout(self.socket_timeout)
                    sock.connect(sockaddr)
                return self._log_step(
                    resolved_ip,
                    step,
                    step_label,
                    STATUS_KNOCK_SENT,
                    "TCP connection established",
                )
            except ConnectionRefusedError:
                return self._log_step(
                    resolved_ip,
                    step,
                    step_label,
                    STATUS_KNOCK_SENT,
                    "TCP RST received (closed port)",
                )
            except (TimeoutError, socket.timeout):
                return self._log_step(
                    resolved_ip,
                    step,
                    step_label,
                    STATUS_KNOCK_TIMEOUT,
                    f"TCP connect timed out after {self.socket_timeout:g}s",
                    log_level=logging.WARNING,
                )
            except OSError as exc:
                return self._log_step(
                    resolved_ip,
                    step,
                    step_label,
                    STATUS_KNOCK_ERROR,
                    f"TCP error: {exc}",
                    log_level=logging.ERROR,
                )

        try:
            with socket.socket(family, resolved_type, proto) as sock:
                sock.settimeout(self.socket_timeout)
                sent_bytes = sock.sendto(self.udp_payload, sockaddr)
            return self._log_step(
                resolved_ip,
                step,
                step_label,
                STATUS_KNOCK_SENT,
                f"UDP datagram sent ({sent_bytes} bytes)",
            )
        except (TimeoutError, socket.timeout):
            return self._log_step(
                resolved_ip,
                step,
                step_label,
                STATUS_KNOCK_TIMEOUT,
                f"UDP send timed out after {self.socket_timeout:g}s",
                log_level=logging.WARNING,
            )
        except OSError as exc:
            return self._log_step(
                resolved_ip,
                step,
                step_label,
                STATUS_KNOCK_ERROR,
                f"UDP error: {exc}",
                log_level=logging.ERROR,
            )

    def send_sequence(self, sequence: KnockSequence) -> List[KnockResult]:
        """Resolve target and transmit all knocks in sequence with inter-knock delay."""
        total = len(sequence.knocks)
        try:
            family, resolved_ip = self._resolve_target(sequence.knocks[0])
        except socket.gaierror as exc:
            first_step = sequence.knocks[0]
            step_label = f"1/{total} ({sequence.name})"
            result = self._log_step(
                self.target,
                first_step,
                step_label,
                STATUS_KNOCK_ERROR,
                f"Failed to resolve host '{self.target}': {exc}",
                log_level=logging.ERROR,
            )
            return [result]

        logger.info(
            "Sending sequence '%s' (%d steps) to %s (%s), delay=%.2fs",
            sequence.name,
            total,
            self.target,
            resolved_ip,
            self.delay_seconds,
        )

        results: List[KnockResult] = []
        for idx, step in enumerate(sequence.knocks, start=1):
            step_label = f"{idx}/{total} ({sequence.name})"
            results.append(self._send_single_knock(family, resolved_ip, step, step_label))
            if idx < total and self.delay_seconds > 0:
                time.sleep(self.delay_seconds)

        return results


# ---------------------------------------------------------------------------
# CLI interface
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portknock_sim.py",
        description="TCP/UDP port-knocking client, live listener, and replay simulator.",
    )
    parser.add_argument(
        "--mode",
        required=True,
        choices=("client", "server"),
        help="Operating mode: send knocks ('client') or listen/replay ('server').",
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        help=f"Path to JSON configuration file (default: {DEFAULT_CONFIG_PATH}).",
    )
    parser.add_argument(
        "--target",
        default=None,
        help="Target IP or hostname for client mode (overrides client.default_target).",
    )
    parser.add_argument(
        "--bind",
        default=None,
        help="Bind IP or hostname for server mode (overrides server.bind_host).",
    )
    parser.add_argument(
        "--sequence",
        default=None,
        help="Named sequence for client mode (overrides client.default_sequence).",
    )
    parser.add_argument(
        "--knocks",
        default=None,
        help="Ad-hoc knock sequence for client mode, e.g. '7001:TCP,8002:UDP,9003:TCP'.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=None,
        help="Seconds to sleep between knocks in client mode (overrides client.delay_seconds).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Socket timeout in seconds for client mode (overrides client.socket_timeout).",
    )
    parser.add_argument(
        "--window",
        type=float,
        default=None,
        help="Sequence timing window in seconds for server mode (overrides server.timeout_seconds).",
    )
    parser.add_argument(
        "--log",
        default=DEFAULT_LOG_PATH,
        help=f"Path to structured CSV event log (default: {DEFAULT_LOG_PATH}).",
    )
    parser.add_argument(
        "--replay",
        default=None,
        help="Replay knock events from a text file in server mode instead of binding sockets.",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Auto-stop server after N seconds (0 runs until Ctrl+C).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug console logging.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(verbose=args.verbose)

    try:
        config = load_config(args.config)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        logger.error("Configuration error (%s): %s", args.config, exc)
        return 1

    event_logger = EventLogger(args.log)

    if args.mode == "client":
        try:
            target = args.target if args.target is not None else config.client.default_target
            delay = args.delay if args.delay is not None else config.client.delay_seconds
            timeout = (
                args.timeout if args.timeout is not None else config.client.socket_timeout
            )

            if args.knocks is not None:
                sequence = parse_knocks_spec(args.knocks)
            else:
                seq_name = (
                    args.sequence
                    if args.sequence is not None
                    else (config.client.default_sequence or config.sequences[0].name)
                )
                sequence = config.get_sequence(seq_name)

            client = PortKnockClient(
                target=target,
                delay_seconds=delay,
                socket_timeout=timeout,
                udp_payload=config.client.udp_payload,
                event_logger=event_logger,
            )
        except (ValueError, KeyError) as exc:
            logger.error("Invalid client options: %s", exc)
            return 2

        results = client.send_sequence(sequence)
        if any(res.status == STATUS_KNOCK_ERROR for res in results):
            return 1
        return 0

    # Server mode
    try:
        duration = validate_non_negative_float(args.duration, "duration")
        server = PortKnockServer(
            config=config,
            event_logger=event_logger,
            bind_host=args.bind,
            window_seconds=args.window,
        )
    except ValueError as exc:
        logger.error("Invalid server options: %s", exc)
        return 2

    if args.replay is not None:
        try:
            server.run_replay(args.replay)
        except (OSError, UnicodeDecodeError) as exc:
            logger.error("Replay failed (%s): %s", args.replay, exc)
            return 1
        return 0

    try:
        server.start_listening(duration=duration)
    except OSError as exc:
        logger.error("Server failed: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
