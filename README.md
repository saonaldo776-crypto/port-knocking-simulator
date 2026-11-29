# PortKnockSim

## Overview

`PortKnockSim` is a lightweight Python TCP/UDP port-knocking client and listener simulator designed for lab testing and educational security research. It supports configurable multi-step mixed TCP/UDP knock sequences, live loopback or local-network packet simulation, offline event trace replay, timing-window enforcement, brute-force lockout, and structured CSV audit logging using only the Python standard library.

## How It Works

Port knocking conceals a protected action or service behind an ordered sequence of connection attempts across distinct ports. A client sends packets to the configured ports in order; the listener tracks per-source progress and only grants access when the full sequence matches within the permitted time window.

Key mechanics implemented in `PortKnockSim`:

- **Mixed TCP/UDP sequences:** Each step binds both a port number and a transport protocol (`TCP` or `UDP`). Sending traffic to the right port using the wrong protocol fails sequence matching.
- **Timing windows:** When a source IP initiates a valid sequence, the tracker records the timestamp of the first step. All remaining steps must arrive within `timeout_seconds` (overridable via `--window`), or the partial attempt expires with `SEQUENCE_TIMEOUT`.
- **Brute-force detection and lockout:** Invalid knocks and timed-out attempts increment a per-IP failure counter. Reaching `max_failed_attempts` triggers `BRUTE_FORCE_DETECTED` and locks out the source IP for `block_duration_seconds`, during which subsequent knocks are dropped and logged as `BLOCKED`. Completing a valid sequence resets the IP's partial state and failure counter.
- **User-space socket simulation:** Production port-knocking daemons generally inspect packets via raw sockets (`libpcap` / `AF_PACKET`) and alter host firewall rules (`iptables` / `nftables`), requiring root privileges. `PortKnockSim` instead binds standard unprivileged TCP and UDP sockets locally via `selectors.DefaultSelector()` and performs a log-only simulated grant action. This keeps testing safe and cross-platform without administrative privileges or firewall modifications.

## Directory Structure

```text
PortKnockSim/
├── config/
│   └── knock_sequence.json   # Server, client, sequence, and action configuration
├── logs/
│   └── .gitkeep              # Keeps logs/ in version control while ignoring CSV logs
├── tests/
│   ├── sim_input_1.txt       # Offline replay trace (valid sequences, wrong protocol/order, timeout)
│   ├── sim_input_2.txt       # Offline replay trace (brute-force detection and lockout)
│   └── test_portknock.py     # Unit and live loopback integration tests
├── .gitignore
├── portknock_sim.py          # Main CLI, TCP/UDP client, selector server, tracker, and CSV logger
├── README.md
└── requirements.txt
```

## Installation

- **Prerequisites:** Python 3.9 or later.
- **Dependencies:** None. `PortKnockSim` uses only the Python standard library (see `requirements.txt`).

Clone the repository and verify your Python version:

```bash
git clone <repository-url>
cd PortKnockSim
python --version
```

On some Linux and macOS systems, invoke `python3` instead of `python`.

## Usage

### CLI Options

| Flag | Mode | Default | Description |
| --- | --- | --- | --- |
| `--mode {client,server}` | Both | Required | Run as a knock sender (`client`) or listener/replay engine (`server`). |
| `--config PATH` | Both | `config/knock_sequence.json` | Path to the JSON configuration file. |
| `--target HOST` | Client | Config `client.default_target` | Destination IPv4/IPv6 address or hostname. |
| `--bind HOST` | Server | Config `server.bind_host` | Local address to bind TCP/UDP listener sockets on. |
| `--sequence NAME` | Client | Config `client.default_sequence` | Named sequence from the config file to send. |
| `--knocks SPEC` | Client | None | Ad-hoc knock sequence as comma-separated `PORT:PROTO` items (e.g. `7001:TCP,8002:UDP,9003:TCP`). |
| `--delay FLOAT` | Client | Config `client.delay_seconds` | Seconds to wait between consecutive knocks. |
| `--timeout FLOAT` | Client | Config `client.socket_timeout` | Socket timeout in seconds for each knock attempt. |
| `--window FLOAT` | Server | Config `server.timeout_seconds` | Time window in seconds to complete a sequence. |
| `--log PATH` | Both | `logs/results.csv` | Path to the CSV event log file. |
| `--replay PATH` | Server | None | Replay timestamped events from a text file instead of binding live sockets. |
| `--duration FLOAT` | Server | `0` | Auto-stop the live listener after N seconds (`0` runs until `Ctrl+C`). |
| `-v`, `--verbose` | Both | Off | Enable debug-level console logging. |

### CLI Examples

**Start the live listener server** (binds all configured TCP and UDP ports on `127.0.0.1` by default):

```bash
python portknock_sim.py --mode server
```

Optionally override the bind host, sequence window, duration, or verbosity:

```bash
python portknock_sim.py --mode server --bind 127.0.0.1 --window 10 --duration 30 -v
```

**Run the client with a named sequence** (in a second terminal):

```bash
python portknock_sim.py --mode client --target 127.0.0.1 --sequence admin_access --delay 0.3
```

**Send an ad-hoc knock sequence** without editing the configuration file:

```bash
python portknock_sim.py --mode client --target 127.0.0.1 --knocks 7001:TCP,8002:UDP,9003:TCP
```

**Replay an offline simulation trace** without binding network sockets:

```bash
python portknock_sim.py --mode server --replay tests/sim_input_1.txt
```

You can also run the brute-force lockout trace with `--replay tests/sim_input_2.txt` and write output to a custom CSV path using `--log`.

**Run the unit test suite:**

```bash
python -m unittest discover -s tests -v
```

## Configuration Format

`config/knock_sequence.json` defines server thresholds, client defaults, knock sequences, and the simulated grant action:

```json
{
  "server": {
    "bind_host": "127.0.0.1",
    "timeout_seconds": 10.0,
    "max_failed_attempts": 5,
    "block_duration_seconds": 60,
    "socket_timeout": 0.5
  },
  "client": {
    "default_target": "127.0.0.1",
    "default_sequence": "admin_access",
    "delay_seconds": 0.3,
    "socket_timeout": 1.5,
    "udp_payload": "KNOCK"
  },
  "sequences": [
    {
      "name": "admin_access",
      "knocks": [
        {"port": 7001, "protocol": "TCP"},
        {"port": 8002, "protocol": "UDP"},
        {"port": 9003, "protocol": "TCP"}
      ]
    },
    {
      "name": "ssh_access",
      "knocks": [
        {"port": 7101, "protocol": "UDP"},
        {"port": 7102, "protocol": "TCP"},
        {"port": 7103, "protocol": "UDP"},
        {"port": 7104, "protocol": "TCP"}
      ]
    }
  ],
  "action": {
    "type": "log",
    "message": "ACCESS_GRANTED for {ip} via sequence '{sequence}'"
  }
}
```

### Configuration Fields

- **`server.bind_host`**: Local IP address or hostname to bind listener sockets on (`127.0.0.1` keeps traffic on loopback).
- **`server.timeout_seconds`**: Maximum elapsed time in seconds between the first and final step of a sequence.
- **`server.max_failed_attempts`**: Failed or timed-out knock count from a source IP before brute-force lockout activates.
- **`server.block_duration_seconds`**: Duration in seconds that a locked-out IP remains blocked.
- **`server.socket_timeout`**: Selector poll interval in seconds used by the server loop.
- **`client.default_target`**: Target host used when `--target` is not supplied.
- **`client.default_sequence`**: Named sequence used when neither `--sequence` nor `--knocks` is supplied.
- **`client.delay_seconds`**: Delay in seconds inserted between consecutive knocks.
- **`client.socket_timeout`**: Per-packet socket timeout in seconds.
- **`client.udp_payload`**: UTF-8 string sent as the body of each UDP knock datagram.
- **`sequences`**: Array of named sequences. Each `knocks` item takes an integer `port` (`1`–`65535`) and `protocol` (`TCP` or `UDP`). Legacy `"ports": [7001, 8002]` lists are also accepted and default to `TCP`.
- **`action`**: Action executed on sequence completion. Only `"type": "log"` is active; shell or external command execution is intentionally disabled.

## Logging Format

All client and server events are appended to the CSV file given by `--log` (default: `logs/results.csv`). Parent directories and the header row are created automatically on first write, and timestamps use UTC ISO-8601 format.

### CSV Columns

```text
Timestamp,IP,Port,Protocol,Sequence_Step,Status,Details
```

### Status Codes

| Status | Source | Meaning |
| --- | --- | --- |
| `KNOCK_SENT` | Client | Knock packet transmitted (includes closed-port TCP RST responses). |
| `KNOCK_TIMEOUT` | Client | Socket timed out before the knock completed. |
| `KNOCK_ERROR` | Client | Host resolution or socket error prevented sending the knock. |
| `STEP_MATCHED` | Server / Replay | Incoming `(port, protocol)` matched an intermediate step in a configured sequence. |
| `ACCESS_GRANTED` | Server / Replay | Source IP completed a full valid sequence within the timing window. |
| `INVALID_KNOCK` | Server / Replay | Knock did not match a valid sequence prefix or carried an invalid timestamp delta. |
| `SEQUENCE_TIMEOUT` | Server / Replay | Partial sequence exceeded the configured timing window before finishing. |
| `BRUTE_FORCE_DETECTED` | Server / Replay | Source IP reached `max_failed_attempts` and was placed under temporary lockout. |
| `BLOCKED` | Server / Replay | Knock from a locked-out source IP was ignored while the block was active. |

### Sample Log Output

```csv
Timestamp,IP,Port,Protocol,Sequence_Step,Status,Details
2026-01-15T12:00:01+00:00,127.0.0.1,7001,TCP,1/3 (admin_access),STEP_MATCHED,Matched step 1
2026-01-15T12:00:02+00:00,127.0.0.1,8002,UDP,2/3 (admin_access),STEP_MATCHED,Matched step 2
2026-01-15T12:00:03+00:00,127.0.0.1,9003,TCP,3/3 (admin_access),ACCESS_GRANTED,ACCESS_GRANTED for 127.0.0.1 via sequence 'admin_access'
```

## Disclaimer (Educational & Authorized Use Only)

`PortKnockSim` is intended strictly for authorized lab environments, local security testing, and educational demonstrations. Do not transmit knock packets against networks, hosts, or services without explicit authorization from the system owner. This project is a user-space simulator for studying port-knocking mechanics and brute-force mitigation, not a production firewall or access-control daemon.
