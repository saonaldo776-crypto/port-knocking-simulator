"""Unit and integration tests for PortKnockSim."""

import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

import portknock_sim as pks

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = REPO_ROOT / "config" / "knock_sequence.json"
SIM_INPUT_1 = REPO_ROOT / "tests" / "sim_input_1.txt"
SIM_INPUT_2 = REPO_ROOT / "tests" / "sim_input_2.txt"


def _read_csv_rows(path: Path):
    with path.open("r", newline="", encoding="utf-8") as fh:
        return list(csv.reader(fh))


def _allocate_free_port(protocol: str, exclude=None) -> int:
    exclude = set(exclude or ())
    sock_type = socket.SOCK_STREAM if protocol == "TCP" else socket.SOCK_DGRAM
    for _ in range(32):
        with socket.socket(socket.AF_INET, sock_type) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if port not in exclude and 1024 <= port <= 65535:
            return port
    raise RuntimeError(f"Unable to allocate free {protocol} port")


class TestValidationAndConfig(unittest.TestCase):
    def test_validate_port_accepts_valid_range(self):
        self.assertEqual(pks.validate_port(1), 1)
        self.assertEqual(pks.validate_port(7001), 7001)
        self.assertEqual(pks.validate_port(65535), 65535)

    def test_validate_port_rejects_invalid_types_and_bounds(self):
        invalid_values = [True, False, 0, -1, 65536, 7001.0, "7001", None]
        for bad in invalid_values:
            with self.subTest(port=bad):
                with self.assertRaises(ValueError):
                    pks.validate_port(bad)

    def test_validate_protocol(self):
        self.assertEqual(pks.validate_protocol("tcp"), "TCP")
        self.assertEqual(pks.validate_protocol("UDP"), "UDP")
        self.assertEqual(pks.validate_protocol(" uDp "), "UDP")
        for bad in ("ICMP", "", "SCTP", 123, None):
            with self.subTest(protocol=bad):
                with self.assertRaises(ValueError):
                    pks.validate_protocol(bad)

    def test_validate_ip(self):
        self.assertEqual(pks.validate_ip("127.0.0.1"), "127.0.0.1")
        self.assertEqual(pks.validate_ip("192.168.1.10"), "192.168.1.10")
        self.assertEqual(pks.validate_ip("2001:0db8::0001"), "2001:db8::1")
        self.assertEqual(pks.validate_ip("::1"), "::1")
        for bad in ("localhost", "999.999.999.999", "", "127.0.0.1 ", "127.0.0.1\n", None):
            with self.subTest(ip=bad):
                with self.assertRaises(ValueError):
                    pks.validate_ip(bad)

    def test_validate_host(self):
        for good in ("127.0.0.1", "::1", "localhost", "node-1.lab.local", "example.com"):
            with self.subTest(host=good):
                self.assertTrue(pks.validate_host(good))

        too_long_label = "a" * 64 + ".example.com"
        too_long_host = ("a" * 50 + ".") * 5 + "com"
        invalid_hosts = [
            "",
            "bad host",
            "bad\thost",
            "bad\x00host",
            "999.999.999.999",
            "12345",
            "-leading.example.com",
            "trailing-.example.com",
            "double..dot.com",
            too_long_label,
            too_long_host,
        ]
        for bad in invalid_hosts:
            with self.subTest(host=bad):
                with self.assertRaises(ValueError):
                    pks.validate_host(bad)

    def test_knock_sequence_from_dict_primary_and_legacy(self):
        primary = pks.KnockSequence.from_dict(
            {
                "name": "mixed",
                "knocks": [
                    {"port": 7001, "protocol": "tcp"},
                    {"port": 8002, "protocol": "UDP"},
                ],
            }
        )
        self.assertEqual(primary.name, "mixed")
        self.assertEqual(
            primary.knocks,
            (pks.KnockStep(7001, "TCP"), pks.KnockStep(8002, "UDP")),
        )

        legacy = pks.KnockSequence.from_dict({"name": "legacy", "ports": [1111, 2222]})
        self.assertEqual(
            legacy.knocks,
            (pks.KnockStep(1111, "TCP"), pks.KnockStep(2222, "TCP")),
        )

    def test_knock_sequence_from_dict_rejects_invalid(self):
        bad_dicts = [
            {"name": "", "knocks": [{"port": 7001, "protocol": "TCP"}]},
            {"name": "empty_knocks", "knocks": []},
            {"name": "empty_ports", "ports": []},
            {"name": "bool_port", "ports": [True, 2222]},
            {"name": "out_of_range", "knocks": [{"port": 70000, "protocol": "TCP"}]},
            {"name": "bad_proto", "knocks": [{"port": 7001, "protocol": "ICMP"}]},
            {"name": "missing_proto", "knocks": [{"port": 7001}]},
            {"name": "no_steps"},
        ]
        for bad in bad_dicts:
            with self.subTest(entry=bad):
                with self.assertRaises(ValueError):
                    pks.KnockSequence.from_dict(bad)

    def test_parse_knocks_spec(self):
        seq = pks.parse_knocks_spec("7001:tcp, 8002:UDP, 9003")
        self.assertEqual(
            seq.knocks,
            (
                pks.KnockStep(7001, "TCP"),
                pks.KnockStep(8002, "UDP"),
                pks.KnockStep(9003, "TCP"),
            ),
        )
        for bad in (
            "",
            "7001:ICMP",
            "0:TCP",
            "65536:UDP",
            "7001:TCP,",
            "abc:TCP",
            "7001:TCP:extra",
            "\u0667\u0660\u0660\u0661:TCP",
            "\u00b2:TCP",
        ):
            with self.subTest(spec=bad):
                with self.assertRaises(ValueError):
                    pks.parse_knocks_spec(bad)

    def test_load_default_config(self):
        cfg = pks.load_config(str(CONFIG_PATH))
        self.assertEqual(cfg.server.bind_host, "127.0.0.1")
        self.assertEqual(cfg.server.timeout_seconds, 10.0)
        self.assertEqual(cfg.server.max_failed_attempts, 5)
        self.assertEqual(cfg.server.block_duration_seconds, 60.0)
        self.assertEqual(cfg.client.default_sequence, "admin_access")
        self.assertEqual(len(cfg.sequences), 2)
        self.assertEqual(cfg.get_sequence("admin_access").knocks[1], pks.KnockStep(8002, "UDP"))

    def test_load_config_rejects_invalid_edge_cases(self):
        base = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))

        bad_mutations = [
            lambda d: d["server"].update({"timeout_seconds": 0}),
            lambda d: d["server"].update({"max_failed_attempts": 0}),
            lambda d: d["server"].update({"block_duration_seconds": -5}),
            lambda d: d["server"].update({"socket_timeout": False}),
            lambda d: d["server"].update({"bind_host": "bad host!"}),
            lambda d: d["client"].update({"delay_seconds": -0.1}),
            lambda d: d.update({"sequences": []}),
            lambda d: d["sequences"][0]["knocks"][0].update({"port": 0}),
            lambda d: d["sequences"][0]["knocks"][0].update({"port": True}),
            lambda d: d["sequences"].append(d["sequences"][0]),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, mutate in enumerate(bad_mutations):
                cfg_copy = json.loads(json.dumps(base))
                mutate(cfg_copy)
                path = Path(tmpdir) / f"bad_{idx}.json"
                path.write_text(json.dumps(cfg_copy), encoding="utf-8")
                with self.subTest(case=idx):
                    with self.assertRaises(ValueError):
                        pks.load_config(str(path))


class TestKnockTracker(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmpdir.name) / "events.csv"
        self.event_logger = pks.EventLogger(str(self.log_path))
        self.cfg = pks.load_config(str(CONFIG_PATH))
        self.tracker = pks.KnockTracker(
            sequences=self.cfg.sequences,
            timeout_seconds=10.0,
            max_failed_attempts=5,
            block_duration_seconds=60.0,
            action_config=self.cfg.action,
            event_logger=self.event_logger,
        )
        self.t0 = datetime(2025, 9, 1, 12, 0, 0, tzinfo=timezone.utc)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_exact_mixed_tcp_udp_sequence_grants_access(self):
        r1 = self.tracker.process_knock("192.168.1.10", 7001, "TCP", self.t0)
        r2 = self.tracker.process_knock(
            "192.168.1.10", 8002, "UDP", self.t0 + timedelta(seconds=2)
        )
        r3 = self.tracker.process_knock(
            "192.168.1.10", 9003, "TCP", self.t0 + timedelta(seconds=5)
        )

        self.assertEqual(r1.status, pks.STATUS_STEP_MATCHED)
        self.assertEqual(r1.sequence_step, "1/3 (admin_access)")
        self.assertEqual(r2.status, pks.STATUS_STEP_MATCHED)
        self.assertEqual(r2.sequence_step, "2/3 (admin_access)")
        self.assertEqual(r3.status, pks.STATUS_ACCESS_GRANTED)
        self.assertEqual(r3.matched_sequence, "admin_access")
        self.assertIn("192.168.1.10", r3.details)

    def test_wrong_protocol_rejected(self):
        r1 = self.tracker.process_knock("10.0.0.5", 7001, "TCP", self.t0)
        r2 = self.tracker.process_knock(
            "10.0.0.5", 8002, "TCP", self.t0 + timedelta(seconds=1)
        )
        r3 = self.tracker.process_knock(
            "10.0.0.5", 9003, "TCP", self.t0 + timedelta(seconds=2)
        )

        self.assertEqual(r1.status, pks.STATUS_STEP_MATCHED)
        self.assertEqual(r2.status, pks.STATUS_INVALID_KNOCK)
        self.assertEqual(r3.status, pks.STATUS_INVALID_KNOCK)

    def test_out_of_order_rejected(self):
        r1 = self.tracker.process_knock("10.0.0.6", 8002, "UDP", self.t0)
        r2 = self.tracker.process_knock(
            "10.0.0.6", 7001, "TCP", self.t0 + timedelta(seconds=1)
        )
        r3 = self.tracker.process_knock(
            "10.0.0.6", 9003, "TCP", self.t0 + timedelta(seconds=2)
        )
        self.assertEqual(r1.status, pks.STATUS_INVALID_KNOCK)
        self.assertEqual(r2.status, pks.STATUS_STEP_MATCHED)
        self.assertEqual(r3.status, pks.STATUS_INVALID_KNOCK)

    def test_timeout_rejected_and_restart_allowed(self):
        r1 = self.tracker.process_knock("192.168.1.20", 7001, "TCP", self.t0)
        r2 = self.tracker.process_knock(
            "192.168.1.20", 8002, "UDP", self.t0 + timedelta(seconds=15)
        )
        self.assertEqual(r1.status, pks.STATUS_STEP_MATCHED)
        self.assertEqual(r2.status, pks.STATUS_SEQUENCE_TIMEOUT)

        # Restart with step 1 after a timeout should seed step 1 and complete cleanly
        t_restart = self.t0 + timedelta(seconds=20)
        self.tracker.process_knock("192.168.1.21", 7001, "TCP", t_restart)
        r_timeout_restart = self.tracker.process_knock(
            "192.168.1.21", 7001, "TCP", t_restart + timedelta(seconds=15)
        )
        self.assertEqual(r_timeout_restart.status, pks.STATUS_SEQUENCE_TIMEOUT)
        r_step2 = self.tracker.process_knock(
            "192.168.1.21", 8002, "UDP", t_restart + timedelta(seconds=17)
        )
        r_step3 = self.tracker.process_knock(
            "192.168.1.21", 9003, "TCP", t_restart + timedelta(seconds=19)
        )
        self.assertEqual(r_step2.status, pks.STATUS_STEP_MATCHED)
        self.assertEqual(r_step3.status, pks.STATUS_ACCESS_GRANTED)

    def test_negative_time_delta_and_naive_datetime_safety(self):
        naive_t1 = datetime(2025, 9, 1, 12, 0, 10)
        aware_t0 = datetime(2025, 9, 1, 12, 0, 5, tzinfo=timezone.utc)

        r1 = self.tracker.process_knock("10.0.0.15", 7001, "TCP", naive_t1)
        r2 = self.tracker.process_knock("10.0.0.15", 8002, "UDP", aware_t0)
        self.assertEqual(r1.status, pks.STATUS_STEP_MATCHED)
        self.assertEqual(r2.status, pks.STATUS_INVALID_KNOCK)
        self.assertIn("negative delta", r2.details)

    def test_negative_timestamp_does_not_bypass_lockout(self):
        ip = "10.0.0.77"
        # Start on the real timeline at t0, then send 5 negative-delta failures at t0 - 1h
        self.assertEqual(
            self.tracker.process_knock(ip, 7001, "TCP", self.t0).status,
            pks.STATUS_STEP_MATCHED,
        )
        past = self.t0 - timedelta(hours=1)
        for i in range(4):
            res = self.tracker.process_knock(
                ip, 8002, "UDP", past + timedelta(seconds=i)
            )
            self.assertEqual(res.status, pks.STATUS_INVALID_KNOCK)

        fifth = self.tracker.process_knock(
            ip, 8002, "UDP", past + timedelta(seconds=4)
        )
        self.assertEqual(fifth.status, pks.STATUS_BRUTE_FORCE_DETECTED)

        # Knock 2s later on the real timeline must remain BLOCKED (anchored on t0, not t0-1h)
        follow_up = self.tracker.process_knock(
            ip, 7001, "TCP", self.t0 + timedelta(seconds=2)
        )
        self.assertEqual(follow_up.status, pks.STATUS_BLOCKED)

        # Also verify when 4 bad knocks happen on real timeline and 5th carries a past timestamp
        ip2 = "10.0.0.78"
        for i in range(4):
            self.assertEqual(
                self.tracker.process_knock(
                    ip2, 9100 + i, "TCP", self.t0 + timedelta(seconds=i)
                ).status,
                pks.STATUS_INVALID_KNOCK,
            )
        self.assertEqual(
            self.tracker.process_knock(ip2, 9104, "TCP", past).status,
            pks.STATUS_BRUTE_FORCE_DETECTED,
        )
        self.assertEqual(
            self.tracker.process_knock(
                ip2, 7001, "TCP", self.t0 + timedelta(seconds=5)
            ).status,
            pks.STATUS_BLOCKED,
        )

    def test_csv_sanitization_neutralizes_formulas_and_newlines(self):
        cases = [
            ("=1+1\nFAKE", "'=1+1 FAKE"),
            ("  =SUM(A1:A2)", "'  =SUM(A1:A2)"),
            ("+cmd|'/C calc'!A0", "'+cmd|'/C calc'!A0"),
            ("-1+1", "'-1+1"),
            ("@SUM(1,2)", "'@SUM(1,2)"),
            ("\t=1+1", "'\t=1+1"),
            ("  \t=1+1", "'  \t=1+1"),
            ("line1\r\nline2\rline3", "line1 line2 line3"),
            ("normal text", "normal text"),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "sanitized.csv"
            ev_logger = pks.EventLogger(str(csv_path))
            for idx, (raw_detail, _) in enumerate(cases):
                ev_logger.log_event(
                    ip="127.0.0.1",
                    port=7001 + idx,
                    protocol="TCP",
                    sequence_step="-",
                    status=pks.STATUS_INVALID_KNOCK,
                    details=raw_detail,
                    timestamp=self.t0,
                )

            rows = _read_csv_rows(csv_path)
            self.assertEqual(len(rows), 1 + len(cases))
            for row, (_, expected_detail) in zip(rows[1:], cases):
                # Bare '-' placeholder in Sequence_Step stays intact
                self.assertEqual(row[4], "-")
                self.assertEqual(row[6], expected_detail)

    def test_brute_force_lockout_and_recovery(self):
        ip = "10.0.0.99"
        for i in range(4):
            res = self.tracker.process_knock(
                ip, 9000 + i, "TCP", self.t0 + timedelta(seconds=i)
            )
            self.assertEqual(res.status, pks.STATUS_INVALID_KNOCK)

        fifth = self.tracker.process_knock(ip, 9004, "TCP", self.t0 + timedelta(seconds=4))
        self.assertEqual(fifth.status, pks.STATUS_BRUTE_FORCE_DETECTED)

        blocked = self.tracker.process_knock(
            ip, 7001, "TCP", self.t0 + timedelta(seconds=10)
        )
        self.assertEqual(blocked.status, pks.STATUS_BLOCKED)

        # After 60s block expires, valid sequence succeeds
        after_block = self.t0 + timedelta(seconds=65)
        self.assertEqual(
            self.tracker.process_knock(ip, 7001, "TCP", after_block).status,
            pks.STATUS_STEP_MATCHED,
        )
        self.assertEqual(
            self.tracker.process_knock(
                ip, 8002, "UDP", after_block + timedelta(seconds=1)
            ).status,
            pks.STATUS_STEP_MATCHED,
        )
        self.assertEqual(
            self.tracker.process_knock(
                ip, 9003, "TCP", after_block + timedelta(seconds=2)
            ).status,
            pks.STATUS_ACCESS_GRANTED,
        )

    def test_repeated_step1_spam_triggers_brute_force(self):
        ip = "10.0.0.88"
        # First knock matches step 1; next 5 repeated step-1 knocks fail and trigger lockout
        first = self.tracker.process_knock(ip, 7001, "TCP", self.t0)
        self.assertEqual(first.status, pks.STATUS_STEP_MATCHED)

        statuses = [
            self.tracker.process_knock(
                ip, 7001, "TCP", self.t0 + timedelta(seconds=i)
            ).status
            for i in range(1, 6)
        ]
        self.assertEqual(
            statuses,
            [
                pks.STATUS_INVALID_KNOCK,
                pks.STATUS_INVALID_KNOCK,
                pks.STATUS_INVALID_KNOCK,
                pks.STATUS_INVALID_KNOCK,
                pks.STATUS_BRUTE_FORCE_DETECTED,
            ],
        )
        blocked = self.tracker.process_knock(
            ip, 7001, "TCP", self.t0 + timedelta(seconds=7)
        )
        self.assertEqual(blocked.status, pks.STATUS_BLOCKED)

    def test_script_action_is_safely_disabled(self):
        tracker = pks.KnockTracker(
            sequences=self.cfg.sequences,
            action_config=pks.ActionConfig(type="script", message="ignored"),
            event_logger=self.event_logger,
        )
        tracker.process_knock("10.0.0.40", 7001, "TCP", self.t0)
        tracker.process_knock("10.0.0.40", 8002, "UDP", self.t0 + timedelta(seconds=1))
        res = tracker.process_knock(
            "10.0.0.40", 9003, "TCP", self.t0 + timedelta(seconds=2)
        )
        self.assertEqual(res.status, pks.STATUS_ACCESS_GRANTED)
        self.assertIn("script execution disabled", res.details)

    def test_client_state_eviction_is_bounded(self):
        tracker = pks.KnockTracker(
            sequences=self.cfg.sequences,
            max_tracked_clients=5,
        )
        for i in range(12):
            tracker.process_knock(
                f"192.0.2.{i + 1}", 7001, "TCP", self.t0 + timedelta(seconds=i)
            )
        self.assertLessEqual(tracker.tracked_client_count, 5)

    def test_thread_safe_logging_and_tracking(self):
        def worker(idx: int):
            ip = f"198.51.100.{idx + 1}"
            base = self.t0 + timedelta(seconds=idx)
            self.tracker.process_knock(ip, 7001, "TCP", base)
            self.tracker.process_knock(ip, 8002, "UDP", base + timedelta(seconds=1))
            self.tracker.process_knock(ip, 9003, "TCP", base + timedelta(seconds=2))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        rows = _read_csv_rows(self.log_path)
        self.assertEqual(tuple(rows[0]), pks.CSV_HEADER)
        self.assertEqual(len(rows), 1 + 30)
        grants = [row for row in rows[1:] if row[5] == pks.STATUS_ACCESS_GRANTED]
        self.assertEqual(len(grants), 10)


class TestReplayMode(unittest.TestCase):
    def test_replay_sim_input_1(self):
        cfg = pks.load_config(str(CONFIG_PATH))
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "sim1.csv"
            server = pks.PortKnockServer(cfg, event_logger=pks.EventLogger(str(log_path)))
            results = server.run_replay(str(SIM_INPUT_1))

            self.assertEqual(len(results), 12)
            by_ip = {}
            for res in results:
                by_ip.setdefault(res.ip, []).append(res.status)

            self.assertEqual(
                by_ip["192.168.1.10"],
                [
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_ACCESS_GRANTED,
                ],
            )
            self.assertEqual(
                by_ip["10.0.0.5"],
                [
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_INVALID_KNOCK,
                    pks.STATUS_INVALID_KNOCK,
                ],
            )
            self.assertEqual(
                by_ip["10.0.0.6"],
                [
                    pks.STATUS_INVALID_KNOCK,
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_INVALID_KNOCK,
                ],
            )
            self.assertEqual(
                by_ip["192.168.1.20"],
                [
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_SEQUENCE_TIMEOUT,
                    pks.STATUS_INVALID_KNOCK,
                ],
            )

            rows = _read_csv_rows(log_path)
            self.assertEqual(tuple(rows[0]), pks.CSV_HEADER)
            self.assertEqual(len(rows), 13)
            self.assertTrue(rows[1][0].endswith("+00:00"))

    def test_replay_sim_input_2(self):
        cfg = pks.load_config(str(CONFIG_PATH))
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "sim2.csv"
            server = pks.PortKnockServer(cfg, event_logger=pks.EventLogger(str(log_path)))
            results = server.run_replay(str(SIM_INPUT_2))

            self.assertEqual(len(results), 12)
            by_ip = {}
            for res in results:
                by_ip.setdefault(res.ip, []).append(res.status)

            self.assertEqual(
                by_ip["10.0.0.7"],
                [
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_ACCESS_GRANTED,
                ],
            )
            self.assertEqual(
                by_ip["10.0.0.99"],
                [
                    pks.STATUS_INVALID_KNOCK,
                    pks.STATUS_INVALID_KNOCK,
                    pks.STATUS_INVALID_KNOCK,
                    pks.STATUS_INVALID_KNOCK,
                    pks.STATUS_BRUTE_FORCE_DETECTED,
                    pks.STATUS_BLOCKED,
                    pks.STATUS_BLOCKED,
                    pks.STATUS_BLOCKED,
                ],
            )

    def test_replay_skips_malformed_lines(self):
        cfg = pks.load_config(str(CONFIG_PATH))
        with tempfile.TemporaryDirectory() as tmpdir:
            replay_file = Path(tmpdir) / "malformed.txt"
            replay_file.write_text(
                "\n".join(
                    [
                        "# comment line",
                        "",
                        "not_enough,fields",
                        "bad-ts,127.0.0.1,7001,TCP",
                        "2025-09-01T12:00:00Z,999.999.999.999,7001,TCP",
                        "2025-09-01T12:00:00Z,127.0.0.1,70000,TCP",
                        "2025-09-01T12:00:00Z,127.0.0.1,7001,ICMP",
                        "2025-09-01T12:00:00Z,127.0.0.1,7001,TCP",
                    ]
                ),
                encoding="utf-8",
            )
            log_path = Path(tmpdir) / "out.csv"
            server = pks.PortKnockServer(cfg, event_logger=pks.EventLogger(str(log_path)))
            results = server.run_replay(str(replay_file))
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].status, pks.STATUS_STEP_MATCHED)


class TestLiveLoopbackIntegration(unittest.TestCase):
    def test_live_tcp_udp_knock_grants_access(self):
        tcp1 = _allocate_free_port("TCP")
        udp2 = _allocate_free_port("UDP", exclude={tcp1})
        tcp3 = _allocate_free_port("TCP", exclude={tcp1, udp2})

        seq = pks.KnockSequence(
            name="loopback_test",
            knocks=(
                pks.KnockStep(tcp1, "TCP"),
                pks.KnockStep(udp2, "UDP"),
                pks.KnockStep(tcp3, "TCP"),
            ),
        )
        cfg = pks.AppConfig(
            server=pks.ServerConfig(
                bind_host="127.0.0.1",
                timeout_seconds=10.0,
                max_failed_attempts=5,
                block_duration_seconds=60.0,
                socket_timeout=0.1,
            ),
            client=pks.ClientConfig(
                default_target="127.0.0.1",
                default_sequence="loopback_test",
                delay_seconds=0.05,
                socket_timeout=1.5,
                udp_payload="KNOCK",
            ),
            sequences=(seq,),
            action=pks.ActionConfig(),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            server_log = Path(tmpdir) / "server.csv"
            client_log = Path(tmpdir) / "client.csv"

            server = pks.PortKnockServer(
                cfg, event_logger=pks.EventLogger(str(server_log))
            )
            server_error = []

            def run_server():
                try:
                    server.start_listening(duration=10.0)
                except Exception as exc:  # pragma: no cover
                    server_error.append(exc)

            thread = threading.Thread(target=run_server, daemon=True)
            thread.start()
            try:
                self.assertTrue(
                    server.wait_until_ready(timeout=5.0),
                    "Server did not become ready in time",
                )

                client = pks.PortKnockClient(
                    target="127.0.0.1",
                    delay_seconds=0.05,
                    socket_timeout=1.5,
                    udp_payload="KNOCK",
                    event_logger=pks.EventLogger(str(client_log)),
                )
                client_results = client.send_sequence(seq)
                self.assertEqual(len(client_results), 3)
                self.assertTrue(
                    all(r.status == pks.STATUS_KNOCK_SENT for r in client_results)
                )

                # Wait briefly for server selector loop to flush the final knock to CSV
                deadline = time.monotonic() + 3.0
                rows = []
                while time.monotonic() < deadline:
                    if server_log.exists():
                        rows = _read_csv_rows(server_log)
                        if len(rows) >= 4:
                            break
                    time.sleep(0.05)
            finally:
                server.stop()
                thread.join(timeout=5.0)

            self.assertFalse(server_error, f"Server thread raised: {server_error}")
            self.assertEqual(tuple(rows[0]), pks.CSV_HEADER)
            statuses = [row[5] for row in rows[1:]]
            self.assertEqual(
                statuses,
                [
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_STEP_MATCHED,
                    pks.STATUS_ACCESS_GRANTED,
                ],
            )
            self.assertEqual([int(row[2]) for row in rows[1:]], [tcp1, udp2, tcp3])
            self.assertEqual([row[3] for row in rows[1:]], ["TCP", "UDP", "TCP"])

            client_rows = _read_csv_rows(client_log)
            self.assertEqual(tuple(client_rows[0]), pks.CSV_HEADER)
            self.assertEqual(len(client_rows), 4)

    def test_client_handles_tcp_connection_refused_as_sent(self):
        closed_port = _allocate_free_port("TCP")
        seq = pks.KnockSequence(
            name="closed_check",
            knocks=(pks.KnockStep(closed_port, "TCP"),),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            client_log = Path(tmpdir) / "client_rst.csv"
            # Windows loopback SYN retries take ~2.0s before raising ConnectionRefusedError
            client = pks.PortKnockClient(
                target="127.0.0.1",
                delay_seconds=0.0,
                socket_timeout=4.0,
                event_logger=pks.EventLogger(str(client_log)),
            )
            results = client.send_sequence(seq)
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].status, pks.STATUS_KNOCK_SENT)
            self.assertIn("TCP RST received", results[0].details)

    def test_client_handles_tcp_timeout_without_crashing(self):
        seq = pks.KnockSequence(
            name="timeout_check",
            knocks=(pks.KnockStep(7001, "TCP"), pks.KnockStep(8002, "TCP")),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            client_log = Path(tmpdir) / "client_timeout.csv"
            client = pks.PortKnockClient(
                target="127.0.0.1",
                delay_seconds=0.0,
                socket_timeout=0.5,
                event_logger=pks.EventLogger(str(client_log)),
            )
            fake_sock = mock.MagicMock()
            fake_sock.__enter__.return_value = fake_sock
            fake_sock.connect.side_effect = socket.timeout("timed out")
            with mock.patch("socket.socket", return_value=fake_sock):
                results = client.send_sequence(seq)

            self.assertEqual([r.status for r in results], [pks.STATUS_KNOCK_TIMEOUT, pks.STATUS_KNOCK_TIMEOUT])
            rows = _read_csv_rows(client_log)
            self.assertEqual(len(rows), 3)

    def test_server_cleans_up_sockets_on_bind_failure(self):
        free_port = _allocate_free_port("TCP")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            busy_port = blocker.getsockname()[1]

            seq = pks.KnockSequence(
                name="bind_fail_test",
                knocks=(
                    pks.KnockStep(free_port, "TCP"),
                    pks.KnockStep(busy_port, "TCP"),
                ),
            )
            cfg = pks.AppConfig(
                server=pks.ServerConfig(bind_host="127.0.0.1"),
                client=pks.ClientConfig(),
                sequences=(seq,),
                action=pks.ActionConfig(),
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                server = pks.PortKnockServer(
                    cfg, event_logger=pks.EventLogger(str(Path(tmpdir) / "srv.csv"))
                )
                with self.assertRaises(OSError):
                    server.start_listening(duration=1.0)

        # First port must have been cleanly closed during rollback
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check_sock:
            check_sock.bind(("127.0.0.1", free_port))


class TestCLIAndHygiene(unittest.TestCase):
    def setUp(self):
        self._original_handlers = list(pks.logger.handlers)

    def tearDown(self):
        for handler in list(pks.logger.handlers):
            if handler not in self._original_handlers:
                pks.logger.removeHandler(handler)

    def test_configure_logging_does_not_duplicate_handlers(self):
        pks.configure_logging(verbose=False)
        pks.configure_logging(verbose=True)
        pks.configure_logging(verbose=False)
        console_handlers = [
            h for h in pks.logger.handlers if getattr(h, "_portknock_console", False)
        ]
        self.assertEqual(len(console_handlers), 1)

    def test_cli_replay_and_validation_errors(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "nested" / "cli_results.csv"
            rc = pks.main(
                [
                    "--mode",
                    "server",
                    "--config",
                    str(CONFIG_PATH),
                    "--replay",
                    str(SIM_INPUT_1),
                    "--log",
                    str(log_path),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(log_path.exists())

            bad_rc = pks.main(
                [
                    "--mode",
                    "client",
                    "--config",
                    str(CONFIG_PATH),
                    "--delay",
                    "-1",
                    "--log",
                    str(log_path),
                ]
            )
            self.assertEqual(bad_rc, 2)

            bad_utf8 = Path(tmpdir) / "bad_utf8.txt"
            bad_utf8.write_bytes(b"\xff\xfe\x00\x80invalid")
            utf8_rc = pks.main(
                [
                    "--mode",
                    "server",
                    "--config",
                    str(CONFIG_PATH),
                    "--replay",
                    str(bad_utf8),
                    "--log",
                    str(log_path),
                ]
            )
            self.assertEqual(utf8_rc, 1)


if __name__ == "__main__":
    unittest.main()
