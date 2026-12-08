"""Journeys for the lab syslog emitter.

Dry-run checks stay on this machine and do not resolve the collector.
UDP checks send only to a socket bound in the test. External collectors are not used.
"""
from __future__ import annotations

import datetime as dt
import locale
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

import attack_sim

ROOT = Path(__file__).resolve().parent
SCRIPT = str(ROOT / "attack_sim.py")
PY = sys.executable

SYSLOG = re.compile(r"^<\d{1,3}>[A-Z][a-z]{2} \d{2} \d{2}:\d{2}:\d{2} \S+")
SUMMARY = re.compile(r"lines: (\d+) total; per host: (.+)")
HEADER_TS = re.compile(r"(<\d{1,3}>)[A-Z][a-z]{2} \d{2} \d{2}:\d{2}:\d{2}")
SNARE_TS = re.compile(
    r"\t(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} \d{2} \d{2}:\d{2}:\d{2} \d{4}\t"
)
PAN_TS = re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}")

# Single-stage volume is the contract with the QRadar CE thresholds.
STAGE_SUMMARY = {
    1: "lines: 472 total; per host: fw-edge=472",
    2: "lines: 5 total; per host: WS-FIN-07=4, fw-pan=1",
    3: "lines: 60 total; per host: fw-edge=40, fw-pan=20",
    4: "lines: 48 total; per host: DC01=46, WS-FIN-07=2",
    5: "lines: 20 total; per host: DC01=4, FILE01=4, fw-pan=3, srv-app01=9",
    6: "lines: 9 total; per host: fw-edge=1, srv-app01=8",
    7: "lines: 44 total; per host: FILE01=24, fw-edge=13, fw-pan=7",
    8: "lines: 4 total; per host: DC01=2, srv-app01=2",
    9: "lines: 448 total; per host: DC01=18, fw-edge=417, srv-app01=13",
}
STAGE_DONE = {
    1: "[   185s] done",
    2: "[    62s] done",
    3: "[  1240s] done",
    4: "[   116s] done",
    5: "[    90s] done",
    6: "[    56s] done",
    7: "[   184s] done",
    8: "[    13s] done",
    9: "[   205s] done",
}
FULL_BANNERS = """\
[     0s] stage 1: recon
[   275s] stage 2: initial access
[   337s] stage 3: c2 beacon
[   397s] stage 4: credentials
[   573s] stage 5: lateral
[   723s] stage 6: persistence
[   869s] stage 7: exfil
[  1083s] stage 8: anti-forensics
[  1096s] stage 9: incident b
[  1302s] done
"""
FULL_SUMMARY = (
    "lines: 1098 total; per host: DC01=70, FILE01=28, WS-FIN-07=6, "
    "fw-edge=935, fw-pan=27, srv-app01=32"
)


def run(args: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [PY, SCRIPT, *args],
        capture_output=True,
        text=True,
        check=False,
        **kwargs,
    )


def normalize(text: str) -> str:
    text = HEADER_TS.sub(r"\1TS", text)
    text = SNARE_TS.sub("\tSNARE\t", text)
    return PAN_TS.sub("PANDATE", text)


def parse_summary(stderr: str) -> tuple[int, dict[str, int]]:
    found = SUMMARY.findall(stderr)
    if len(found) != 1:
        raise AssertionError(f"expected one summary, got {found!r} in {stderr!r}")
    total_s, hosts_s = found[0]
    hosts: dict[str, int] = {}
    if hosts_s.strip() != "none":
        for part in hosts_s.split(", "):
            host, count = part.split("=")
            hosts[host] = int(count)
    return int(total_s), hosts


def assert_syslog_only(testcase: unittest.TestCase, stdout: str) -> list[str]:
    lines = stdout.splitlines()
    testcase.assertTrue(lines, "expected events on stdout")
    bad = [line for line in lines if not SYSLOG.match(line)]
    testcase.assertEqual(bad, [])
    return lines


class CliTests(unittest.TestCase):
    def test_help_lists_stages_and_flags(self) -> None:
        proc = run(["--help"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("write events to stdout and send nothing", proc.stdout)
        self.assertIn("required unless --dry-run", proc.stdout)
        self.assertNotIn("default: 127.0.0.1", proc.stdout)
        self.assertIn("UDP port 1-65535", proc.stdout)
        for label in ("1  recon", "3  c2 beacon", "4  credentials", "9  incident b"):
            self.assertIn(label, proc.stdout)
        # The long stage narratives stay in the source, not in the entry point.
        self.assertNotIn("password spray", proc.stdout)
        self.assertNotIn("CE thresholds", proc.stdout)

    def test_each_stage_stdout_matches_summary(self) -> None:
        for stage, summary in STAGE_SUMMARY.items():
            with self.subTest(stage=stage):
                proc = run(["--dry-run", "--stage", str(stage)])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                lines = assert_syslog_only(self, proc.stdout)
                total, hosts = parse_summary(proc.stderr)
                self.assertEqual(total, len(lines))
                self.assertEqual(sum(hosts.values()), total)
                self.assertIn(summary, proc.stderr)
                self.assertIn(STAGE_DONE[stage], proc.stderr)
                self.assertIn(f"stage {stage}:", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertNotIn(proc.stderr.strip().splitlines()[0], proc.stdout)

    def test_full_chain_preview_matches_live_shape(self) -> None:
        first = run(["--dry-run"])
        second = run(["--dry-run"])
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        lines = assert_syslog_only(self, first.stdout)
        total, hosts = parse_summary(first.stderr)
        self.assertEqual(len(lines), 1098)
        self.assertEqual(total, 1098)
        self.assertEqual(sum(hosts.values()), 1098)
        self.assertIn(FULL_SUMMARY, first.stderr)
        self.assertIn(FULL_BANNERS, first.stderr)
        self.assertIn("dry-run: stdout only, nothing sent", first.stderr)
        self.assertNotIn("127.0.0.1", first.stderr)
        self.assertNotIn("password spray", first.stderr)
        self.assertNotIn("CE thresholds", first.stderr)
        # Heartbeats that would fall after the chain ends are not previewed.
        self.assertIn("connection 700015", first.stdout)
        self.assertNotIn("connection 700016", first.stdout)
        self.assertEqual(normalize(first.stdout), normalize(second.stdout))
        self.assertEqual(first.stderr, second.stderr)

    def test_dry_run_does_not_resolve_or_send(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.settimeout(0.3)
        proc = run(
            ["--dry-run", "--stage", "6", "--host", "example.invalid", "--port", str(port)]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f"not sending to example.invalid:{port}/udp", proc.stderr)
        self.assertIn(STAGE_SUMMARY[6], proc.stderr)
        with self.assertRaises(socket.timeout):
            sock.recvfrom(100)
        sock.close()

    def test_real_send_requires_a_host(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.settimeout(0.3)
        proc = run(["--port", str(port), "--stage", "8", "--speed", "1000"])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("pass --host", proc.stderr)
        self.assertIn("usage:", proc.stderr)
        self.assertNotIn("lines:", proc.stderr)
        self.assertNotIn("sending ", proc.stderr)
        with self.assertRaises(socket.timeout):
            sock.recvfrom(100)
        sock.close()

    def test_stage3_timestamps_follow_the_scenario_clock(self) -> None:
        proc = run(["--dry-run", "--stage", "3"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        year = dt.datetime.now().year
        stamps: list[dt.datetime] = []
        for line in proc.stdout.splitlines():
            match = re.match(r"^<\d+>([A-Z][a-z]{2} \d{2} \d{2}:\d{2}:\d{2}) ", line)
            self.assertIsNotNone(match, line)
            assert match is not None
            stamp = dt.datetime.strptime(f"{year} {match.group(1)}", "%Y %b %d %H:%M:%S")
            if stamps and stamp < stamps[-1]:
                stamp = stamp.replace(year=stamp.year + 1)
            stamps.append(stamp)
        self.assertEqual(stamps[1] - stamps[0], dt.timedelta(seconds=2))
        self.assertEqual(stamps[2], stamps[1])
        self.assertEqual(stamps[3] - stamps[0], dt.timedelta(seconds=62))
        self.assertEqual(stamps[-1] - stamps[0], dt.timedelta(seconds=19 * 62 + 2))

    def test_live_run_prints_progress_while_waiting(self) -> None:
        code, stderr, packets = _udp_run(["--stage", "6"])
        self.assertEqual(code, 0, stderr)
        self.assertRegex(stderr, r"\[\s+30s\] \d+ lines")
        self.assertEqual(len(packets), 9)
        self.assertIn("lines: 9 total", stderr)

    def test_long_gap_reports_progress_before_it_ends(self) -> None:
        events: list[str] = []
        args = attack_sim._parser().parse_args(["--host", "127.0.0.1"])
        attack_sim._reset()
        try:
            with mock.patch.object(attack_sim, "ARGS", args, create=True),                     mock.patch.object(attack_sim.time, "sleep", lambda s: events.append(f"sleep {s:g}")),                     mock.patch.object(attack_sim, "_status", events.append):
                attack_sim._sleep_for(90_000)
        finally:
            attack_sim._reset()
        self.assertEqual(events, [
            "sleep 30", "[    30s] 0 lines",
            "sleep 30", "[    60s] 0 lines",
            "sleep 30", "[    90s] 0 lines",
        ])

    def test_empty_host_is_rejected_before_send(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.settimeout(0.3)
        proc = run(["--host", "", "--port", str(port), "--stage", "6", "--speed", "1000"])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("host", proc.stderr)
        self.assertNotIn("lines:", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        with self.assertRaises(socket.timeout):
            sock.recvfrom(100)
        sock.close()

    def test_bad_flags_do_not_look_like_a_finished_run(self) -> None:
        cases = [
            ["--port", "0"],
            ["--port", "65536"],
            ["--port", "514.5"],
            ["--speed", "0"],
            ["--speed", "-3"],
            ["--speed", "nan"],
            ["--host", "   "],
            ["--stage", "0"],
        ]
        for args in cases:
            with self.subTest(args=args):
                proc = run([*args, "--dry-run"])
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertNotIn("lines:", proc.stderr)
                self.assertEqual(proc.stdout, "")

    def test_unresolvable_host_sends_nothing(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.settimeout(0.3)
        proc = run(
            ["--host", "256.256.256.256", "--port", str(port), "--stage", "6", "--speed", "1000"]
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"cannot resolve 256.256.256.256:{port}", proc.stderr)
        self.assertIn("lines: 0 total; per host: none", proc.stderr)
        self.assertNotIn("done", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        with self.assertRaises(socket.timeout):
            sock.recvfrom(100)
        sock.close()

    def test_udp_payload_matches_dry_run_and_stops(self) -> None:
        for args in ([], ["--stage", "6"]):
            with self.subTest(args=args):
                preview = run(["--dry-run", *args])
                self.assertEqual(preview.returncode, 0, preview.stderr)
                code, stderr, packets = _udp_run(args)
                self.assertEqual(code, 0, stderr)
                self.assertIn("done", stderr)
                total, _ = parse_summary(stderr)
                received = "".join(packet.decode("ascii") + "\n" for packet in packets)
                self.assertEqual(total, len(packets))
                self.assertEqual(normalize(received), normalize(preview.stdout))
                self.assertRegex(stderr, r"sending 127\.0\.0\.1:\d+/udp")

    @unittest.skipIf(os.name == "nt", "os.kill(SIGINT) terminates the process on Windows")
    def test_interrupt_stops_before_the_stage_finishes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            err_path = Path(tmp) / "err"
            with err_path.open("w", encoding="utf-8") as err_file:
                proc = subprocess.Popen(
                    [PY, SCRIPT, "--stage", "1", "--host", "127.0.0.1", "--port", "9", "--speed", "1"],
                    stdout=subprocess.DEVNULL,
                    stderr=err_file,
                    start_new_session=True,
                )
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if "stage 1: recon" in err_path.read_text(encoding="utf-8"):
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.02)
            self.assertIsNone(proc.poll(), "run finished before it could be interrupted")
            started = time.monotonic()
            os.kill(proc.pid, signal.SIGINT)
            code = proc.wait(timeout=5)
            elapsed = time.monotonic() - started
            stderr = err_path.read_text(encoding="utf-8")
        self.assertEqual(code, 130, stderr)
        self.assertLess(elapsed, 5)
        self.assertIn("interrupted", stderr)
        self.assertNotIn("done", stderr)
        self.assertNotIn("Traceback", stderr)
        total, hosts = parse_summary(stderr)
        self.assertLess(total, 472)
        self.assertEqual(sum(hosts.values()), total)

    def test_closed_stdout_stops_without_a_traceback(self) -> None:
        proc = subprocess.Popen(
            [PY, SCRIPT, "--dry-run", "--stage", "1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdout is not None and proc.stderr is not None
        proc.stdout.close()
        stderr = proc.stderr.read()
        proc.stderr.close()
        code = proc.wait(timeout=10)
        self.assertEqual(code, 0, stderr)
        self.assertIn("stopped: stdout closed", stderr)
        self.assertNotIn("done", stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn("Exception ignored", stderr)
        total, _ = parse_summary(stderr)
        self.assertLess(total, 472)

    @unittest.skipIf(os.name == "nt", "Windows has no POSIX locale names such as C.UTF-8")
    def test_timestamps_stay_english_under_available_locales(self) -> None:
        when = dt.datetime(2026, 11, 6, 1, 2, 3)
        previous = locale.setlocale(locale.LC_TIME)
        try:
            seen_ts = set()
            seen_snare = set()
            for name in ("C", "C.UTF-8", "en_US.UTF-8", "POSIX"):
                locale.setlocale(locale.LC_TIME, name)
                seen_ts.add(attack_sim._format_ts(when))
                seen_snare.add(attack_sim._format_snare_ts(when))
            self.assertEqual(seen_ts, {"Nov 06 01:02:03"})
            self.assertEqual(seen_snare, {"Fri Nov 06 01:02:03 2026"})
        finally:
            locale.setlocale(locale.LC_TIME, previous)

    def test_ipv6_loopback_receives_the_stage(self) -> None:
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.bind(("::1", 0))
        except OSError as exc:
            self.skipTest(f"IPv6 loopback unavailable: {exc}")
        port = sock.getsockname()[1]
        sock.settimeout(0.2)
        packets: list[bytes] = []

        def read() -> None:
            while not stop.is_set():
                try:
                    data, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                packets.append(data)

        stop = threading.Event()
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        proc = run(
            ["--host", "::1", "--port", str(port), "--stage", "8", "--speed", "100000"]
        )
        time.sleep(0.4)
        stop.set()
        reader.join(timeout=2)
        sock.close()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f"sending [::1]:{port}/udp", proc.stderr)
        self.assertEqual(len(packets), 4)
        self.assertIn(STAGE_SUMMARY[8], proc.stderr)


def _udp_run(args: list[str], timeout: float = 20) -> tuple[int, str, list[bytes]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
    except OSError:
        pass
    sock.settimeout(0.2)
    packets: list[bytes] = []
    stop = threading.Event()

    def read() -> None:
        while not stop.is_set():
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            packets.append(data)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        proc = subprocess.run(
            [PY, SCRIPT, "--host", "127.0.0.1", "--port", str(port), "--speed", "20000", *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
        time.sleep(0.5)
    finally:
        stop.set()
        reader.join(timeout=2)
        sock.close()
    return proc.returncode, proc.stderr, packets


if __name__ == "__main__":
    unittest.main()
