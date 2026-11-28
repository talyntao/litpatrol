"""Round-5 audit fix tests (2026-11-28) — stdlib unittest.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests

Covers: run-start verification of the previous trace's hash chain
(broken predecessor flagged loudly, run continues; healthy or
legacy predecessor silent), run-lock takeover when the holder pid
is provably dead (and the explicit exit-4 message), and the
advisor's HTTP transport carrying a browser User-Agent alongside
the Bearer credential (Groq's Cloudflare edge rejects the default
urllib UA with 403/1010).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from litpatrol import advisor
from litpatrol.runlock import LockHeld, RunLock

from test_litpatrol import _fresh_copy, _run_cli

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _trace_files(dest):
    traces = os.path.join(dest, "traces")
    # anchors.jsonl (round 7) lives in the same directory but is
    # the anchor export, not a run trace.
    return sorted(f for f in os.listdir(traces)
                  if f.endswith(".jsonl") and f != "anchors.jsonl")


def _read_events(dest, name):
    with open(os.path.join(dest, "traces", name), encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def _corrupt(dest, name):
    """Flip content in the second line of a trace: the chain then
    breaks at that line (the next line's prev no longer matches)."""
    path = os.path.join(dest, "traces", name)
    with open(path, "rb") as fh:
        lines = fh.read().split(b"\n")
    assert len(lines) > 3 and b'"step":' in lines[1]
    lines[1] = lines[1].replace(b'"step":', b'"stepX":', 1)
    with open(path, "wb") as fh:
        fh.write(b"\n".join(lines))


class TestPreviousTraceVerification(unittest.TestCase):
    def test_broken_previous_trace_is_flagged_and_run_continues(self):
        tmp, dest = _fresh_copy()
        try:
            first = _run_cli(dest, "run", "--fixture")
            self.assertEqual(first.returncode, 0, first.stderr)
            (only,) = _trace_files(dest)
            _corrupt(dest, only)

            second = _run_cli(dest, "run", "--fixture")
            self.assertEqual(second.returncode, 0,
                             "a broken predecessor must not fail the run: "
                             + second.stderr)
            self.assertIn("TRACE WARNING", second.stdout)
            self.assertIn(only, second.stdout)
            new = [f for f in _trace_files(dest) if f != only]
            self.assertEqual(len(new), 1)
            events = _read_events(dest, new[0])
            broken = [e for e in events
                      if e["step"] == "trace_chain_broken"]
            self.assertEqual(len(broken), 1, events[:4])
            self.assertEqual(broken[0]["file"], only)
            with open(os.path.join(dest, "library", "brief.md"),
                      encoding="utf-8") as fh:
                brief = fh.read()
            self.assertIn("Trace warning", brief)
            self.assertIn(only, brief)
            # The tampered file itself is preserved untouched: it is
            # still there and still broken (not rewritten/repaired).
            self.assertTrue(os.path.exists(
                os.path.join(dest, "traces", only)))
        finally:
            shutil.rmtree(tmp)

    def test_healthy_previous_trace_produces_no_flag(self):
        tmp, dest = _fresh_copy()
        try:
            first = _run_cli(dest, "run", "--fixture")
            self.assertEqual(first.returncode, 0, first.stderr)
            (only,) = _trace_files(dest)
            second = _run_cli(dest, "run", "--fixture")
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertNotIn("TRACE WARNING", second.stdout)
            new = [f for f in _trace_files(dest) if f != only]
            self.assertEqual(len(new), 1)
            events = _read_events(dest, new[0])
            self.assertFalse(any(e["step"] == "trace_chain_broken"
                                 for e in events))
            noted = [e for e in events if e["step"] == "trace-chain"]
            self.assertEqual(len(noted), 1)
            self.assertEqual(noted[0]["decision"], "ok")
            with open(os.path.join(dest, "library", "brief.md"),
                      encoding="utf-8") as fh:
                self.assertNotIn("Trace warning", fh.read())
        finally:
            shutil.rmtree(tmp)

    def test_legacy_previous_trace_is_noted_not_flagged(self):
        tmp, dest = _fresh_copy()
        try:
            legacy = os.path.join(dest, "traces", "19990101T000000Z-old.jsonl")
            with open(legacy, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step": "seen", "run_id": "old"}) + "\n")
            result = _run_cli(dest, "run", "--fixture")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("TRACE WARNING", result.stdout)
            new = [f for f in _trace_files(dest)
                   if f != "19990101T000000Z-old.jsonl"]
            self.assertEqual(len(new), 1)
            events = _read_events(dest, new[0])
            self.assertFalse(any(e["step"] == "trace_chain_broken"
                                 for e in events))
            noted = [e for e in events if e["step"] == "trace-chain"]
            self.assertEqual(len(noted), 1)
            self.assertEqual(noted[0]["decision"], "legacy")
        finally:
            shutil.rmtree(tmp)


def _dead_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


def _write_lock(dest, pid, age_hours=0):
    from datetime import timedelta
    started = datetime.now(timezone.utc) - timedelta(hours=age_hours)
    path = os.path.join(dest, ".litpatrol.lock")
    with open(path, "w") as fh:
        fh.write(f"pid={pid}\nstarted={started.isoformat()}\n")
    return path


class TestDeadPidLockTakeover(unittest.TestCase):
    def test_fresh_lock_with_dead_pid_is_taken_over(self):
        tmp = tempfile.mkdtemp()
        try:
            _write_lock(tmp, _dead_pid(), age_hours=0)
            lock = RunLock(tmp)
            lock.acquire()  # must not raise despite the lock being fresh
            lock.release()
        finally:
            shutil.rmtree(tmp)

    def test_fresh_lock_with_live_pid_is_respected(self):
        tmp = tempfile.mkdtemp()
        try:
            path = _write_lock(tmp, os.getpid(), age_hours=0)
            with self.assertRaises(LockHeld) as cm:
                RunLock(tmp).acquire()
            message = str(cm.exception)
            self.assertIn(path, message)
            self.assertIn("deleting", message)
            self.assertIn("safe", message)
        finally:
            shutil.rmtree(tmp)

    def test_fresh_lock_with_unparseable_pid_still_respected(self):
        tmp = tempfile.mkdtemp()
        try:
            started = datetime.now(timezone.utc).isoformat()
            with open(os.path.join(tmp, ".litpatrol.lock"), "w") as fh:
                fh.write(f"pid=not-a-pid\nstarted={started}\n")
            with self.assertRaises(LockHeld):
                RunLock(tmp).acquire()
        finally:
            shutil.rmtree(tmp)

    def test_cli_run_proceeds_past_dead_pid_lock(self):
        tmp, dest = _fresh_copy()
        try:
            _write_lock(dest, _dead_pid(), age_hours=0)
            result = _run_cli(dest, "run", "--fixture")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(dest, ".litpatrol.lock")),
                "the run's own lock is released at exit")
        finally:
            shutil.rmtree(tmp)

    def test_cli_run_with_live_pid_lock_exits_4_with_explicit_message(self):
        tmp, dest = _fresh_copy()
        try:
            path = _write_lock(dest, os.getpid(), age_hours=0)
            result = _run_cli(dest, "run", "--fixture")
            self.assertEqual(result.returncode, 4,
                             result.stdout + result.stderr)
            self.assertIn(path, result.stderr)
            self.assertIn("deleting", result.stderr)
            self.assertFalse(os.path.exists(os.path.join(dest, "data")),
                             "a lock-aborted run must record nothing")
        finally:
            shutil.rmtree(tmp)


class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self._body


class TestAdvisorTransport(unittest.TestCase):
    def _capture(self, content: str):
        captured = {}

        def fake_urlopen(req, timeout=None):
            captured["req"] = req
            body = json.dumps({"choices": [{"message": {
                "content": content}}]}).encode()
            return _FakeResponse(body)

        return captured, fake_urlopen

    def test_request_carries_user_agent_bearer_and_json(self):
        content = ('{"verdict": "review", "score": 50, '
                   '"reason": "CANARY-tok123 borderline case"}')
        captured, fake = self._capture(content)
        env = {"LITPATROL_LLM_API_KEY": "sk-test",
               "LITPATROL_LLM_BASE_URL": "https://api.groq.com/openai/v1",
               "LITPATROL_LLM_MODEL": "openai/gpt-oss-120b"}
        with mock.patch.dict(os.environ, env), \
                mock.patch("urllib.request.urlopen", side_effect=fake):
            result, status = advisor.advise("Some Title", "Some abstract.",
                                            run_token="tok123")
        self.assertEqual(status, "ok", status)
        self.assertIsNotNone(result)
        req = captured["req"]
        self.assertTrue(req.full_url.endswith("/chat/completions"),
                        req.full_url)
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(req.get_header("User-agent"), advisor.USER_AGENT)
        self.assertTrue(req.get_header("User-agent"), "UA must be non-empty")
        self.assertEqual(req.get_header("Authorization"), "Bearer sk-test")
        self.assertEqual(req.get_header("Content-type"), "application/json")
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["model"], "openai/gpt-oss-120b")
        self.assertEqual([m["role"] for m in payload["messages"]],
                         ["system", "user"])
        # Reasoning models spend completion tokens on reasoning
        # before content; the budget must leave headroom or every
        # verdict truncates into a "not strict JSON" fallback
        # (round-5 live test, gpt-oss-120b: 180/~200 tokens were
        # reasoning). Regression guard for the MAX_TOKENS fix.
        self.assertEqual(payload["max_tokens"], advisor.MAX_TOKENS)
        self.assertGreaterEqual(payload["max_tokens"], 600)


if __name__ == "__main__":
    unittest.main()
