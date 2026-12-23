"""Cases where the gate passed a build it should have failed or questioned.

Each class names one case: a live leak, or a run that could not have seen one,
that exited 0. Every end-to-end case here has a control beside it -- the same
target and the same leak with the one thing that hid it put right -- so a test
that passes because the target never leaked cannot be mistaken for a fix.
"""

from __future__ import annotations

import contextlib
import copy
import http.server
import io
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import source_path  # noqa: E402,F401 -- src/ first unless VERIDOR_TEST_AGAINST=installed

import loopback  # noqa: E402
from tiers import slow  # noqa: E402
from veridor import core, drift, gate  # noqa: E402
from veridor.cli import main as veridor_main  # noqa: E402
from veridor.core import ConfigError, load_config  # noqa: E402

MARKER = "vdr-Xk7Qm2Ls9Rt4Vb8Nc3Zp6Wf1"
OTHER_MARKER = "vdr-Bq3Wm8Ke5Tz1Yx7Rn2Hd4Vs6"
OWNER, ATTACKER = "Bearer owner-token", "Bearer attacker-token"


class _Target:
    """A loopback API with one private object, ``/inv/1``, whose holes are switches."""

    def __init__(self, **state) -> None:
        self.state = {
            "attacker": 404,       # what the attacker gets on /inv/1
            "leaks_marker": True,  # whether a 200 to the attacker carries the marker
            "tokens_dead": False,  # every token is refused, as after an expiry
            "denies_with_200": False,  # GraphQL style: a refusal is a 200 body
            "trickle": None,       # "headers" or "body": one byte at a time
            "rotates": False,      # /login gives a cookie that every answer replaces
            "malformed": None,     # what a token it never issued gets
        }
        self.state.update(state)
        target = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            cookie = None

            def log_message(self, *args) -> None:
                pass

            def answer(self, status: int, document: object) -> None:
                body = json.dumps(document).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                if self.cookie:
                    self.send_header("Set-Cookie", self.cookie)
                    self.cookie = None
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def trickle(self, where: str) -> None:
                head = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n"
                with contextlib.suppress(OSError):
                    if where == "body":
                        self.wfile.write(head + b"\r\n")
                    else:
                        self.wfile.write(head + b"X-Slow: ")
                    while not target.stopping.is_set():
                        self.wfile.write(b"a")
                        self.wfile.flush()
                        time.sleep(0.05)
                self.close_connection = True

            def do_GET(self) -> None:  # noqa: N802
                state = target.state
                token = self.headers.get("Authorization")
                who = {OWNER: "owner", ATTACKER: "attacker"}.get(token)
                if state["rotates"]:
                    kind = "guest" if state["rotates"] == "guest" else "live"
                    if self.path == "/login" or "sid=live" in self.headers.get("Cookie", ""):
                        self.cookie = f"sid={kind}{time.monotonic_ns()}; Path=/"
                        who = "attacker" if kind == "live" else None
                    if self.path == "/login":
                        return self.answer(200, {})
                if state["malformed"] and token not in (None, OWNER, "Bearer expired"):
                    return self.answer(state["malformed"], {})
                if self.path == "/u/attacker":
                    return self.answer(200, {"public_profile": OTHER_MARKER})
                if state["tokens_dead"]:
                    who = None
                if self.path == "/public":
                    return self.answer(200, {"open": True})
                if self.path == "/feed":
                    return self.answer(200, {"items": [MARKER] if who == "owner" else []})
                if state["trickle"] and self.path == "/inv/1":
                    return self.trickle(state["trickle"])
                if who is None:
                    if state["denies_with_200"]:
                        return self.answer(200, {"errors": ["unauthenticated"]})
                    return self.answer(401, {})
                if self.path == "/me":
                    note = MARKER if who == "owner" else OTHER_MARKER
                    return self.answer(200, {"me": who, "note": note})
                if self.path == "/export":
                    return self.answer(200, {"rows": [MARKER]})
                if who == "owner":
                    return self.answer(200, {"note": MARKER})
                status = state["attacker"]
                if status != 200:
                    return self.answer(status, {})
                return self.answer(200, {"note": MARKER if state["leaks_marker"] else "data"})

        self.stopping = threading.Event()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=loopback.serve, args=(self.server,), daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self) -> None:
        self.stopping.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


def _config(url: str = "http://127.0.0.1:1", *, statuses=(401, 403, 404), **expect) -> dict:
    return {
        "version": 1,
        "target": {"base_url": url, "timeout_seconds": 2},
        "identities": {
            "owner": {"headers": {"Authorization": OWNER}, "marker": MARKER},
            "attacker": {"headers": {"Authorization": ATTACKER}},
            "anonymous": {"headers": {}},
        },
        "checks": [{
            "id": "invoice",
            "request": {"method": "GET", "path": "/inv/1"},
            "expect": {
                "owner": {"status": [200], "contains_marker": "owner"},
                "attacker": {"status": list(statuses), **expect},
            },
        }],
        "matrix": {"marker_owner": "owner", "unauthenticated": "anonymous"},
    }


def _spec(*paths: str) -> dict:
    return {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "paths": {path: {"get": {}} for path in paths},
    }


class _Case(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)

    def target(self, **state) -> _Target:
        target = _Target(**state)
        self.addCleanup(target.close)
        return target

    def write(self, name: str, document: object) -> str:
        path = self.dir / name
        path.write_text(
            document if isinstance(document, str) else json.dumps(document), encoding="utf-8"
        )
        return str(path)

    def veridor(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = veridor_main([*args, "--output-dir", str(self.dir / "out")])
        return code, out.getvalue(), err.getvalue()

    def run_gate(self, config: object, *flags: str) -> tuple[int, str, str]:
        return self.veridor("run", "--config", self.write("veridor.json", config), *flags)

    def load(self, document: object) -> dict:
        return load_config(Path(self.write("load.json", document)))


# --------------------------------------------------------------------------
# Drift: the gate over two recorded matrices.
# --------------------------------------------------------------------------


@slow("records a baseline with `map` against a loopback server, then gates on it")
class DriftWithDeadCredentialsTest(_Case):
    """Dead CI tokens make every cell a refusal, and `opened` gates only on access
    that widened, so a live leak exited 0 beside the sentence saying the target
    never accepted the credential."""

    def drift(self, before: dict, after: dict, *paths: str, policy: str = "opened",
              config=None) -> tuple[int, str, str]:
        target = self.target(**before)
        document = config(target.url) if config else _config(target.url)
        settings = self.write("veridor.json", document)
        spec = self.write("spec.json", _spec(*(paths or ("/inv/1", "/me"))))
        common = ("map", "--config", settings, "--openapi", spec, "--rate", "10")
        baseline = str(self.dir / "baseline.json")
        code, _out, err = self.veridor(*common, "--matrix", baseline)
        self.assertEqual(code, 0, err)
        target.state.update(after)
        self.drift_json = self.dir / "drift.json"
        return self.veridor(*common, "--baseline", baseline, "--fail-on-drift", policy,
                            "--drift", str(self.drift_json))

    def test_control_the_leak_fails_the_gate_with_live_tokens(self) -> None:
        code, _out, _err = self.drift({"attacker": 403}, {"attacker": 200})
        self.assertEqual(code, 1)

    def test_dead_tokens_are_not_a_pass(self) -> None:
        code, out, err = self.drift({"attacker": 403}, {"attacker": 200, "tokens_dead": True})
        self.assertEqual(code, 3, out)
        self.assertIn("'attacker', 'owner'", err)
        document = json.loads(self.drift_json.read_text(encoding="utf-8"))
        self.assertEqual([entry["identity"] for entry in document["credentials_not_live"]],
                         ["attacker", "owner"])
        code, out, _err = self.veridor_report()
        self.assertEqual(code, 0)
        self.assertIn("credential", out)

    def veridor_report(self) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = veridor_main(
                ["report", "--from-drift", str(self.drift_json), "--format", "markdown"])
        return code, out.getvalue(), err.getvalue()

    def test_a_public_route_does_not_keep_a_dead_token_alive(self) -> None:
        code, out, _err = self.drift(
            {"attacker": 403}, {"attacker": 200, "tokens_dead": True}, "/inv/1", "/me", "/public")
        self.assertEqual(code, 3, out)

    def test_report_only_still_exits_0(self) -> None:
        code, _out, err = self.drift(
            {"attacker": 403}, {"attacker": 200, "tokens_dead": True}, policy="none")
        self.assertEqual(code, 0)
        self.assertIn("'attacker', 'owner'", err)

    def test_a_healthy_rerun_still_passes(self) -> None:
        code, _out, err = self.drift({"attacker": 403}, {})
        self.assertEqual(code, 0, err)

    def test_a_baseline_recorded_with_dead_tokens_says_so(self) -> None:
        target = self.target(tokens_dead=True)
        common = ("map", "--config", self.write("veridor.json", _config(target.url)),
                  "--openapi", self.write("spec.json", _spec("/inv/1")), "--rate", "10")
        code, _out, err = self.veridor(*common)
        self.assertEqual(code, 0)
        self.assertIn("baseline", err)
        self.assertIn("'attacker', 'owner'", err)
        code, _out, _err = self.veridor(*common, "--require-complete")
        self.assertEqual(code, 3)

    def test_an_unchanged_401_is_not_questioned_against_a_baseline(self) -> None:
        """A target that answers 401 for an identity it knows. Against a baseline
        that says the same, nothing died, and the Action passes --require-complete."""
        target = self.target(attacker=401)
        common = ("map", "--config", self.write("veridor.json", _config(target.url)),
                  "--openapi", self.write("spec.json", _spec("/inv/1")), "--rate", "10")
        baseline = str(self.dir / "baseline.json")
        self.assertEqual(self.veridor(*common, "--matrix", baseline)[0], 0)
        for policy in ("opened", "none"):
            with self.subTest(policy=policy):
                code, _out, err = self.veridor(
                    *common, "--baseline", baseline, "--fail-on-drift", policy,
                    "--require-complete")
                self.assertEqual(code, 0, err)
        config = _config(target.url)
        config["identities"]["newcomer"] = {"headers": {"Authorization": "Bearer expired"}}
        self.write("veridor.json", config)
        code, _out, err = self.veridor(*common, "--baseline", baseline, "--require-complete")
        self.assertEqual(code, 3)
        self.assertIn("'newcomer'", err)
        self.assertNotIn("'attacker'", err)


def _cell(operation: str, identity: str, status: int | None, *, marker: str | None = "absent",
          specimen: str | None = None) -> dict:
    reach = ("unknown" if status is None or status >= 500 or status == 429
             else "reached" if status < 300 else "refused" if status in (401, 403, 404)
             else "indeterminate")
    return {"operation": operation, "identity": identity, "specimen": specimen,
            "status": status, "reach": reach, "marker_scan": marker,
            "marker_owner": "owner" if marker else None,
            "unknown_reason": "server_error" if reach == "unknown" else None}


def _matrix(*cells: dict) -> dict:
    return {"target": {"base_url": "http://t"}, "cells": list(cells)}


class DriftCredentialRuleTest(unittest.TestCase):
    """The rule on hand-built matrices: what counts as a dead credential, and what does not."""

    CREDENTIALED = ("owner", "attacker")

    def dead(self, before: list[dict], after: list[dict]) -> list[str]:
        report = drift.compare(_matrix(*before), _matrix(*after), credentialed=self.CREDENTIALED)
        self.code = drift.exit_code(report, "opened")
        return [entry["identity"] for entry in report["credentials_not_live"]]

    def test_an_identity_served_before_and_nowhere_now(self) -> None:
        for refusal in (401, 403, 404, 302):
            with self.subTest(status=refusal):
                self.assertEqual(self.dead(
                    [_cell("GET /a", "owner", 200), _cell("GET /b", "owner", 403),
                     _cell("GET /a", "anonymous", 401)],
                    [_cell("GET /a", "owner", refusal), _cell("GET /b", "owner", 403),
                     _cell("GET /a", "anonymous", 401)],
                ), ["owner"])
                self.assertEqual(self.code, 3)

    def test_losing_one_route_of_two_is_drift_not_a_dead_token(self) -> None:
        self.assertEqual(self.dead(
            [_cell("GET /a", "owner", 200), _cell("GET /b", "owner", 200)],
            [_cell("GET /a", "owner", 403), _cell("GET /b", "owner", 200)],
        ), [])
        self.assertEqual(self.code, 0)

    def test_an_identity_with_no_credential_is_never_dead(self) -> None:
        """Closing a public route is a fix, and anonymous has no token to expire."""
        self.assertEqual(self.dead(
            [_cell("GET /a", "anonymous", 200)], [_cell("GET /a", "anonymous", 401)]), [])
        self.assertEqual(self.code, 0)

    def test_an_identity_always_refused_whose_403s_became_401s(self) -> None:
        """The attacker is refused everywhere by design, so reach cannot show
        its token dying. A 403 names a caller; a 401 names none."""
        self.assertEqual(self.dead(
            [_cell("GET /a", "attacker", 403), _cell("GET /p", "attacker", 200),
             _cell("GET /p", "anonymous", 200)],
            [_cell("GET /a", "attacker", 401), _cell("GET /p", "attacker", 200),
             _cell("GET /p", "anonymous", 200)],
        ), ["attacker"])

    def test_an_identity_refused_the_same_way_is_not_flagged(self) -> None:
        self.assertEqual(self.dead(
            [_cell("GET /a", "attacker", 403)], [_cell("GET /a", "attacker", 403)]), [])
        self.assertEqual(self.code, 0)

    def test_cells_nobody_answered_prove_nothing_either_way(self) -> None:
        """A rate limit is not an expired token."""
        self.assertEqual(self.dead(
            [_cell("GET /a", "owner", 200), _cell("GET /b", "owner", 403)],
            [_cell("GET /a", "owner", None), _cell("GET /b", "owner", 403)],
        ), [])

    def test_a_real_difference_outranks_it(self) -> None:
        self.assertEqual(self.dead(
            [_cell("GET /a", "owner", 200), _cell("GET /a", "attacker", 403)],
            [_cell("GET /a", "owner", 401), _cell("GET /a", "attacker", 200)],
        ), ["owner"])
        self.assertEqual(self.code, 1)

    def test_a_route_everyone_is_served_is_no_proof_without_an_anonymous_identity(self) -> None:
        """No identity here shows /health is public, and the 401s are new."""
        self.assertEqual(self.dead(
            [_cell("GET /a", "owner", 200), _cell("GET /a", "attacker", 403),
             _cell("GET /health", "owner", 200), _cell("GET /health", "attacker", 200)],
            [_cell("GET /a", "owner", 401), _cell("GET /a", "attacker", 401),
             _cell("GET /health", "owner", 200), _cell("GET /health", "attacker", 200)],
        ), ["attacker", "owner"])

    def test_a_closed_leak_beside_a_shared_route_is_a_fix(self) -> None:
        """The same shape with a 403: nothing here looks like an unknown caller."""
        self.assertEqual(self.dead(
            [_cell("GET /a", "owner", 200), _cell("GET /a", "attacker", 200),
             _cell("GET /me", "owner", 200), _cell("GET /me", "attacker", 200)],
            [_cell("GET /a", "owner", 200), _cell("GET /a", "attacker", 403),
             _cell("GET /me", "owner", 200), _cell("GET /me", "attacker", 200)],
        ), [])
        self.assertEqual(self.code, 0)

    def test_a_route_another_identity_is_refused_on_is_proof(self) -> None:
        self.assertEqual(self.dead(
            [_cell("GET /a", "attacker", 403), _cell("GET /mine", "attacker", 200),
             _cell("GET /mine", "owner", 403)],
            [_cell("GET /a", "attacker", 401), _cell("GET /mine", "attacker", 200),
             _cell("GET /mine", "owner", 403)],
        ), [])

    def test_a_404_everyone_gets_does_not_hide_a_dead_token(self) -> None:
        gone = [_cell("GET /gone", who, 404) for who in ("attacker", "anonymous")]
        for rest in (gone, gone[:1]):
            with self.subTest(anonymous=len(rest) == 2):
                self.assertEqual(self.dead(
                    [_cell("GET /a", "attacker", 403), *rest],
                    [_cell("GET /a", "attacker", 401), *rest]), ["attacker"])

    def test_a_refusal_an_anonymous_caller_does_not_get_is_recognition(self) -> None:
        still = [_cell("GET /b", "attacker", 403), _cell("GET /b", "anonymous", 401)]
        self.assertEqual(self.dead(
            [_cell("GET /a", "attacker", 403), *still],
            [_cell("GET /a", "attacker", 401), *still]), [])

    def test_a_login_redirect_is_what_an_unknown_caller_gets(self) -> None:
        """A web app answers a dead session with a redirect to its login page."""
        home = [_cell("GET /home", who, 200) for who in ("owner", "attacker", "anonymous")]
        for anonymous in (True, False):
            with self.subTest(anonymous=anonymous):
                rest = [*home, _cell("GET /a", "anonymous", 302)] if anonymous else home[:2]
                self.assertEqual(self.dead(
                    [_cell("GET /a", "attacker", 403), *rest],
                    [_cell("GET /a", "attacker", 302), *rest]), ["attacker"])

    def test_the_same_refusal_an_anonymous_caller_gets_is_one_too(self) -> None:
        rest = [_cell("GET /home", who, 200) for who in ("attacker", "anonymous")]
        rest.append(_cell("GET /a", "anonymous", 403))
        self.assertEqual(self.dead(
            [_cell("GET /a", "attacker", 404), *rest],
            [_cell("GET /a", "attacker", 403), *rest]), ["attacker"])

    def test_locking_a_shared_route_is_not_a_dead_token(self) -> None:
        """/me still serves it and /inv still says 403 to it."""
        still = [_cell("GET /me", "owner", 200), _cell("GET /me", "attacker", 200),
                 _cell("GET /inv", "owner", 200), _cell("GET /inv", "attacker", 403)]
        self.assertEqual(self.dead(
            [*still, *(_cell("GET /metrics", who, 200) for who in ("owner", "attacker"))],
            [*still, *(_cell("GET /metrics", who, 401) for who in ("owner", "attacker"))]), [])

    def test_a_403_everybody_gets_does_not_hide_a_dead_token(self) -> None:
        blanket = [_cell("GET /internal", who, 403) for who in ("owner", "attacker")]
        self.assertEqual(self.dead(
            [_cell("GET /a", "owner", 200), _cell("GET /a", "attacker", 403), *blanket],
            [_cell("GET /a", "owner", 200), _cell("GET /a", "attacker", 401), *blanket]),
            ["attacker"])

    def test_an_identity_named_by_an_environment_value_is_still_judged(self) -> None:
        """Both matrices are scrubbed of ${NAME} values, and so must its name be."""
        with mock.patch.object(drift.redaction, "scrub", side_effect=lambda value: json.loads(
                json.dumps(sorted(value) if isinstance(value, (set, frozenset, tuple)) else value)
                .replace("attacker", "${WHO}"))):
            self.assertEqual(self.dead(
                [_cell("GET /a", "attacker", 403)], [_cell("GET /a", "attacker", 401)]),
                ["${WHO}"])

    def test_a_malformed_marker_owner_does_not_crash_it(self) -> None:
        odd = {**_cell("GET /old", "attacker", 200, marker="present"), "marker_owner": ["owner"]}
        self.assertEqual(self.dead([odd], [_cell("GET /a", "attacker", 200)]), [])
        self.assertEqual(self.dead([_cell("GET /a", "attacker", 200)], [odd]), [])

    def test_a_caller_with_no_configuration_gets_no_verdict(self) -> None:
        """Which identities present a credential lives only in the configuration."""
        report = drift.compare(
            _matrix(_cell("GET /a", "anonymous", 200)), _matrix(_cell("GET /a", "anonymous", 401)))
        self.assertEqual(report["credentials_not_live"], [])


class DriftMarkerOnAnUncomparedCellTest(unittest.TestCase):
    """Another identity's marker in a response is a fact that needs no baseline,
    and on a cell the baseline did not have, or could not measure, drift never
    looked at it: a new endpoint serving another tenant's record exited 0."""

    BASE = [_cell("GET /a", "owner", 200, marker="present"), _cell("GET /a", "attacker", 403)]

    def kinds(self, before: list[dict], after: list[dict]) -> list[tuple[str, str]]:
        report = drift.compare(_matrix(*before), _matrix(*after))
        self.code = drift.exit_code(report, "opened")
        return [(c["identity"], c.get("specimen", "")) for c in report["changes"]
                if c["kind"] == "marker_appeared"]

    def test_on_a_new_operation(self) -> None:
        new = [_cell("GET /new", "owner", 200, marker="present"),
               _cell("GET /new", "attacker", 200, marker="present")]
        self.assertEqual(self.kinds(self.BASE, self.BASE + new), [("attacker", "")])
        self.assertEqual(self.code, 1)

    def test_control_a_new_operation_without_it_passes(self) -> None:
        self.assertEqual(
            self.kinds(self.BASE, [*self.BASE, _cell("GET /new", "attacker", 200)]), [])
        self.assertEqual(self.code, 0)

    def test_on_a_cell_the_baseline_could_not_measure(self) -> None:
        before = [*self.BASE, _cell("GET /b", "attacker", None, marker="unknown")]
        after = [*self.BASE, _cell("GET /b", "attacker", 200, marker="present")]
        self.assertEqual(self.kinds(before, after), [("attacker", "")])
        self.assertEqual(self.code, 1)

    def test_in_the_body_of_a_server_error(self) -> None:
        """The status says nothing about access; the marker still crossed."""
        after = [self.BASE[0], _cell("GET /a", "attacker", 500, marker="present")]
        self.assertEqual(self.kinds(self.BASE, after), [("attacker", "")])

    def test_on_a_reseeded_specimen(self) -> None:
        before = [_cell("GET /i", "attacker", 403, specimen="seed-a")]
        after = [_cell("GET /i", "attacker", 200, marker="present", specimen="seed-b")]
        self.assertEqual(self.kinds([*self.BASE, *before], [*self.BASE, *after]),
                         [("attacker", "seed-b")])

    def test_a_reader_that_already_had_it_did_not_gain_it_by_reseeding(self) -> None:
        before = [_cell("GET /i", "attacker", 200, marker="present", specimen="seed-a")]
        after = [_cell("GET /i", "attacker", 200, marker="present", specimen="seed-b")]
        self.assertEqual(self.kinds([*self.BASE, *before], [*self.BASE, *after]), [])

    def test_a_shared_specimen_does_not_excuse_a_new_one(self) -> None:
        """The old specimen is still there, so the new one replaced nothing."""
        shared = _cell("GET /i", "attacker", 200, marker="present", specimen="shared")
        new = _cell("GET /i", "attacker", 200, marker="present", specimen="private")
        self.assertEqual(self.kinds([*self.BASE, shared], [*self.BASE, shared, new]),
                         [("attacker", "private")])


# --------------------------------------------------------------------------
# Configuration that was read as something else.
# --------------------------------------------------------------------------


class CredentialOneLevelTooHighTest(_Case):
    """``"Authorization"`` beside ``headers`` was an annotation, so the identity
    was probed anonymously under its own name and every denial matched."""

    def test_a_credential_named_key_is_refused(self) -> None:
        for key in ("Authorization", "authorization", "token", "bearer", "api_key", "apiKey",
                    "X-Api-Key", "X-Auth-Token", "X-Tenant", "Cookie", "cookies", "password",
                    "access_token", "jwt", "basic_auth", "credentials", "Proxy-Authorization"):
            with self.subTest(key=key):
                config = _config()
                config["identities"]["attacker"] = {"headers": {}, key: "secret-value-123"}
                with self.assertRaises(ConfigError) as caught:
                    self.load(config)
                message = str(caught.exception)
                self.assertIn("headers", message)
                self.assertIn("'attacker'", message)
                self.assertNotIn("secret-value-123", message)

    def test_beside_a_marker_or_real_headers_too(self) -> None:
        for block in ({"marker": OTHER_MARKER}, {"headers": {"Accept": "application/json"}}):
            with self.subTest(block=sorted(block)):
                config = _config()
                config["identities"]["attacker"] = {**block, "Authorization": ATTACKER}
                with self.assertRaises(ConfigError):
                    self.load(config)

    def test_a_header_name_or_header_block_veridor_does_not_know_is_refused(self) -> None:
        for key in ("PRIVATE-TOKEN", "Ocp-Apim-Subscription-Key", "DD-API-KEY",
                    "Sec-WebSocket-Protocol", "request_headers", "httpHeaders", "auth_headers",
                    "authorizationHeader", "bearerAuth", "user_token", "jwt_token",
                    "session_cookie", "token_env", "sid", "oauth", "oauth2", "creds", "pwd",
                    "user_pass", "pat", "JSESSIONID", "PHPSESSID", "Authorisation"):
            with self.subTest(key=key):
                config = _config()
                config["identities"]["attacker"] = {"marker": OTHER_MARKER, key: ATTACKER}
                with self.assertRaises(ConfigError):
                    self.load(config)

    def test_a_note_beside_a_working_credential_loads(self) -> None:
        for note in ("auth", "authentication", "token", "password", "basic", "key_owner"):
            with self.subTest(note=note):
                config = _config()
                config["identities"]["attacker"][note] = "see the vault"
                self.load(config)

    def test_a_key_that_says_there_is_no_credential_is_a_note(self) -> None:
        for key, value in (("auth", "none"), ("auth", "None"), ("token", None), ("auth", False)):
            with self.subTest(key=key, value=value):
                config = _config()
                config["identities"]["attacker"] = {"headers": {}, key: value}
                self.load(config)
        # Control: the same keys with a value, and a header spelled out.
        for key, value in (("auth", "sso"), ("token", ""), ("Authorization", None)):
            with self.subTest(key=key, value=value):
                config = _config()
                config["identities"]["attacker"] = {"headers": {}, key: value}
                with self.assertRaises(ConfigError):
                    self.load(config)

    def test_any_header_of_its_own_counts_as_the_credential(self) -> None:
        for header in ("X-Session-Id", "X-User-Id", "X-Remote-User", "X-Vault-Pat"):
            with self.subTest(header=header):
                config = _config()
                config["identities"]["attacker"] = {"headers": {header: "a-1"}, "auth": "sso"}
                self.load(config)

    def test_a_header_everybody_shares_or_that_only_routes_does_not(self) -> None:
        """A gateway key in every identity is not the credential of this one."""
        for header, value in (("X-Api-Key", "gateway"), ("X-Tenant-Id", "a"),
                              ("X-Idempotency-Key", "i-1")):
            with self.subTest(header=header):
                config = _config()
                config["identities"]["attacker"] = {"headers": {header: value}, "token": ATTACKER}
                if header == "X-Api-Key":
                    config["identities"]["owner"]["headers"][header] = value
                with self.assertRaises(ConfigError) as caught:
                    self.load(config)
                self.assertNotIn(ATTACKER, str(caught.exception))

    def test_a_header_beside_a_working_credential_is_refused_for_what_it_is(self) -> None:
        """The credential is sent, so the message must not say it is not."""
        for key in ("X-Tenant", "Cookie"):
            with self.subTest(key=key):
                config = _config()
                config["identities"]["attacker"][key] = "acme"
                with self.assertRaises(ConfigError) as caught:
                    self.load(config)
                self.assertIn(key, str(caught.exception))
                self.assertNotIn("without its credential", str(caught.exception))

    def test_a_header_line_pasted_as_a_key_is_not_printed(self) -> None:
        for key in ("X-Api-Key: sk-SECRET9", "X-Api-Key=sk-SECRET9", "X-Api-Key sk-SECRET9"):
            with self.subTest(key=key):
                config = _config()
                config["identities"]["attacker"] = {"marker": OTHER_MARKER, key: ""}
                with self.assertRaises(ConfigError) as caught:
                    self.load(config)
                self.assertIn("X-Api-Key", str(caught.exception))
                self.assertNotIn("SECRET9", str(caught.exception))

    def test_annotations_still_load(self) -> None:
        config = _config()
        config["identities"]["attacker"].update(
            {"_token": "rotated in May", "description": "another tenant", "role": "viewer",
             "team": "billing", "owner_email_domain": "example.com",
             "author": "san", "keyboard": "no"})
        self.assertIn("attacker", self.load(config)["identities"])


class DuplicateKeyTest(_Case):
    """JSON keeps the last of two equal keys, so a repeated identity in an
    ``expect`` block, or a second ``checks``, replaced a rule without a word."""

    def test_a_repeated_expectation_is_refused(self) -> None:
        text = json.dumps(_config())
        original = '"attacker": {"status": [401, 403, 404]}'
        self.assertEqual(text.count(original), 1)
        doubled = text.replace(original, original + ', "attacker": {"status": [200]}')
        with self.assertRaises(ConfigError) as caught:
            self.load(doubled)
        self.assertIn("'attacker'", str(caught.exception))
        self.assertIn("more than once", str(caught.exception))
        self.assertIn("load.json", str(caught.exception))

    def test_a_repeated_checks_list_is_refused(self) -> None:
        config = _config()
        other = [{**copy.deepcopy(config["checks"][0]), "id": "other"}]
        with self.assertRaises(ConfigError) as caught:
            self.load(json.dumps(config)[:-1] + f', "checks": {json.dumps(other)}}}')
        self.assertIn("'checks'", str(caught.exception))

    def test_a_repeated_key_in_a_hooks_file_is_refused(self) -> None:
        """Its last `restore` would win, and that is the command that puts the
        guard back."""
        from veridor.cli import _load_hooks  # noqa: PLC0415

        path = self.write("hooks.json", '{"hooks": [{"name": "h", "name": "i"}]}')
        with self.assertRaises(ConfigError) as caught:
            _load_hooks(Path(path))
        self.assertIn("more than once", str(caught.exception))

    def test_a_repeated_annotation_is_not(self) -> None:
        """Veridor never reads a ``_`` key, so repeating one drops nothing."""
        text = json.dumps(_config())
        self.load('{"_comment": "one", "_comment": "two", ' + text[1:])

    def test_a_repeated_identity_named_with_an_underscore_is(self) -> None:
        """In ``expect`` a ``_`` key is an identity's name, not a note."""
        text = json.dumps(_config()).replace('"attacker"', '"_attacker"')
        original = '"_attacker": {"status": [401, 403, 404]}'
        self.assertEqual(text.count(original), 1)
        with self.assertRaises(ConfigError):
            self.load(text.replace(original, original + ', "_attacker": {"status": [200]}'))


# --------------------------------------------------------------------------
# `run`: passes that established nothing.
# --------------------------------------------------------------------------


@slow("runs the engine against a loopback server that denies with a 200")
class DeadTokenOnAnApiThatDeniesWith200Test(_Case):
    """GraphQL and RPC APIs answer an unknown credential 200 with an error body.
    ``200`` plus ``excludes_marker`` then holds for a dead token as it does for a
    working boundary, and the identity's own failed marker_probe was recorded
    and never mentioned."""

    PROBE = {"marker": OTHER_MARKER, "marker_probe": {"method": "GET", "path": "/me"}}

    def config(self, url: str, token: str, **identity) -> dict:
        config = _config(url, statuses=(200,), excludes_marker="owner")
        config["identities"]["attacker"] = {"headers": {"Authorization": token}, **identity}
        return config

    def test_control_the_leak_fails_with_a_live_token(self) -> None:
        target = self.target(denies_with_200=True, attacker=200)
        code, out, _err = self.run_gate(self.config(target.url, ATTACKER))
        self.assertEqual(code, 1, out)

    def test_a_dead_token_is_unproven(self) -> None:
        target = self.target(denies_with_200=True, attacker=200)
        for identity in ({}, self.PROBE):
            with self.subTest(marker_probe=bool(identity)):
                config = self.config(target.url, "Bearer expired", **identity)
                code, out, err = self.run_gate(config, "--require-complete")
                self.assertEqual(code, 3, out)
                self.assertIn("attacker", err)
                code, out, _err = self.run_gate(config)
                self.assertEqual(code, 0, out)
                self.assertIn("Unproven", out)

    def test_a_failed_marker_probe_is_said(self) -> None:
        target = self.target(denies_with_200=True, attacker=200)
        config = self.config(target.url, "Bearer expired", **self.PROBE)
        _code, out, _err = self.run_gate(config)
        self.assertIn("Marker probe failed", out)
        self.assertIn("the marker probe for 'attacker' returned HTTP 200 without the marker", out)

    def test_a_verified_marker_probe_proves_it(self) -> None:
        target = self.target(denies_with_200=True, attacker=200, leaks_marker=False)
        config = self.config(target.url, ATTACKER, **self.PROBE)
        code, out, err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 0, out + err)
        self.assertNotIn("Marker probe failed", out)

    def test_its_own_marker_in_a_check_proves_it(self) -> None:
        """Nothing refuses anybody here, so a 2xx proves nothing; the identity's
        own marker coming back does, as it does for a marker_probe."""
        target = self.target(denies_with_200=True, attacker=200, leaks_marker=False)
        config = self.config(target.url, ATTACKER, marker=OTHER_MARKER)
        code, out, _err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 3, out)
        config["checks"].append({
            "id": "own-record", "request": {"method": "GET", "path": "/me"},
            "expect": {"attacker": {"status": [200], "contains_marker": "attacker"},
                       "owner": {"status": [200]}},
        })
        code, out, err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 0, out + err)

    def test_its_own_401_does_not(self) -> None:
        """A gateway that says 401 to an expired token and 403 to a malformed one
        tells two unknown callers apart, not a known one."""
        check = {"id": "q", "request": {"method": "GET", "path": "/q"},
                 "expect": {"attacker": {"status": [401, 403, 404]}}}
        controls = {("GET", "/q"): {"response": {"status": 403}}}
        for status, proven in ((401, []), (404, [("attacker", ("check", "q"))])):
            with self.subTest(status=status):
                probes = [{"check_id": "q", "identity": "attacker",
                           "response": {"status": status}}]
                self.assertEqual(
                    core._own_marker_proofs(
                        {"checks": [check]}, probes, controls, {"attacker"}), proven)

    def test_a_page_strangers_see_its_marker_on_does_not(self) -> None:
        target = self.target(denies_with_200=True, attacker=200)
        config = self.config(target.url, "Bearer expired", marker=OTHER_MARKER)
        config["checks"].append({
            "id": "profile", "request": {"method": "GET", "path": "/u/attacker"},
            "expect": {"attacker": {"status": [200], "contains_marker": "attacker"},
                       "owner": {"status": [200]}}})
        code, out, _err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 3, out)

    def test_an_uninformative_answer_falls_back_to_the_anonymous_one(self) -> None:
        expectation = {"status": [200], "excludes_marker": "owner"}
        for sham in (400, 406, 429, 503):
            with self.subTest(fabricated=sham):
                self.assertEqual(core._served_unproven_control(
                    expectation, 200, {"response": {"status": sham}}, None, anonymous=200),
                    core.CONTROL_SERVED)
        target = self.target(denies_with_200=True, attacker=200, malformed=400)
        config = self.config(target.url, "Bearer expired")
        config["checks"][0]["expect"]["anonymous"] = {"status": [200]}
        code, out, _err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 3, out)
        self.assertIn("An identity with no credential was answered with a success", out)

    def test_a_redirect_to_the_login_page_tells_them_apart(self) -> None:
        check = {"id": "d", "request": {"method": "GET", "path": "/dash"},
                 "expect": {"attacker": {"status": [200]}}}
        probe = {"check_id": "d", "identity": "attacker", "response": {"status": 200}}
        for sham, proven in ((302, [("attacker", ("check", "d"))]), (200, []), (503, [])):
            with self.subTest(fabricated=sham):
                self.assertEqual(core._own_marker_proofs(
                    {"checks": [check]}, [probe],
                    {("GET", "/dash"): {"response": {"status": sham}}}, {"attacker"}), proven)

    def test_a_cookie_that_changes_on_every_response_is_not_questioned(self) -> None:
        """Rails and Flask re-issue the session cookie each time. The marker_probe
        proved the login; which value the feed was read under does not matter."""
        target = self.target(rotates=True)
        login = {"login": [{"method": "GET", "path": "/login", "expect_status": [200]}],
                 "establishes": {"cookie": "sid"}}
        config = self.config(target.url, ATTACKER)
        config["version"] = 2
        config["checks"][0]["request"]["path"] = "/feed"
        config["identities"]["attacker"] = {"session": login, **self.PROBE}
        code, out, err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 0, out + err)
        target.state["rotates"] = "guest"
        code, out, _err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 3, out)

    def test_a_route_that_refuses_strangers_proves_it(self) -> None:
        """/feed answers everybody; /me answers this identity and refuses the
        fabricated credential, which has to be sent there for that to show."""
        target = self.target()
        config = self.config(target.url, ATTACKER)
        config["checks"][0]["request"]["path"] = "/feed"
        config["checks"].append({
            "id": "me", "request": {"method": "GET", "path": "/me"},
            "expect": {"attacker": {"status": [200]},
                       "owner": {"status": [200], "contains_marker": "owner"}},
        })
        code, out, err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 0, out + err)
        config["checks"].pop()
        config["identities"]["attacker"]["headers"]["Authorization"] = "Bearer expired"
        code, _out, _err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 3)

    def test_an_anonymous_success_shows_it_where_no_fabricated_credential_goes(self) -> None:
        """GraphQL is a POST, and none is sent with one. An identity with no
        credential served on the same request shows the same thing."""
        expectation = {"status": [200], "excludes_marker": "owner"}
        for status, control in ((200, core.CONTROL_SERVED), (401, None), (None, None)):
            with self.subTest(anonymous=status):
                self.assertEqual(core._served_unproven_control(
                    expectation, 200, None, None, anonymous=status), control)

    def test_an_api_that_refuses_an_unknown_credential_is_not_questioned(self) -> None:
        """The fabricated credential drew a 401 here, so the attacker's 200 shows
        the target knew it. An ordinary REST suite must not start exiting 3."""
        target = self.target(attacker=200, leaks_marker=False)
        code, out, err = self.run_gate(self.config(target.url, ATTACKER), "--require-complete")
        self.assertEqual(code, 0, out + err)


@slow("runs the engine against a loopback server whose boundary opens between runs")
class BaselinedDenialThatBecameAccessTest(_Case):
    """A finding's id is the same whether the target refused with the wrong
    status or served the record, so a baselined refusal absorbed the access."""

    def test_the_access_fails_the_gate(self) -> None:
        target = self.target(attacker=404)
        config = _config(target.url, statuses=(403,))
        baseline = str(self.dir / "baseline.json")
        code, _out, _err = self.run_gate(config, "--json", baseline)
        self.assertEqual(code, 1)
        code, out, _err = self.run_gate(config, "--baseline", baseline)
        self.assertEqual(code, 0, out)
        target.state.update(attacker=200, leaks_marker=False)
        for flags, expected in (((), 1), (("--fail-on", "new"), 1), (("--fail-on", "none"), 0)):
            with self.subTest(flags=flags):
                code, out, _err = self.run_gate(config, "--baseline", baseline, *flags)
                self.assertEqual(code, expected, out)
        self.assertIn("1 escalated since the baseline", out)

    def test_a_malformed_marker_control_is_refused_not_a_crash(self) -> None:
        run = self.dir / "run.json"
        self.run_gate(_config(self.target().url), "--json", str(run))
        document = json.loads(run.read_text(encoding="utf-8"))
        for broken in (["x"], {"a": 1}):
            with self.subTest(marker_controls=broken):
                path = self.write("broken.json", {**document, "marker_controls": broken})
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(
                        veridor_main(["report", "--from-run", path, "--format", "sarif"]), 2)

    def test_every_report_says_why_a_baselined_finding_gates(self) -> None:
        target = self.target(attacker=404)
        config = _config(target.url, statuses=(403,))
        baseline, run = str(self.dir / "baseline.json"), str(self.dir / "run.json")
        self.run_gate(config, "--json", baseline)
        target.state.update(attacker=200, leaks_marker=False)
        self.run_gate(config, "--baseline", baseline, "--json", run)
        for name in ("markdown", "junit", "gitlab-sast"):
            with self.subTest(format=name):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    veridor_main(["report", "--from-run", run, "--format", name])
                self.assertIn("access now", out.getvalue())

    def test_baselined_access_stays_accepted(self) -> None:
        target = self.target(attacker=200, leaks_marker=False)
        config = _config(target.url, statuses=(403,))
        baseline = str(self.dir / "baseline.json")
        self.run_gate(config, "--json", baseline)
        code, out, _err = self.run_gate(config, "--baseline", baseline)
        self.assertEqual(code, 0, out)


class BaselinedVerdictComparisonTest(unittest.TestCase):
    def compare(self, was: dict, now: dict) -> dict:
        common = {"id": "f1", "evidence_grade": "ungraded"}
        return core._compare_findings([{**common, **now}], {"findings": [{**common, **was}]})

    def selected(self, regression: dict, policy: str = "new") -> int:
        findings = regression["unchanged"]
        return len(gate._policy_findings(policy, {"findings": findings, "regression": regression}))

    def test_a_refusal_that_became_access_is_selected(self) -> None:
        for was in ("unexpected_denial", "inconclusive"):
            with self.subTest(was=was):
                diff = self.compare({"verdict": was}, {"verdict": "vulnerable"})
                self.assertEqual(len(diff["escalated"]), 1)
                self.assertEqual(self.selected(diff), 1)
                self.assertEqual(self.selected(diff, "new+confirmed"), 1)
                self.assertEqual(self.selected(diff, "confirmed"), 0)

    def test_the_other_direction_is_not(self) -> None:
        for was, now in (("vulnerable", "unexpected_denial"), ("vulnerable", "vulnerable"),
                         ("unexpected_denial", "unexpected_denial")):
            with self.subTest(was=was, now=now):
                diff = self.compare({"verdict": was}, {"verdict": now})
                self.assertEqual(diff["escalated"], [])
                self.assertEqual(self.selected(diff), 0)

    def test_a_baseline_with_no_verdict_falls_back_to_its_status(self) -> None:
        for status, expected in ((404, 1), (200, 0), (None, 0)):
            with self.subTest(status=status):
                diff = self.compare({"evidence": "JIRA-1"} if status is None
                                    else {"evidence": {"actual_status": status}},
                                    {"verdict": "vulnerable"})
                self.assertEqual(self.selected(diff), expected)

    def test_a_marker_that_rose_to_confirmed_is_not_what_new_gates_on(self) -> None:
        """Documented: `new` alone does not see a grade that rose; the default does."""
        diff = self.compare({"verdict": "vulnerable"},
                            {"verdict": "vulnerable", "evidence_grade": "confirmed"})
        self.assertEqual(len(diff["escalated"]), 1)
        self.assertEqual(self.selected(diff), 0)
        self.assertEqual(self.selected(diff, "new+confirmed"), 1)


@slow("runs sequences against a loopback server")
class PermissiveSequenceStepTest(_Case):
    """An assert step accepting both access and denial matches whatever happens.
    A check like that is listed and exits 3 under --require-complete; a step was
    neither."""

    def config(self, url: str, statuses: list[int]) -> dict:
        config = _config(url)
        config.update(version=2, checks=[], sequences=[{
            "id": "read-another-tenant",
            "steps": [
                # Permissive on purpose: a setup step asserts nothing.
                {"role": "setup", "as": "owner", "expect": {"status": [200, 404]},
                 "request": {"method": "GET", "path": "/inv/1"}},
                {"role": "assert", "as": "attacker", "expect": {"status": statuses},
                 "request": {"method": "GET", "path": "/inv/1"}},
            ],
        }])
        return config

    def test_it_is_listed_and_gated(self) -> None:
        target = self.target(attacker=200, leaks_marker=False)
        config = self.config(target.url, [200, 403, 404])
        document = self.dir / "run.json"
        sarif = self.dir / "run.sarif"
        code, out, err = self.run_gate(
            config, "--require-complete", "--json", str(document), "--sarif", str(sarif))
        self.assertEqual(code, 3, out)
        self.assertIn("accept both access and denial", err)
        entries = json.loads(document.read_text(encoding="utf-8"))["non_asserting_expectations"]
        self.assertEqual([(e["check_id"], e["identity"], e["step_index"]) for e in entries],
                         [("read-another-tenant", "attacker", 1)])
        self.assertIn("step 1", out)
        results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
        self.assertEqual([r["ruleId"] for r in results], ["VERIDOR-VACUOUS-001"])
        rendered = io.StringIO()
        with contextlib.redirect_stdout(rendered):
            self.assertEqual(veridor_main(
                ["report", "--from-run", str(document), "--format", "junit"]), 0)
        self.assertIn("Non-asserting: expectation [200, 403, 404]", rendered.getvalue())

    def test_a_step_that_decides_is_not(self) -> None:
        target = self.target(attacker=404)
        config = self.config(target.url, [403, 404])
        config["identities"]["attacker"].update(
            marker=OTHER_MARKER, marker_probe={"method": "GET", "path": "/me"})
        code, out, err = self.run_gate(config, "--require-complete")
        self.assertEqual(code, 0, out + err)


class PermissiveStepIdentityTest(unittest.TestCase):
    def test_two_steps_do_not_share_a_fingerprint(self) -> None:
        entry = {"check_id": "s", "identity": "a"}
        check = core._vacuous_fingerprint(entry)
        steps = {core._vacuous_fingerprint({**entry, "step_index": n}) for n in (1, 2)}
        self.assertEqual(len(steps | {check}), 3)


# --------------------------------------------------------------------------
# A response that never ends, and a marker that was never there.
# --------------------------------------------------------------------------


@slow("holds a connection to a loopback server that answers one byte at a time")
class TricklingResponseTest(_Case):
    """A socket timeout bounds one read, so a byte every 50 ms reset it forever:
    neither target.timeout_seconds nor map's --max-run-seconds ever fired."""

    LIMIT = 30.0

    def bounded(self, *args: str) -> tuple[int, str, str, float]:
        """Run in a thread, so a hang fails this test instead of the suite."""
        result: list = []
        started = time.monotonic()
        out, err = io.StringIO(), io.StringIO()

        def go() -> None:
            result.append(veridor_main([*args, "--output-dir", str(self.dir / "out")]))

        thread = threading.Thread(target=go, daemon=True)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            thread.start()
            thread.join(self.LIMIT)
        if thread.is_alive():
            self.fail(f"still running after {self.LIMIT:g}s")
        return result[0], out.getvalue(), err.getvalue(), time.monotonic() - started

    def settings(self, trickle: str) -> dict:
        config = _config(self.target(trickle=trickle).url, statuses=(403,))
        config["target"]["timeout_seconds"] = 0.3
        return config

    def test_run_gives_up_on_the_response(self) -> None:
        for where in ("body", "headers"):
            with self.subTest(trickles=where):
                path = self.write("veridor.json", self.settings(where))
                code, out, _err, seconds = self.bounded(
                    "run", "--config", path, "--no-prove-liveness")
                self.assertEqual(code, 3)
                self.assertIn("did not finish within 1.2s", out)
                self.assertLess(seconds, 10)

    def test_map_gives_up_on_the_response(self) -> None:
        path = self.write("veridor.json", self.settings("body"))
        spec = self.write("spec.json", _spec("/inv/1"))
        code, _out, _err, seconds = self.bounded(
            "map", "--config", path, "--openapi", spec, "--rate", "10")
        self.assertEqual(code, 3)
        self.assertLess(seconds, 15)

    def test_time_spent_connecting_is_not_counted(self) -> None:
        """A name whose first addresses are dead takes a timeout each to reach."""
        target = self.target()
        connect = socket.create_connection

        def slowly(*args, **kwargs):
            time.sleep(1.4)
            return connect(*args, **kwargs)

        with mock.patch.object(socket, "create_connection", slowly):
            result = core._perform_request(target.url, 0.3, {"path": "/public"}, {})
        self.assertIsNone(result["error"])
        self.assertEqual(result["response"]["status"], 200)

    def test_a_slow_response_that_finishes_is_still_read(self) -> None:
        """Steady progress past timeout_seconds is not a stall: the limit on the
        whole response is four times it."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def answer() -> None:
            connection, _ = listener.accept()
            with connection:
                connection.recv(65536)
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")
                for _ in range(10):
                    time.sleep(0.08)
                    connection.sendall(b"z")

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        result = core._perform_request(
            f"http://127.0.0.1:{listener.getsockname()[1]}", 0.5, {"path": "/"}, {})
        thread.join(5)
        self.assertIsNone(result["error"])
        self.assertEqual(result["response"]["body_bytes"], 10)
        self.assertGreater(result["response"]["duration_ms"], 500)


@slow("maps a loopback server")
class MarkerNeverObservedTest(_Case):
    """With a marker declared and planted nowhere, `marker_reach` and
    `marker_appeared` cannot fire, and `map` said nothing about it."""

    def map(self, marker: str) -> tuple[int, str, str]:
        config = _config(self.target(attacker=200).url)
        config["identities"]["owner"]["marker"] = marker
        return self.veridor(
            "map", "--config", self.write("veridor.json", config), "--openapi",
            self.write("spec.json", _spec("/inv/1")), "--rate", "10",
            "--candidates", str(self.dir / "candidates.json"))

    def notes(self) -> list[str]:
        document = json.loads((self.dir / "candidates.json").read_text(encoding="utf-8"))
        return [note["code"] for note in document["notes"]]

    def test_it_is_said(self) -> None:
        code, out, _err = self.map(OTHER_MARKER)
        self.assertEqual(code, 0)
        self.assertIn("marker_never_observed", self.notes())
        self.assertIn("MARKER WAS NEVER SEEN", out)

    def test_control_a_planted_marker_is_not_questioned(self) -> None:
        _code, out, _err = self.map(MARKER)
        self.assertNotIn("marker_never_observed", self.notes())
        self.assertNotIn("MARKER WAS NEVER SEEN", out)


if __name__ == "__main__":
    unittest.main()
