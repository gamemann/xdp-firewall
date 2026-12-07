"""Exercise the normal CLI against the map fixtures in list_maps.c."""

import json
import os
import subprocess
import sys


def run(*args, scenario="normal", code=0):
    result = subprocess.run(
        [sys.argv[1], *args],
        env=dict(os.environ, LIST_SCENARIO=scenario),
        capture_output=True,
        text=True,
    )
    assert result.returncode == code, (result.args, result.returncode, result.stderr)
    return result.stdout


filters, ranges, v4, v6 = json.loads(run("--json"))
assert [entry["live_slot"] for entry in filters["entries"]] == [0, 1]
assert [entry["action"] for entry in filters["entries"]] == ["drop", "allow"]
assert filters["entries"][0]["tcp_syn"] == 0 and "tcp_ack" not in filters["entries"][0]
assert filters["entries"][0]["tcp_dport_min"] == 443
assert ranges["entries"] == [{"cidr": "198.51.100.0/24"}]
permanent, active = v4["entries"]
assert permanent == {"ip": "192.0.2.1", "expiry": "permanent"}
assert active["ip"] == "192.0.2.2" and active["expiry"] == "active"
assert active["remaining_seconds"] >= 1
assert v6["entries"] == [{"ip": "2001:db8::42", "expiry": "permanent"}]
blocks = json.loads(run("-m", "2", "--include-expired", "--json"))
assert [section["mode"] for section in blocks] == [2, 2]
assert blocks[0]["entries"][-1] == {"ip": "192.0.2.3", "expiry": "expired"}
assert "192.0.2.1 expiry=permanent" in run("--mode", "2")
assert all(
    s["status"] == "available" and not s["entries"]
    for s in json.loads(run("--json", scenario="empty"))
)
assert json.loads(run("--json", scenario="partial"))[1]["status"] == "unavailable"
assert (
    json.loads(run("-m1", "--json", scenario="partial", code=1))[0]["status"]
    == "unavailable"
)
assert all(
    s["status"] == "unavailable"
    for s in json.loads(run("--json", scenario="missing", code=1))
)
assert json.loads(run("--json", scenario="bad_size", code=1))[0]["status"] == "error"
assert json.loads(run("--json", scenario="denied", code=1))[2]["status"] == "error"
run("-m", "0oops", code=1)
run("unexpected", code=1)
assert "--include-expired" in run("--help")
print("xdpfw-list CLI tests passed")
