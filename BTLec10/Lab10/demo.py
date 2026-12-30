"""Run the reproducible loopback demo with real server and client processes."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from config import init_demo

LAB = Path(__file__).resolve().parent


class Child:
    def __init__(self, script, args, log=None):
        self.lines = []
        self.events = []
        self.condition = threading.Condition()
        self.finished = False
        self.process = subprocess.Popen(
            [sys.executable, "-B", "-u", str(LAB / script), *map(str, args)],
            cwd=LAB, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        self.worker = threading.Thread(target=self._collect, args=(log,), daemon=True)
        self.worker.start()

    def _collect(self, log):
        try:
            with self.process.stdout:
                for line in self.process.stdout:
                    with self.condition:
                        self.lines.append(line)
                        try:
                            event = json.loads(line)
                        except ValueError:
                            event = None
                        if isinstance(event, dict):
                            self.events.append(event)
                        self.condition.notify_all()
        finally:
            if log is not None:
                log.write_text("".join(self.lines), encoding="utf-8")
            with self.condition:
                self.finished = True
                self.condition.notify_all()

    def send(self, command):
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()

    def mark(self):
        with self.condition:
            return len(self.events)

    def wait(self, event, *, after=0, timeout=12, **criteria):
        end = time.monotonic() + timeout
        with self.condition:
            while True:
                for item in self.events[after:]:
                    if item.get("event") == event and all(item.get(k) == v for k, v in criteria.items()):
                        return item
                remaining = end - time.monotonic()
                if self.finished or remaining <= 0:
                    raise RuntimeError(f"Missing {event} {criteria}: {''.join(self.lines[-8:])}")
                self.condition.wait(remaining)

    def ask(self, command):
        mark = self.mark()
        self.send(command)
        return self.wait("reply", after=mark)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        self.process.wait(timeout=6)
        self.process.stdin.close()
        self.worker.join(timeout=6)


class Rig:
    def __init__(self, temp, moment="12:00", logs=None, label="noon"):
        self.root = Path(temp)
        self.credentials = self.root / "credentials"
        self.captures = self.root / "captures"
        self.logs = logs
        self.label = label
        self.stack = ExitStack()
        self.children = {}
        init_demo(self.credentials)
        self.moment = moment

    def __enter__(self):
        try:
            self.server = self.start("server.py", "server", [
                "--config", self.credentials / "server.json", "--port", 0,
                "--demo-time", self.moment, "--capture-dir", self.captures,
            ])
            self.listening = self.server.wait("listening")
            self.port = self.listening["port"]
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *args):
        return self.stack.__exit__(*args)

    def start(self, script, name, args):
        log = self.logs / f"{self.label}-{name}.log" if self.logs else None
        child = Child(script, args, log)
        self.stack.callback(child.stop)
        return child

    def client(self, number):
        name = f"Client_{number}"
        child = self.start("client.py", name, [
            "--config", self.credentials / f"{name}.json", "--port", self.port,
        ])
        child.wait("ready", member=name)
        self.children[number] = child
        return child

    def join(self, number, *active):
        reply = self.children[number].ask("join")
        if reply["ok"] is not True:
            raise RuntimeError(f"JOIN failed: {reply}")
        for member in (number, *active):
            self.children[member].wait("keys_updated", epoch=reply["epoch"])
        return reply

    def publish(self, sender, payload, recipients):
        reply = self.children[sender].ask("publish " + payload)
        if reply["ok"] is not True:
            raise RuntimeError(f"Publish failed: {reply}")
        for member in recipients:
            self.children[member].wait("multicast_received", epoch=reply["epoch"],
                                       sequence=reply["sequence"], size=len(payload.encode("utf-8")))
        return self.captures / f"multicast-{reply['epoch']}-{reply['sequence']}.json"


def demo_membership(rig, record):
    clients = {number: rig.client(number) for number in (1, 3, 4, 7)}
    record(f"Server PID {rig.server.process.pid} at {rig.listening['host']}:{rig.port}"
           f" | capacity={rig.listening['capacity']} height={rig.listening['height']}")
    record("Client PIDs " + ", ".join(f"Client_{i}={child.process.pid}" for i, child in clients.items()))
    rig.join(1)
    rig.join(4, 1)
    rig.join(7, 1, 4)
    tree = clients[1].ask("tree")
    if not tree["ok"] or tree["height"] != 3:
        raise RuntimeError(f"Missing height-3 tree: {tree}")
    members = {node["member_id"]: node["node_id"] for node in tree["nodes"] if node["member_id"]}
    record(f"Initial live leaves {members}")
    old = rig.publish(1, "Hệ phân tán", (1, 4, 7))
    joined = rig.join(3, 1, 4, 7)
    event = rig.server.wait("membership", member="Client_3", change="JOIN", epoch=joined["epoch"])
    if event["targets"] != [[5, 5], [2, 2], [1, 1]]:
        raise RuntimeError(f"Unexpected JOIN rekey layout: {event}")
    record(f"JOIN Client_3 epoch={joined['epoch']} blocks={event['blocks']} (new node, holder)={event['targets']}")
    mark = clients[3].mark()
    clients[3].send(f"probe {old}")
    denied = clients[3].wait("probe", after=mark, outcome="invalid_tag")
    record(f"Forward secrecy (slide 09, JOIN) | Client_3 probes {old.name} -> {denied['outcome']}")
    rig.publish(1, "", (1, 3, 4, 7))

    leave = clients[7].ask("leave")
    if leave["ok"] is not True:
        raise RuntimeError(f"LEAVE failed: {leave}")
    event = rig.server.wait("membership", member="Client_7", change="LEAVE", epoch=leave["epoch"])
    if event["targets"] != [[1, 2]]:
        raise RuntimeError(f"Unexpected LEAVE rekey layout: {event}")
    for member in (1, 3, 4):
        clients[member].wait("keys_updated", epoch=leave["epoch"])
    record(f"LEAVE Client_7 epoch={leave['epoch']} blocks={event['blocks']} (new node, holder)={event['targets']}")
    new = rig.publish(1, "after leave", (1, 3, 4))
    mark = clients[7].mark()
    clients[7].send(f"probe {new}")
    denied = clients[7].wait("probe", after=mark, outcome="invalid_tag")
    record(f"Backward secrecy (slide 09, LEAVE) | Client_7 probes {new.name} -> {denied['outcome']}")
    record(f"AES-256-GCM | Client_1, Client_3, Client_4 authenticated {new.name}")

    mark = clients[1].mark()
    clients[1].send(f"probe-rekey {rig.captures / ('rekey-' + str(joined['epoch']) + '.json')}")
    stale = clients[1].wait("probe_rekey", after=mark, outcome="stale_epoch")
    record(f"Epoch replay check | Client_1 probes superseded JOIN -> {stale['outcome']}")

    reject = clients[3].ask("publish subscriber attempt")
    if reject.get("ok") is not False or reject.get("error") != "publisher_required":
        raise RuntimeError(f"Subscriber unexpectedly permitted: {reject}")
    for name, decision in (("Client_1", "ALLOW"), ("Client_3", "DENY")):
        result = rig.server.wait("abac", subject=name, decision=decision)
        record(f"ABAC | {name} {result['role']} at {result['time']} -> {result['decision']} ({result['reason']})")


def demo_outside(rig, record):
    for number in (1, 3, 7):
        rig.client(number)
    rig.join(1)
    rig.join(3, 1)
    rig.join(7, 1, 3)
    denied = rig.children[1].ask("publish outside hours")
    if denied.get("ok") is not False or denied.get("error") != "outside_publish_window":
        raise RuntimeError(f"Outside-hours publication unexpectedly permitted: {denied}")
    result = rig.server.wait("abac", subject="Client_1", decision="DENY")
    record(f"ABAC | Client_1 {result['role']} at {result['time']} -> {result['decision']} ({result['reason']})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, default=LAB / "logs")
    args = parser.parse_args()
    args.logs.mkdir(parents=True, exist_ok=True)
    with (args.logs / "demo.log").open("w", encoding="utf-8", buffering=1) as trace:
        def record(line):
            print(line, flush=True)
            trace.write(line + "\n")

        record("Lab 10 | Live TCP process demo")
        with tempfile.TemporaryDirectory(prefix="lab10-demo-") as directory:
            root = Path(directory)
            with Rig(root / "noon", logs=args.logs) as rig:
                demo_membership(rig, record)
            with Rig(root / "morning", moment="07:59", logs=args.logs, label="morning") as rig:
                demo_outside(rig, record)
        record("All demo assertions passed.")


if __name__ == "__main__":
    main()
