"""Group Client CLI. Run one process per member identity."""

import argparse
import sys
import threading
from pathlib import Path

from config import PORT, load_client, valid_capacity
from crypto_utils import InvalidMessage, fields, json_bytes, parse_json, uint
from key_manager import ClientKeys
from multicast import MAX_PAYLOAD, open_packet
from protocol import Idle, TransportError, connect

OUTPUT_LOCK = threading.Lock()


def emit(event, **data):
    with OUTPUT_LOCK:
        print(json_bytes({"event": event, **data}).decode("ascii"), flush=True)


class Client:
    def __init__(self, channel, name, ready):
        fields(ready, "event", "member", "role", "capacity")
        self.channel = channel
        self.capacity = ready["capacity"]
        if (ready["event"] != "ready" or ready["member"] != name
                or not valid_capacity(self.capacity) or ready["role"] not in ("Publisher", "Subscriber")):
            raise InvalidMessage("invalid_server_confirmation")
        self.keys = None
        self.active = False
        self.last_sequence = 0
        self.last_request = 0
        self.lock = threading.Lock()
        self.closing = threading.Event()
        emit("ready", member=name, role=ready["role"], capacity=self.capacity)

    def _install(self, keys, cause, blocks=None):
        self.channel.send({"op": "ack", "epoch": keys.epoch})
        self.keys = keys
        self.active = True
        self.last_sequence = 0
        emit("keys_updated", cause=cause, epoch=keys.epoch, leaf=keys.leaf,
             key_count=len(keys.keys), blocks=blocks)

    def receive(self):
        while not self.closing.is_set():
            try:
                message = self.channel.receive(idle=True)
            except Idle:
                continue
            except (TransportError, InvalidMessage) as exc:
                if not self.closing.is_set():
                    emit("connection_lost", reason=str(exc))
                self.channel.close()
                return
            try:
                with self.lock:
                    self._handle(message)
            except (TransportError, InvalidMessage) as exc:
                emit("message_rejected", reason=str(exc))
                self.channel.close()
                return

    def _handle(self, message):
        event = message.get("event")
        if event == "reply":
            if message.get("ok") is True and message.get("change") == "leave":
                # Keep the former key only for the explicit local ciphertext probe.
                self.active = False
            emit("reply", **{key: value for key, value in message.items() if key != "event"})
            return
        fields(message, "event", "data")
        data = message["data"]
        if event == "enrolled":
            previous = self.keys.epoch if self.keys else 0
            self._install(ClientKeys.enroll(self.capacity, data, previous), "JOIN")
        elif event == "rekey" and self.active:
            updated = self.keys.updated(data)
            self._install(updated, data["MSG_TYPE"], len(data["PAYLOAD"]))
        elif event == "multicast" and self.active:
            if not isinstance(data, dict) or data.get("epoch") != self.keys.epoch:
                raise InvalidMessage("multicast_epoch_mismatch")
            sequence = uint(data.get("sequence"), 32, 1)
            if sequence <= self.last_sequence:
                raise InvalidMessage("multicast_replay")
            payload = open_packet(self.keys.root_key, data)
            self.last_sequence = sequence
            emit("multicast_received", epoch=self.keys.epoch, sequence=sequence,
                 sender=data["sender"], size=len(payload))
        else:
            raise InvalidMessage("unexpected_event")

    def probe(self, path, *, rekey=False):
        with self.lock:
            if self.keys is None:
                raise InvalidMessage("no_group_key")
            with Path(path).open("rb") as handle:
                data = parse_json(handle.read(1024 * 1024))
            try:
                if rekey:
                    self.keys.updated(data)
                    emit("probe_rekey", outcome="valid")
                else:
                    payload = open_packet(self.keys.root_key, data)
                    emit("probe", outcome="decrypted", size=len(payload))
            except InvalidMessage as exc:
                emit("probe_rekey" if rekey else "probe", outcome=str(exc))

    def command(self, line):
        op, _, value = line.rstrip("\r\n").partition(" ")
        if not op:
            return
        if op in ("probe", "probe-rekey") and value:
            self.probe(value, rekey=op == "probe-rekey")
        elif op == "publish" or (op in ("join", "leave", "tree") and not value):
            self.last_request += 1
            request = {"op": op, "id": self.last_request}
            if op == "publish":
                try:
                    size = len(value.encode("utf-8"))
                except UnicodeError as exc:
                    raise InvalidMessage("invalid_unicode") from exc
                if size > MAX_PAYLOAD:
                    raise InvalidMessage("payload_too_large")
                request["payload"] = value
            self.channel.send(request)
        else:
            raise InvalidMessage("commands: join, leave, tree, publish TEXT, probe PATH, probe-rekey PATH, quit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()
    channel = None
    try:
        name, secret = load_client(args.config)
        channel = connect(name, secret, args.port)
        client = Client(channel, name, channel.receive())
    except (OSError, ValueError, OverflowError) as exc:
        if channel is not None:
            channel.close()
        parser.exit(1, f"Client: {exc}\n")
    worker = threading.Thread(target=client.receive, daemon=True)
    worker.start()
    try:
        for line in sys.stdin:
            if line.strip() == "quit":
                break
            try:
                client.command(line)
            except (OSError, InvalidMessage) as exc:
                emit("command_rejected", reason=str(exc) if isinstance(exc, InvalidMessage) else "io_error")
    except KeyboardInterrupt:
        pass
    finally:
        client.closing.set()
        channel.close()
        worker.join(timeout=4)


if __name__ == "__main__":
    main()
