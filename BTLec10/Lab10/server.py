"""Loopback Key Server for encrypted group publishing and LKH rekeying."""

import argparse
import socketserver
import threading
from dataclasses import dataclass
from pathlib import Path

from abac import ACTION, GROUP_RESOURCE, evaluate, local_minute, parse_minute
from config import DEFAULT_DIR, HOST, PORT, load_server
from crypto_utils import InvalidMessage, fields, json_bytes, uint
from key_manager import KeyManager
from lkh_tree import MembershipError
from multicast import MAX_PAYLOAD, Publisher
from protocol import Idle, TransportError, Wire, accept_identity

OUTPUT_LOCK = threading.Lock()


def emit(event, **details):
    with OUTPUT_LOCK:
        print(json_bytes({"event": event, **details}).decode("ascii"), flush=True)


@dataclass(eq=False, repr=False)
class Peer:
    name: str
    channel: object
    last_request: int = 0
    acknowledged: int = 0


class Controller:
    def __init__(self, capacity, members, clock=local_minute, captures=None):
        self.manager = KeyManager(capacity)
        self.members = members
        self.clock = clock
        self.captures = captures
        self.publisher = Publisher()
        self.peers = {}
        self.lock = threading.RLock()

    def _record(self, name, packet):
        if self.captures is None:
            return
        try:
            with (self.captures / name).open("xb") as handle:
                handle.write(json_bytes(packet) + b"\n")
        except OSError:
            emit("capture_unavailable", file=name)

    def _send(self, deliveries):
        failures = []
        for peer, message in deliveries:
            if self.peers.get(peer.name) is not peer:
                continue
            try:
                peer.channel.send(message)
            except (TransportError, InvalidMessage):
                failures.append(peer)
        return failures

    def _deliver(self, deliveries):
        failures = self._send(deliveries)
        if failures:
            self._remove_failed(failures)

    def _change(self, peer, joining):
        if joining:
            message = self.manager.join(peer.name, self.members[peer.name].slot)
            peer.acknowledged = 0
        else:
            message = self.manager.leave(peer.name)
            peer.acknowledged = 0
        tree = self.manager.tree
        count = len(message["PAYLOAD"])
        emit("membership", change=message["MSG_TYPE"], member=peer.name,
             epoch=self.manager.epoch, blocks=count,
             targets=[[row["Node_ID"], row["Under_Node_ID"]] for row in message["PAYLOAD"]],
             active=len(tree.members))
        self._record(f"rekey-{self.manager.epoch}.json", message)
        deliveries = []
        for name in tree.members:
            recipient = self.peers.get(name)
            if recipient is None:
                continue
            if name == peer.name:
                deliveries.append((peer, {"event": "enrolled", "data": self.manager.enrollment(peer.name)}))
            else:
                deliveries.append((recipient, {"event": "rekey", "data": message}))
        return deliveries, count

    def _remove_failed(self, peers):
        # Close failing connections before rekeying so they receive no later epochs.
        while peers:
            current = [peer for peer in dict.fromkeys(peers) if self.peers.get(peer.name) is peer]
            for peer in current:
                del self.peers[peer.name]
                peer.channel.close()
                emit("disconnected", member=peer.name)
            peers = []
            for peer in current:
                if peer.name in self.manager.tree.members:
                    deliveries, _ = self._change(peer, joining=False)
                    peers.extend(self._send(deliveries))

    def _reply(self, peer, request_id, ok, **details):
        self._deliver([(peer, {"event": "reply", "id": request_id, "ok": ok, **details})])

    def _publish(self, peer, request_id, payload):
        if not isinstance(payload, str):
            raise InvalidMessage("invalid_payload")
        try:
            data = payload.encode("utf-8")
        except UnicodeError as exc:
            raise InvalidMessage("invalid_unicode") from exc
        if len(data) > MAX_PAYLOAD:
            raise InvalidMessage("payload_too_large")
        tree = self.manager.tree
        if peer.name not in tree.members:
            raise MembershipError("not_member")
        if peer.acknowledged != self.manager.epoch:
            raise InvalidMessage("epoch_not_acknowledged")
        minute = self.clock()
        role = self.members[peer.name].role
        decision = evaluate(role, ACTION, minute, resource=GROUP_RESOURCE)
        emit("abac", subject=peer.name, role=role, action=ACTION, resource=GROUP_RESOURCE,
             time=f"{minute // 60:02}:{minute % 60:02}" if type(minute) is int else None,
             decision="ALLOW" if decision.allowed else "DENY", reason=decision.reason)
        if not decision.allowed:
            self._reply(peer, request_id, False, error=decision.reason)
            return
        packet = self.publisher.publish(tree.root_key, self.manager.epoch, peer.name, data)
        epoch, sequence = packet["epoch"], packet["sequence"]
        self._record(f"multicast-{epoch}-{sequence}.json", packet)
        targets = [(self.peers[name], {"event": "multicast", "data": packet}) for name in tree.members]
        self._deliver(targets)
        emit("multicast_sent", epoch=epoch, sequence=sequence, targets=len(targets), size=len(data))
        self._reply(peer, request_id, True, epoch=epoch, sequence=sequence)

    def command(self, peer, request):
        if self.peers.get(peer.name) is not peer:
            raise TransportError("connection_replaced")
        op = request.get("op")
        if op == "ack":
            fields(request, "op", "epoch")
            epoch = uint(request["epoch"], 64, 1)
            if epoch > self.manager.epoch:
                raise InvalidMessage("invalid_acknowledgment")
            if peer.name in self.manager.tree.members:
                peer.acknowledged = max(peer.acknowledged, epoch)
            return
        request_id = uint(request.get("id"), 64, 1)
        if request_id <= peer.last_request:
            self._reply(peer, request_id, False, error="duplicate_request")
            return
        peer.last_request = request_id
        try:
            if op == "publish":
                fields(request, "op", "id", "payload")
                self._publish(peer, request_id, request["payload"])
                return
            fields(request, "op", "id")
            if op in ("join", "leave"):
                deliveries, count = self._change(peer, joining=op == "join")
                event_epoch = self.manager.epoch
                self._deliver(deliveries)
                self._reply(peer, request_id, True, change=op, epoch=event_epoch, blocks=count)
            elif op == "tree":
                self._reply(peer, request_id, True, epoch=self.manager.epoch,
                            height=self.manager.tree.height, nodes=self.manager.tree.describe())
            else:
                raise InvalidMessage("unknown_operation")
        except (MembershipError, InvalidMessage) as exc:
            emit("request_rejected", member=peer.name, reason=str(exc))
            self._reply(peer, request_id, False, error=str(exc))

    def handle(self, sock):
        wire = Wire(sock)
        peer = None
        try:
            name, channel = accept_identity(wire, self.members)
            with self.lock:
                if name in self.peers:
                    channel.send({"event": "rejected", "error": "identity_already_connected"})
                    return
                peer = Peer(name, channel)
                self.peers[name] = peer
                channel.send({"event": "ready", "member": name, "role": self.members[name].role,
                              "capacity": self.manager.tree.capacity})
                emit("authenticated", member=name, role=self.members[name].role)
            while True:
                try:
                    request = channel.receive(idle=True)
                except Idle:
                    continue
                with self.lock:
                    self.command(peer, request)
        except (TransportError, InvalidMessage) as exc:
            emit("connection_closed", member=peer.name if peer else None, reason=str(exc))
        finally:
            if peer is not None:
                with self.lock:
                    self._remove_failed([peer])
            wire.close()


class Listener(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 32
    allow_reuse_address = False

    def __init__(self, port, handler):
        self.slots = threading.BoundedSemaphore(48)
        super().__init__((HOST, port), handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_DIR / "server.json")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--demo-time", help="fixed server-side HH:MM for a repeatable demo")
    parser.add_argument("--capture-dir", type=Path, help="optional local directory for ciphertext envelopes")
    args = parser.parse_args()
    try:
        capacity, members = load_server(args.config)
        clock = local_minute
        if args.demo_time is not None:
            fixed_minute = parse_minute(args.demo_time)
            clock = lambda: fixed_minute
        if args.capture_dir:
            args.capture_dir.mkdir(parents=True, exist_ok=True)
        controller = Controller(capacity, members, clock, args.capture_dir)

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                controller.handle(self.request)

        with Listener(args.port, Handler) as listener:
            emit("listening", host=HOST, port=listener.server_address[1],
                 capacity=capacity, height=controller.manager.tree.height,
                 clock="fixed" if args.demo_time else "local", time=args.demo_time)
            try:
                listener.serve_forever()
            except KeyboardInterrupt:
                pass
    except (OSError, ValueError, OverflowError) as exc:
        parser.exit(1, f"Key Server: {exc}\n")


if __name__ == "__main__":
    main()
