"""Bounded TCP framing and per-direction authenticated lab connections."""

import secrets
import socket
import struct
import threading
import time

from config import HOST, identity
from crypto_utils import (
    InvalidMessage, decode, decrypt, derive, encode, encrypt, fields, json_bytes, parse_json, uint,
)

MAX_FRAME = 1024 * 1024
FRAME_TIMEOUT = 3.0
POLL = 0.25
HEADER = struct.Struct("!I")
VERSION = 1


class TransportError(ConnectionError):
    pass


class Idle(TimeoutError):
    """The connection is open and has supplied no next frame yet."""


class Wire:
    def __init__(self, sock, timeout=FRAME_TIMEOUT, max_frame=MAX_FRAME):
        self.sock = sock
        self.timeout = timeout
        self.max_frame = max_frame
        sock.settimeout(min(POLL, timeout))

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()

    def _read_exact(self, size, deadline, idle):
        data = bytearray()
        while len(data) < size:
            if time.monotonic() >= deadline:
                raise TransportError("receive_timeout")
            try:
                part = self.sock.recv(size - len(data))
            except socket.timeout:
                if idle and not data:
                    raise Idle()
                continue
            except OSError as exc:
                raise TransportError("receive_failed") from exc
            if not part:
                raise TransportError("peer_closed" if not data else "truncated_frame")
            data.extend(part)
        return bytes(data)

    def receive(self, *, idle=False):
        deadline = time.monotonic() + self.timeout
        size, = HEADER.unpack(self._read_exact(HEADER.size, deadline, idle))
        if not 1 <= size <= self.max_frame:
            raise InvalidMessage("invalid_frame_size")
        obj = parse_json(self._read_exact(size, deadline, False))
        if not isinstance(obj, dict):
            raise InvalidMessage("expected_json_object")
        return obj

    def send(self, obj):
        data = json_bytes(obj)
        if not 1 <= len(data) <= self.max_frame:
            raise InvalidMessage("invalid_frame_size")
        payload = memoryview(HEADER.pack(len(data)) + data)
        deadline = time.monotonic() + self.timeout
        while payload:
            if time.monotonic() >= deadline:
                raise TransportError("send_timeout")
            try:
                sent = self.sock.send(payload)
            except socket.timeout:
                continue
            except OSError as exc:
                raise TransportError("send_failed") from exc
            if not sent:
                raise TransportError("peer_closed")
            payload = payload[sent:]


class Channel:
    def __init__(self, wire, outbound, inbound, direction):
        self.wire = wire
        self.outbound = outbound
        self.inbound = inbound
        self.direction = direction
        self.sent = self.received = 0
        self.send_lock = threading.Lock()

    def close(self):
        self.wire.close()

    def send(self, message):
        with self.send_lock:
            seq = uint(self.sent, 96)
            self.sent += 1
            aad = json_bytes(["channel", VERSION, self.direction, seq])
            ciphertext = encrypt(self.outbound, seq.to_bytes(12, "big"), json_bytes(message), aad)
            self.wire.send({"v": VERSION, "seq": seq, "box": encode(ciphertext)})

    def receive(self, *, idle=False):
        obj = self.wire.receive(idle=idle)
        fields(obj, "v", "seq", "box")
        seq = uint(obj["seq"], 96)
        if uint(obj["v"], 8) != VERSION or seq != self.received:
            raise InvalidMessage("unexpected_channel_sequence")
        aad = json_bytes(["channel", VERSION, 1 - self.direction, seq])
        message = parse_json(decrypt(self.inbound, seq.to_bytes(12, "big"), decode(obj["box"]), aad))
        if not isinstance(message, dict):
            raise InvalidMessage("expected_channel_object")
        self.received += 1
        return message


def _channel(wire, name, secret, first, second, server):
    material = derive(secret, ["connection", name, VERSION], salt=first + second, length=64)
    if server:
        return Channel(wire, material[32:], material[:32], 1)
    return Channel(wire, material[:32], material[32:], 0)


def accept_identity(wire, members):
    hello = wire.receive()
    fields(hello, "v", "member_id", "nonce")
    name = identity(hello["member_id"])
    member = members.get(name)
    if uint(hello["v"], 8) != VERSION or member is None:
        raise InvalidMessage("unrecognized_identity")
    first = decode(hello["nonce"], 16)
    second = secrets.token_bytes(16)
    wire.send({"challenge": encode(second)})
    channel = _channel(wire, name, member.secret, first, second, server=True)
    if channel.receive() != {"op": "authenticate"}:
        raise InvalidMessage("invalid_identity_proof")
    return name, channel


def connect(name, secret, port):
    try:
        sock = socket.create_connection((HOST, port), timeout=FRAME_TIMEOUT)
    except OSError as exc:
        raise TransportError("connect_failed") from exc
    wire = Wire(sock)
    try:
        first = secrets.token_bytes(16)
        wire.send({"v": VERSION, "member_id": name, "nonce": encode(first)})
        challenge = wire.receive()
        fields(challenge, "challenge")
        channel = _channel(wire, name, secret, first, decode(challenge["challenge"], 16), server=False)
        channel.send({"op": "authenticate"})
        return channel
    except (InvalidMessage, TransportError):
        wire.close()
        raise
