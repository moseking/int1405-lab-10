import socket
import unittest
from io import BytesIO

from crypto_utils import InvalidMessage, json_bytes, new_key
from protocol import Channel, HEADER, Idle, TransportError, Wire


class MemorySocket:
    def __init__(self, source=b"", *, part=2, stalled=False):
        self.incoming = BytesIO(source)
        self.outgoing = bytearray()
        self.part = part
        self.stalled = stalled

    def settimeout(self, _):
        pass

    def recv(self, size):
        if self.stalled and self.incoming.tell() == len(self.incoming.getbuffer()):
            raise socket.timeout()
        return self.incoming.read(min(size, self.part))

    def send(self, data):
        partial = data[:self.part]
        self.outgoing.extend(partial)
        return len(partial)


def frame(data):
    return HEADER.pack(len(data)) + data


class ProtocolTests(unittest.TestCase):
    def test_partial_reads_and_two_frames(self):
        values = [{"a": 5}, {"b": "chào"}]
        wire = Wire(MemorySocket(b"".join(frame(json_bytes(value)) for value in values)))
        self.assertEqual([wire.receive(), wire.receive()], values)

    def test_partial_write_finishes_full_frame(self):
        sock = MemorySocket(part=1)
        Wire(sock).send({"hello": "world"})
        self.assertEqual(bytes(sock.outgoing), frame(json_bytes({"hello": "world"})))

    def test_invalid_json_and_duplicate_field(self):
        for data in (b"[]", b"{!", b'{"a":1,"a":2}'):
            with self.subTest(data=data), self.assertRaises(InvalidMessage):
                Wire(MemorySocket(frame(data))).receive()

    def test_oversized_frame_fails_before_body(self):
        with self.assertRaisesRegex(InvalidMessage, "frame_size"):
            Wire(MemorySocket(HEADER.pack(9)), max_frame=8).receive()

    def test_partial_frame_timeout(self):
        config = MemorySocket(HEADER.pack(5) + b"{", stalled=True)
        with self.assertRaisesRegex(TransportError, "receive_timeout"):
            Wire(config, timeout=0.02).receive(idle=True)

    def test_idle_poll_is_not_a_disconnect(self):
        with self.assertRaises(Idle):
            Wire(MemorySocket(stalled=True)).receive(idle=True)

    def test_disconnect_and_short_frame(self):
        for data in (b"", HEADER.pack(5) + b"{"):
            with self.subTest(data=data), self.assertRaises(TransportError):
                Wire(MemorySocket(data)).receive()

    def test_channel_rejects_duplicate_sequence(self):
        key = new_key()
        outgoing = MemorySocket()
        Channel(Wire(outgoing), key, key, 0).send({"op": "join"})
        raw = bytes(outgoing.outgoing)
        receiver = Channel(Wire(MemorySocket(raw + raw)), key, key, 1)
        self.assertEqual(receiver.receive(), {"op": "join"})
        with self.assertRaisesRegex(InvalidMessage, "unexpected_channel_sequence"):
            receiver.receive()
