import unittest

from crypto_utils import AuthenticationError, InvalidMessage, decode, encode, new_key
from multicast import MAX_PAYLOAD, Publisher, open_packet, seal


class MulticastTests(unittest.TestCase):
    def setUp(self):
        self.key = new_key()

    def roundtrip(self, data):
        self.assertEqual(open_packet(self.key, seal(self.key, 1, 1, "Alice", data)), data)

    def test_encrypt_decrypt(self):
        self.roundtrip(b"test")

    def test_empty(self):
        self.roundtrip(b"")

    def test_large(self):
        self.roundtrip(b"x" * MAX_PAYLOAD)

    def test_unicode(self):
        self.roundtrip("Hệ phân tán 🗝".encode("utf-8"))

    def test_wrong_key(self):
        with self.assertRaises(AuthenticationError):
            open_packet(new_key(), seal(self.key, 1, 1, "Alice", b"data"))

    def test_wrong_nonce(self):
        packet = seal(self.key, 1, 1, "Alice", b"data")
        packet["nonce"] = encode(bytes(12))
        with self.assertRaisesRegex(InvalidMessage, "nonce_mismatch"):
            open_packet(self.key, packet)

    def test_modified_ciphertext(self):
        packet = seal(self.key, 1, 1, "Alice", b"data")
        ciphertext = bytearray(decode(packet["ciphertext"]))
        ciphertext[0] ^= 1
        packet["ciphertext"] = encode(ciphertext)
        with self.assertRaises(AuthenticationError):
            open_packet(self.key, packet)

    def test_modified_tag(self):
        packet = seal(self.key, 1, 1, "Alice", b"data")
        ciphertext = bytearray(decode(packet["ciphertext"]))
        ciphertext[-1] ^= 1
        packet["ciphertext"] = encode(ciphertext)
        with self.assertRaises(AuthenticationError):
            open_packet(self.key, packet)

    def test_metadata_is_authenticated(self):
        packet = seal(self.key, 1, 1, "Alice", b"data")
        packet["sender"] = "Bob"
        with self.assertRaises(AuthenticationError):
            open_packet(self.key, packet)

    def test_nonce_uniqueness_and_epoch_reset(self):
        publisher = Publisher()
        packets = [publisher.publish(self.key, 1, "Alice", b"x") for _ in range(256)]
        packets.append(publisher.publish(new_key(), 2, "Alice", b"x"))
        self.assertEqual(len({packet["nonce"] for packet in packets}), len(packets))
        self.assertEqual(packets[-1]["sequence"], 1)
        with self.assertRaisesRegex(InvalidMessage, "stale_epoch"):
            publisher.publish(self.key, 1, "Alice", b"x")

    def test_exhausted_counter_never_wraps(self):
        publisher = Publisher()
        publisher.epoch = 1
        publisher.sequence = 2**32 - 2
        last = publisher.publish(self.key, 1, "Alice", b"last")
        self.assertEqual(last["sequence"], 2**32 - 1)
        with self.assertRaisesRegex(InvalidMessage, "counter_exhausted"):
            publisher.publish(self.key, 1, "Alice", b"extra")
        self.assertEqual(publisher.publish(new_key(), 2, "Alice", b"new")["sequence"], 1)

    def test_rejects_oversized_payload(self):
        with self.assertRaises(InvalidMessage):
            seal(self.key, 1, 1, "Alice", b"x" * (MAX_PAYLOAD + 1))
