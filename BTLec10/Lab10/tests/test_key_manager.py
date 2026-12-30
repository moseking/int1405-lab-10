import unittest
from copy import deepcopy
from unittest.mock import patch

from crypto_utils import AuthenticationError, InvalidMessage, decode, encode
from key_manager import ClientKeys, KeyManager


class KeyManagerTests(unittest.TestCase):
    def setUp(self):
        self.manager = KeyManager(8)
        self.manager.join("a", 0)
        self.client = ClientKeys.enroll(8, self.manager.enrollment("a"))

    def test_failed_block_generation_does_not_publish_candidate(self):
        tree, epoch = self.manager.tree, self.manager.epoch
        with patch("key_manager._block", side_effect=InvalidMessage("synthetic_failure")):
            with self.assertRaisesRegex(InvalidMessage, "synthetic_failure"):
                self.manager.join("b", 1)
        self.assertIs(self.manager.tree, tree)
        self.assertEqual(self.manager.epoch, epoch)

    def test_stale_epoch_rejected(self):
        message = self.manager.join("b", 2)
        updated = self.client.updated(message)
        with self.assertRaisesRegex(InvalidMessage, "stale_epoch"):
            updated.updated(message)

    def test_future_epoch_is_detected(self):
        self.manager.join("b", 2)
        later = self.manager.join("c", 3)
        with self.assertRaisesRegex(InvalidMessage, "epoch_gap"):
            self.client.updated(later)

    def test_tampered_block_keeps_original_path(self):
        message = deepcopy(self.manager.join("b", 2))
        field = "Encrypted_New_KEK"
        ciphertext = bytearray(decode(message["PAYLOAD"][-1][field]))
        ciphertext[-1] ^= 1
        message["PAYLOAD"][-1][field] = encode(ciphertext)
        original = dict(self.client.keys)
        with self.assertRaises(AuthenticationError):
            self.client.updated(message)
        self.assertEqual(self.client.keys, original)

    def test_missing_block_rejected(self):
        message = self.manager.join("b", 1)
        message["PAYLOAD"].pop()
        with self.assertRaisesRegex(InvalidMessage, "missing_rekey_block"):
            self.client.updated(message)

    def test_duplicate_block_rejected(self):
        message = self.manager.join("b", 4)
        message["PAYLOAD"].append(message["PAYLOAD"][0])
        with self.assertRaisesRegex(InvalidMessage, "invalid_block_target"):
            self.client.updated(message)

    def test_enrollment_requires_complete_path(self):
        package = self.manager.enrollment("a")
        del package["path"]["1"]
        with self.assertRaises(InvalidMessage):
            ClientKeys.enroll(8, package)
