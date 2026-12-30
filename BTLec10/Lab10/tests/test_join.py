import unittest

from crypto_utils import AuthenticationError
from key_manager import ClientKeys, KeyManager
from multicast import open_packet, seal


class JoinTests(unittest.TestCase):
    def test_first_member_receives_path_and_no_old_blocks(self):
        manager = KeyManager(8)
        message = manager.join("a", 0)
        client = ClientKeys.enroll(8, manager.enrollment("a"))
        self.assertEqual(message["PAYLOAD"], [])
        self.assertEqual(set(client.keys), {8, 4, 2, 1})
        self.assertEqual(client.epoch, 1)

    def test_join_rotates_path_and_existing_member_updates(self):
        manager = KeyManager(8)
        manager.join("a", 0)
        before = ClientKeys.enroll(8, manager.enrollment("a"))
        message = manager.join("b", 1)
        after = before.updated(message)
        self.assertEqual([block["Node_ID"] for block in message["PAYLOAD"]], [4, 2, 1])
        self.assertEqual(after.keys, manager.tree.key_path("a"))
        self.assertEqual(before.keys[8], after.keys[8])
        self.assertTrue(all(before.keys[node] != after.keys[node] for node in (4, 2, 1)))

    def test_join_blocks_past_messages(self):
        manager = KeyManager(4)
        manager.join("a", 0)
        old = seal(manager.tree.root_key, manager.epoch, 1, "a", b"before JOIN")
        manager.join("b", 2)
        newcomer = ClientKeys.enroll(4, manager.enrollment("b"))
        with self.assertRaises(AuthenticationError):
            open_packet(newcomer.root_key, old)
        current = seal(manager.tree.root_key, manager.epoch, 1, "a", b"after JOIN")
        self.assertEqual(open_packet(newcomer.root_key, current), b"after JOIN")
