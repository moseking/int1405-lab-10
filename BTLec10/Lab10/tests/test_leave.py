import unittest

from crypto_utils import AuthenticationError, decode, decrypt
from key_manager import ClientKeys, KeyManager, _wrap_details
from multicast import open_packet, seal


class LeaveTests(unittest.TestCase):
    def test_leave_blocks_future_messages_and_revokes_leaf(self):
        manager = KeyManager(8)
        for member, slot in (("a", 0), ("b", 1), ("c", 7)):
            manager.join(member, slot)
        old = {member: ClientKeys.enroll(8, manager.enrollment(member)) for member in ("a", "b", "c")}
        message = manager.leave("b")
        self.assertIsNone(manager.tree.member_leaf("b"))
        self.assertIsNone(manager.tree.nodes[9].key)
        self.assertNotEqual(old["b"].root_key, manager.tree.root_key)
        multicast = seal(manager.tree.root_key, manager.epoch, 1, "a", b"after LEAVE")
        with self.assertRaises(AuthenticationError):
            open_packet(old["b"].root_key, multicast)
        for member in ("a", "c"):
            self.assertEqual(open_packet(old[member].updated(message).root_key, multicast), b"after LEAVE")

    def test_full_binary_tree_sends_two_h_minus_one_blocks(self):
        manager = KeyManager(8)
        for slot in range(8):
            manager.join(f"m{slot}", slot)
        states = {name: ClientKeys.enroll(8, manager.enrollment(name)) for name in manager.tree.members}
        message = manager.leave("m6")
        blocks = [(x["Node_ID"], x["Under_Node_ID"]) for x in message["PAYLOAD"]]
        self.assertEqual(blocks, [(7, 15), (3, 6), (3, 7), (1, 2), (1, 3)])
        for name in manager.tree.members:
            self.assertEqual(states[name].updated(message).keys, manager.tree.key_path(name))

    def test_excluded_member_cannot_unwrap_any_leave_block(self):
        manager = KeyManager(8)
        for slot in range(8):
            manager.join(str(slot), slot)
        previous = manager.tree.key_path("6")
        event = manager.leave("6")
        header = {k: v for k, v in event.items() if k != "PAYLOAD"}
        self.assertEqual(len(event["PAYLOAD"]), 5)
        for block in event["PAYLOAD"]:
            for old_key in previous.values():
                key, nonce, aad = _wrap_details(header, block["Node_ID"], block["Under_Node_ID"], old_key)
                with self.assertRaises(AuthenticationError):
                    decrypt(key, nonce, decode(block["Encrypted_New_KEK"]), aad)

    def test_empty_group_drops_root_and_next_join_gets_fresh_key(self):
        manager = KeyManager(2)
        manager.join("a", 0)
        root = manager.tree.root_key
        self.assertEqual(manager.leave("a")["PAYLOAD"], [])
        self.assertIsNone(manager.tree.root_key)
        manager.join("a", 0)
        self.assertNotEqual(manager.tree.root_key, root)
        self.assertEqual(manager.epoch, 3)
