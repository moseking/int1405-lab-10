import unittest
from unittest.mock import patch
from demo_full import verify
from key_manager import KeyManager
from lkh_tree import MembershipError


class PathTests(unittest.TestCase):
    def test_path_changes_and_block_bound(self):
        for n in (2, 4, 8, 16, 32):
            m = KeyManager(n)
            for i in range(n):
                reply = m.join(str(i), i)
                self.assertLessEqual(len(reply["PAYLOAD"]), m.tree.height)
            before = dict(m.tree.nodes)
            changed = set(m.tree.path("0"))
            result = m.leave("0")
            self.assertEqual({i for i, node in before.items() if m.tree.nodes[i] is not node}, changed)
            self.assertEqual(len(result["PAYLOAD"]), 2*m.tree.height-1)

    def test_rejected_transition_preserves_tree(self):
        m = KeyManager(8)
        m.join("a", 0)
        m.join("b", 1)
        snapshot = (m.tree.nodes.copy(), m.tree.members.copy(), m.epoch)
        with self.assertRaises(MembershipError):
            m.join("a", None)
        with patch("key_manager._block", side_effect=ValueError("stopped")):
            with self.assertRaises(ValueError):
                m.leave("a")
        self.assertEqual(snapshot, (m.tree.nodes, m.tree.members, m.epoch))


class FullIntegrationTests(unittest.TestCase):
    def test_eight_clients(self):
        self.assertCountEqual(verify(lambda _: None), [1, 2, 3, 4, 5, 6, 8])
