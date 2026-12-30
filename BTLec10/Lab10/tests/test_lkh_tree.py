import unittest

from lkh_tree import LKHTree, MembershipError, path_to_root


class TreeTests(unittest.TestCase):
    def check_capacity(self, capacity, height):
        tree = LKHTree(capacity)
        self.assertIsNone(tree.root_key)
        self.assertEqual(len(tree.nodes), 2 * capacity - 1)
        self.assertEqual(tree.height, height)
        for slot in range(capacity):
            tree = tree.join(f"m{slot}", slot)
        for node, value in tree.nodes.items():
            self.assertEqual(value.parent, node // 2 if node > 1 else None)
            self.assertTrue(value.active)
            if node < capacity:
                self.assertEqual((value.left, value.right), (2 * node, 2 * node + 1))
            else:
                self.assertEqual((value.left, value.right), (None, None))
                name = f"m{node - capacity}"
                self.assertEqual(tree.member_leaf(name), node)
                self.assertEqual(value.member_id, name)
                self.assertEqual(tree.path(name), path_to_root(node))
                self.assertEqual(tree.key_count(name), height + 1)
                self.assertEqual(tree.key_path(name)[1], tree.root_key)

    def test_capacity_2(self):
        self.check_capacity(2, 1)

    def test_capacity_4(self):
        self.check_capacity(4, 2)

    def test_capacity_8(self):
        self.check_capacity(8, 3)

    def test_capacity_16(self):
        self.check_capacity(16, 4)

    def test_invalid_capacity(self):
        for value in (0, 1, 3, 64, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                LKHTree(value)

    def test_duplicate_and_occupied_slot(self):
        tree = LKHTree(4).join("a", 0)
        with self.assertRaisesRegex(MembershipError, "already_member"):
            tree.join("a", 1)
        with self.assertRaisesRegex(MembershipError, "slot_occupied"):
            tree.join("b", 0)

    def test_unknown_leaf_and_invalid_slot(self):
        tree = LKHTree(4)
        with self.assertRaisesRegex(MembershipError, "not_member"):
            tree.leave("missing")
        with self.assertRaisesRegex(MembershipError, "invalid_slot"):
            tree.join("a", 4)

    def test_transition_keeps_original_nodes_and_does_not_export_keys(self):
        tree = LKHTree(4).join("a", 0)
        next_tree = tree.join("b", 3)
        self.assertFalse(tree.nodes[7].active)
        self.assertTrue(next_tree.nodes[7].active)
        self.assertEqual(tree.nodes[4].key, next_tree.nodes[4].key)
        self.assertTrue(all("key" not in node for node in next_tree.describe()))
