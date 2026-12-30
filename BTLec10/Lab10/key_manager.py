"""Build LKH rekey messages and apply them to a client's path atomically."""

from dataclasses import dataclass

from crypto_utils import KEY_BYTES, InvalidMessage, decode, decrypt, derive, encode, encrypt, fields, json_bytes, uint
from lkh_tree import LKHTree, MembershipError, path_to_root

VERSION = 1


def _header(kind, leaf, epoch):
    return {"v": VERSION, "MSG_TYPE": kind, "REKEY_NODE_ID": leaf, "KEY_EPOCH": epoch}


def _wrap_details(header, node, holder, key):
    wrap_key = derive(key, ["lkh-wrap", holder])
    nonce = header["KEY_EPOCH"].to_bytes(8, "big") + node.to_bytes(4, "big")
    aad = json_bytes(["lkh-wrap", header, node, holder])
    return wrap_key, nonce, aad


def _block(header, node, holder, key, new_key):
    wrap_key, nonce, aad = _wrap_details(header, node, holder, key)
    return {"Node_ID": node, "Under_Node_ID": holder,
            "Encrypted_New_KEK": encode(encrypt(wrap_key, nonce, new_key, aad))}


class KeyManager:
    def __init__(self, capacity):
        self.tree = LKHTree(capacity)
        self.epoch = 0

    def join(self, member_id, slot):
        if slot is None:
            raise MembershipError("invalid_slot")
        return self._transition("JOIN", member_id, slot)

    def leave(self, member_id):
        return self._transition("LEAVE", member_id, None)

    def _transition(self, kind, member_id, slot):
        leaf, changes = self.tree.plan(member_id, slot)
        epoch = uint(self.epoch + 1, 64, 1)
        header = _header(kind, leaf, epoch)
        blocks = []
        for node in path_to_root(leaf)[1:]:
            before, after = self.tree.nodes[node], changes[node]
            if kind == "JOIN" and before.active:
                blocks.append(_block(header, node, node, before.key, after.key))
            if kind == "LEAVE" and after.active:
                for child_id in (after.left, after.right):
                    child = changes.get(child_id, self.tree.nodes[child_id])
                    if child.active:
                        blocks.append(_block(header, node, child_id, child.key, after.key))
        # Publish the candidate only once all keys and ciphertexts are ready.
        self.tree.apply_path(member_id, leaf, changes)
        self.epoch = epoch
        return {**header, "PAYLOAD": blocks}

    def enrollment(self, member_id):
        return {"leaf": self.tree.path(member_id)[0], "epoch": self.epoch,
                "path": {str(node): encode(key) for node, key in self.tree.key_path(member_id).items()}}


@dataclass(frozen=True, repr=False)
class ClientKeys:
    capacity: int
    leaf: int
    epoch: int
    keys: dict

    @classmethod
    def enroll(cls, capacity, message, previous_epoch=0):
        fields(message, "leaf", "epoch", "path")
        leaf = uint(message["leaf"], 32, capacity)
        epoch = uint(message["epoch"], 64, 1)
        if leaf >= 2 * capacity:
            raise InvalidMessage("invalid_leaf")
        if epoch <= previous_epoch:
            raise InvalidMessage("stale_epoch")
        expected = path_to_root(leaf)
        fields(message["path"], *map(str, expected))
        keys = {node: decode(message["path"][str(node)], KEY_BYTES) for node in expected}
        return cls(capacity, leaf, epoch, keys)

    @property
    def root_key(self):
        return self.keys[1]

    def updated(self, message):
        fields(message, "v", "MSG_TYPE", "REKEY_NODE_ID", "KEY_EPOCH", "PAYLOAD")
        epoch = uint(message["KEY_EPOCH"], 64, 1)
        if epoch <= self.epoch:
            raise InvalidMessage("stale_epoch")
        if epoch != self.epoch + 1:
            raise InvalidMessage("epoch_gap")
        kind = message["MSG_TYPE"]
        leaf = uint(message["REKEY_NODE_ID"], 32, self.capacity)
        if (uint(message["v"], 8) != VERSION or kind not in ("JOIN", "LEAVE")
                or leaf >= 2 * self.capacity or leaf == self.leaf):
            raise InvalidMessage("invalid_rekey_header")
        ancestors = set(path_to_root(leaf)[1:])
        blocks = message["PAYLOAD"]
        if not isinstance(blocks, list) or len(blocks) > 2 * len(ancestors):
            raise InvalidMessage("invalid_block_list")
        validated = {}
        for block in blocks:
            fields(block, "Node_ID", "Under_Node_ID", "Encrypted_New_KEK")
            node = uint(block["Node_ID"], 32, 1)
            holder = uint(block["Under_Node_ID"], 32, 1)
            allowed = (node,) if kind == "JOIN" else (2 * node, 2 * node + 1)
            if node not in ancestors or holder not in allowed or (node, holder) in validated:
                raise InvalidMessage("invalid_block_target")
            validated[node, holder] = decode(block["Encrypted_New_KEK"], KEY_BYTES + 16)

        header = _header(kind, leaf, epoch)
        candidate = self.keys.copy()
        path = path_to_root(self.leaf)
        for index, node in enumerate(path[1:], 1):
            if node not in ancestors:
                continue
            holder = node if kind == "JOIN" else path[index - 1]
            ciphertext = validated.get((node, holder))
            if ciphertext is None:
                raise InvalidMessage("missing_rekey_block")
            key, nonce, aad = _wrap_details(header, node, holder, candidate[holder])
            candidate[node] = decrypt(key, nonce, ciphertext, aad)
        return ClientKeys(self.capacity, self.leaf, epoch, candidate)
