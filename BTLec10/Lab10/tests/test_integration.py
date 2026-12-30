import socket
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from config import HOST, load_client
from crypto_utils import new_key
from demo import Rig, demo_membership, demo_outside
from protocol import HEADER, MAX_FRAME, TransportError, connect


class GroupIntegrationTests(unittest.TestCase):
    def start(self, moment="12:00", numbers=()):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="lab10-test-")))
        rig = self.enterContext(Rig(directory, moment=moment))
        for number in numbers:
            rig.client(number)
        return rig

    def test_live_join_leave_multicast_and_old_epoch(self):
        rig = self.start()
        evidence = []
        demo_membership(rig, evidence.append)
        for needle in ("Forward secrecy (slide 09, JOIN)", "Backward secrecy (slide 09, LEAVE)",
                       "stale_epoch", "ALLOW", "DENY"):
            self.assertTrue(any(needle in line for line in evidence))
        processes = {rig.server.process.pid, *(child.process.pid for child in rig.children.values())}
        self.assertEqual(len(processes), 5)

    def test_server_clock_denies_publisher_before_opening(self):
        rig = self.start("07:59")
        evidence = []
        demo_outside(rig, evidence.append)
        self.assertIn("outside_publish_window", evidence[0])
        self.assertFalse(list(rig.captures.glob("multicast-*.json")))

    def test_server_clock_accepts_both_boundaries_and_denies_after_closing(self):
        for moment, allowed in (("08:00", True), ("18:00", True), ("18:01", False)):
            with self.subTest(moment=moment), tempfile.TemporaryDirectory(prefix="lab10-boundary-") as directory:
                with Rig(directory, moment) as rig:
                    for number in (1, 3, 7):
                        rig.client(number)
                    rig.join(1)
                    rig.join(3, 1)
                    rig.join(7, 1, 3)
                    if allowed:
                        self.assertTrue(rig.publish(1, "boundary", (1, 3, 7)).is_file())
                    else:
                        self.assertEqual(rig.children[1].ask("publish boundary")["error"],
                                         "outside_publish_window")

    def test_concurrent_join_leave_and_disconnect_keep_one_epoch_order(self):
        rig = self.start(numbers=(1, 3, 4, 7))
        rig.join(1)
        rig.join(3, 1)
        barrier = threading.Barrier(2, timeout=8)

        def execute(number, command):
            barrier.wait()
            return rig.children[number].ask(command)

        with ThreadPoolExecutor(max_workers=2) as pool:
            leave = pool.submit(execute, 3, "leave")
            join = pool.submit(execute, 4, "join")
            replies = [leave.result(timeout=20), join.result(timeout=20)]
        self.assertTrue(all(reply["ok"] for reply in replies))
        self.assertEqual(sorted(reply["epoch"] for reply in replies), [3, 4])
        for number in (1, 4):
            rig.children[number].wait("keys_updated", epoch=4)
        tree = rig.children[1].ask("tree")
        members = {node["member_id"] for node in tree["nodes"] if node["member_id"]}
        self.assertEqual(members, {"Client_1", "Client_4"})
        rig.publish(1, "concurrent", (1, 4))
        rig.children[4].stop()
        rig.server.wait("membership", change="LEAVE", member="Client_4", epoch=5)
        rig.children[1].wait("keys_updated", epoch=5)
        rig.publish(1, "after disconnect", (1,))

    def test_identity_and_role_cannot_be_self_asserted(self):
        rig = self.start(numbers=(1, 3, 4))
        rig.join(1)
        name, secret = load_client(rig.credentials / "Client_7.json")
        with closing(connect(name, secret, rig.port)) as channel:
            self.assertEqual(channel.receive()["role"], "Subscriber")
            channel.send({"op": "join", "id": 1})
            enrolled = channel.receive()
            self.assertEqual(enrolled["event"], "enrolled")
            channel.send({"op": "ack", "epoch": enrolled["data"]["epoch"]})
            self.assertTrue(channel.receive()["ok"])
            channel.send({"op": "publish", "id": 2, "payload": "fixture", "role": "Publisher"})
            self.assertEqual(channel.receive()["error"], "invalid_fields")
            channel.send({"op": "tree", "id": 2})
            self.assertEqual(channel.receive()["error"], "duplicate_request")
            channel.send({"op": "publish", "id": 3, "payload": "fixture"})
            self.assertEqual(channel.receive()["error"], "publisher_required")
        self.assertFalse(list(rig.captures.glob("multicast-*.json")))

    def test_wrong_secret_and_duplicate_connected_identity_are_rejected(self):
        rig = self.start(numbers=(1, 3, 7))
        name, secret = load_client(rig.credentials / "Client_1.json")
        with closing(connect(name, new_key(), rig.port)) as unauthorized:
            with self.assertRaises(TransportError):
                unauthorized.receive()
        with closing(connect(name, secret, rig.port)) as duplicate:
            self.assertEqual(duplicate.receive()["error"], "identity_already_connected")
        self.assertTrue(rig.join(1)["ok"])

    def test_tcp_rejects_bad_frame_and_keeps_serving(self):
        rig = self.start(numbers=(1, 3, 7))
        for wire_data, reason in ((HEADER.pack(MAX_FRAME + 1), "invalid_frame_size"),
                                  (HEADER.pack(1) + b"{", "invalid_json")):
            with self.subTest(reason=reason), socket.create_connection((HOST, rig.port), timeout=4) as sock:
                mark = rig.server.mark()
                sock.sendall(wire_data)
                rig.server.wait("connection_closed", after=mark, reason=reason)
        self.assertTrue(rig.join(1)["ok"])
        self.assertTrue(rig.publish(1, "L" * (64 * 1024), (1,)).is_file())

    def test_publisher_after_leave_cannot_dispatch(self):
        rig = self.start(numbers=(1, 3))
        rig.join(1)
        rig.join(3, 1)
        rig.publish(1, "before", (1, 3))
        allowed = rig.server.wait("abac", subject="Client_1", decision="ALLOW")
        self.assertEqual(allowed["resource"], "multicast_group")
        self.assertTrue(rig.children[1].ask("leave")["ok"])
        rig.children[3].wait("keys_updated", epoch=3)
        self.assertEqual(rig.children[1].ask("publish after")["error"], "not_member")
        self.assertEqual(len(list(rig.captures.glob("multicast-*.json"))), 1)

    def test_nonmember_cannot_publish_and_rejoin_rotates_keys(self):
        rig = self.start(numbers=(1, 3, 7))
        self.assertEqual(rig.children[1].ask("publish fixture")["error"], "not_member")
        self.assertTrue(rig.join(1)["ok"])
        self.assertTrue(rig.join(3, 1)["ok"])
        old = rig.publish(1, "before rejoin", (1, 3))
        self.assertTrue(rig.children[3].ask("leave")["ok"])
        rig.children[1].wait("keys_updated", epoch=3)
        self.assertEqual(rig.join(3, 1)["epoch"], 4)
        mark = rig.children[3].mark()
        rig.children[3].send(f"probe {old}")
        rig.children[3].wait("probe", after=mark, outcome="invalid_tag")
