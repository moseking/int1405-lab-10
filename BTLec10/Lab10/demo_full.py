"""Eight independent TCP clients and one key controller. No persistent secrets."""
import tempfile
from demo import Rig


def probe_denied(child, path):
    mark = child.mark()
    child.send(f"probe {path}")
    return child.wait("probe", after=mark, outcome="invalid_tag")["outcome"]


def verify(record=print):
    with tempfile.TemporaryDirectory(prefix="lkh-eight-") as folder, Rig(folder) as rig:
        clients = {i: rig.client(i) for i in range(1, 9)}
        pids = [c.process.pid for c in clients.values()]
        if len(set(pids + [rig.server.process.pid])) != 9:
            raise RuntimeError("Expected 9 distinct processes")
        record(f"Controller PID={rig.server.process.pid} TCP port={rig.port} client PIDs={pids}")
        active = []
        for i in (1, 2, 4, 5, 6, 7, 8, 3):
            if i == 3:
                old = rig.publish(1, "before join", active)
            reply = rig.join(i, *active)
            active.append(i)
            event = rig.server.wait("membership", change="JOIN", epoch=reply["epoch"], active=len(active))
            record(f"JOIN Client_{i} epoch={reply['epoch']} active={len(active)} blocks={event['blocks']}")
        if event["blocks"] != 3:
            raise RuntimeError("Expected one block for each of three existing ancestors")
        record("Forward Secrecy (slide 09) Client_3 prior message: " + probe_denied(clients[3], old))
        rig.publish(1, "all eight", active)
        record("AES-256-GCM epoch=8 authenticated by all 8 clients")
        result = clients[3].ask("publish denied")
        if result.get("error") != "publisher_required":
            raise RuntimeError("ABAC did not reject Subscriber")
        record("ABAC at 12:00: Publisher ALLOW, Subscriber DENY")
        leave = clients[7].ask("leave")
        if not leave["ok"]:
            raise RuntimeError("LEAVE failed")
        event = rig.server.wait("membership", change="LEAVE", epoch=leave["epoch"], active=7)
        if event["targets"] != [[7, 15], [3, 6], [3, 7], [1, 2], [1, 3]]:
            raise RuntimeError(f"Unexpected key distribution {event}")
        active.remove(7)
        for i in active:
            clients[i].wait("keys_updated", epoch=leave["epoch"])
        record(f"LEAVE Client_7 epoch={leave['epoch']} active=7 blocks={event['blocks']} targets={event['targets']}")
        fresh = rig.publish(1, "after leave", active)
        record(f"Authenticated by remaining clients {active}")
        record("Backward Secrecy (slide 09) Client_7 future message: " + probe_denied(clients[7], fresh))
        return active


if __name__ == "__main__":
    verify()
