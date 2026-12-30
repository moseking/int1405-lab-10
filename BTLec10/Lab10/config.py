"""Generate independent lab credentials and assign roles on the server."""

import argparse
import re
from dataclasses import dataclass
from pathlib import Path

from crypto_utils import InvalidMessage, KEY_BYTES, decode, encode, fields, json_bytes, new_key, parse_json

HOST = "127.0.0.1"
PORT = 9100
DEFAULT_DIR = Path(".lab10")
DEFAULT_CAPACITY = 8
MAX_CAPACITY = 32


@dataclass(frozen=True, repr=False)
class Member:
    secret: bytes
    role: str
    slot: int


def valid_capacity(value):
    return type(value) is int and 2 <= value <= MAX_CAPACITY and value & (value - 1) == 0


def identity(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", value):
        raise InvalidMessage("invalid_member_id")
    return value


def load_server(path):
    data = parse_json(Path(path).read_bytes())
    fields(data, "capacity", "members")
    capacity = data["capacity"]
    if not valid_capacity(capacity) or not isinstance(data["members"], dict) or not data["members"]:
        raise InvalidMessage("invalid_server_config")
    members = {}
    slots = set()
    for name, record in data["members"].items():
        identity(name)
        fields(record, "secret", "role", "slot")
        slot, role = record["slot"], record["role"]
        if type(slot) is not int or not 0 <= slot < capacity or slot in slots:
            raise InvalidMessage("invalid_slot")
        if role not in ("Publisher", "Subscriber"):
            raise InvalidMessage("invalid_role")
        slots.add(slot)
        members[name] = Member(decode(record["secret"], KEY_BYTES), role, slot)
    return capacity, members


def load_client(path):
    data = parse_json(Path(path).read_bytes())
    fields(data, "member_id", "secret")
    return identity(data["member_id"]), decode(data["secret"], KEY_BYTES)


def init_demo(directory, capacity=DEFAULT_CAPACITY):
    if not valid_capacity(capacity):
        raise ValueError("capacity must be a power of two between 2 and 32")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    members = {}
    for slot in range(capacity):
        name = f"Client_{slot + 1}"
        secret = encode(new_key())
        role = "Publisher" if slot == 0 else "Subscriber"
        members[name] = {"secret": secret, "role": role, "slot": slot}
        with (directory / f"{name}.json").open("xb") as handle:
            handle.write(json_bytes({"member_id": name, "secret": secret}) + b"\n")
    with (directory / "server.json").open("xb") as handle:
        handle.write(json_bytes({"capacity": capacity, "members": members}) + b"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init",))
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--capacity", type=int, default=DEFAULT_CAPACITY)
    args = parser.parse_args()
    try:
        init_demo(args.dir, args.capacity)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Setup failed: {exc}\n")
    print(f"Created {args.capacity} identities in {args.dir}.")


if __name__ == "__main__":
    main()
