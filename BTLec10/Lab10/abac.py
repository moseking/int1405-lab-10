"""Publish authorization using a server-owned role and minute of day."""

import re
from dataclasses import dataclass
from datetime import datetime

ACTION = "Publish Multicast"
GROUP_RESOURCE = "multicast_group"
START_MINUTE = 8 * 60
END_MINUTE = 18 * 60


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def parse_minute(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value, re.ASCII):
        raise ValueError("expected HH:MM")
    hours, minutes = map(int, value.split(":"))
    return hours * 60 + minutes


def local_minute():
    now = datetime.now()
    return now.hour * 60 + now.minute


def evaluate(role, action, minute, *, resource=GROUP_RESOURCE):
    if resource != GROUP_RESOURCE:
        return Decision(False, "unsupported_resource")
    if action != ACTION:
        return Decision(False, "unsupported_action")
    if role != "Publisher":
        return Decision(False, "publisher_required")
    if type(minute) is not int or not START_MINUTE <= minute <= END_MINUTE:
        return Decision(False, "outside_publish_window")
    return Decision(True, "publisher_in_window")
