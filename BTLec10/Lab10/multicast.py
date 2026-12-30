"""A single AES-256-GCM ciphertext for each logical group publication."""

from crypto_utils import InvalidMessage, decode, decrypt, encode, encrypt, fields, json_bytes, uint

MAX_PAYLOAD = 64 * 1024
VERSION = 1


def _metadata(epoch, sequence, sender):
    uint(epoch, 64, 1)
    uint(sequence, 32, 1)
    if not isinstance(sender, str) or not 1 <= len(sender) <= 32:
        raise InvalidMessage("invalid_sender")
    nonce = epoch.to_bytes(8, "big") + sequence.to_bytes(4, "big")
    aad = json_bytes(["multicast", VERSION, epoch, sequence, sender])
    return nonce, aad


def seal(key, epoch, sequence, sender, payload):
    if not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD:
        raise InvalidMessage("payload_too_large")
    nonce, aad = _metadata(epoch, sequence, sender)
    return {"v": VERSION, "epoch": epoch, "sequence": sequence, "sender": sender,
            "nonce": encode(nonce), "ciphertext": encode(encrypt(key, nonce, payload, aad))}


def open_packet(key, packet):
    fields(packet, "v", "epoch", "sequence", "sender", "nonce", "ciphertext")
    if uint(packet["v"], 8) != VERSION:
        raise InvalidMessage("invalid_version")
    nonce, aad = _metadata(packet["epoch"], packet["sequence"], packet["sender"])
    if decode(packet["nonce"], 12) != nonce:
        raise InvalidMessage("nonce_mismatch")
    ciphertext = decode(packet["ciphertext"])
    if not 16 <= len(ciphertext) <= MAX_PAYLOAD + 16:
        raise InvalidMessage("invalid_ciphertext_length")
    return decrypt(key, nonce, ciphertext, aad)


class Publisher:
    """Consume a counter even when publication fails after encryption."""

    def __init__(self):
        self.epoch = 0
        self.sequence = 0

    def publish(self, root_key, epoch, sender, payload):
        if epoch < self.epoch:
            raise InvalidMessage("stale_epoch")
        if epoch > self.epoch:
            self.epoch = epoch
            self.sequence = 0
        if self.sequence == 2**32 - 1:
            raise InvalidMessage("counter_exhausted")
        self.sequence += 1
        return seal(root_key, epoch, self.sequence, sender, payload)
