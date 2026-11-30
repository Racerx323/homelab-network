"""One ordinary UDP query; retain replies even from an unexpected source."""
import datetime
import json
import secrets
import socket
import time


def record(event, **values):
    values.update(event=event, utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    print(json.dumps(values, sort_keys=True), flush=True)


def query(source, destination):
    record("begin", source=source, destination=destination)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.bind((source, 0))
            nonce = secrets.token_bytes(8)
            packet = bytearray(48)
            packet[0] = 0x23
            packet[40:48] = nonce
            record("sending", local=sock.getsockname(), destination=destination,
                   nonce=nonce.hex())
            started = time.monotonic()
            sent = sock.sendto(packet, destination)
            record("sent", bytes=sent)
            raw, sender = sock.recvfrom(512)
            record("response", bytes=len(raw), hex=raw.hex(), sender=sender,
                   expected_sender=sender == destination,
                   elapsed=time.monotonic() - started,
                   nonce_matches=len(raw) >= 32 and raw[24:32] == nonce)
    except Exception as error:
        record("error", kind=type(error).__name__, detail=str(error)[:200])


if __name__ == "__main__":
    query("10.1.0.48", ("192.0.2.123", 123))
