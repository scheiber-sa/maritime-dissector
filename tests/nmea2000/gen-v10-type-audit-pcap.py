#!/usr/bin/env python3
"""Build focused SocketCAN vectors for Canboat v10.0.0 field-type checks."""

import struct
from pathlib import Path


frames = []


def can_id(pgn, source=1, destination=255, priority=3):
    pgn_part = pgn & 0x3FFFF
    if ((pgn >> 8) & 0xFF) < 240:
        pgn_part = (pgn & 0x3FF00) | destination
    return 0x80000000 | (priority << 26) | (pgn_part << 8) | source


def add_pgn(pgn, payload, sequence=0, fast_packet=False):
    arbitration_id = can_id(pgn)
    if len(payload) <= 8 and not fast_packet:
        frames.append((arbitration_id, payload.ljust(8, b"\xff")))
        return

    packets = [bytes([sequence << 5, len(payload)]) + payload[:6]]
    remaining = payload[6:]
    counter = 1
    while remaining:
        packets.append(bytes([(sequence << 5) | counter]) + remaining[:7].ljust(7, b"\xff"))
        remaining = remaining[7:]
        counter += 1
    frames.extend((arbitration_id, packet) for packet in packets)


# PGN 60928: exact ISO NAME, packed fields, and indirect device-function lookup.
name = (
    123
    | (1855 << 21)
    | (1 << 32)
    | (2 << 35)
    | (130 << 40)
    | (20 << 49)
    | (2 << 56)
    | (4 << 60)
    | (1 << 63)
)
add_pgn(60928, name.to_bytes(8, "little"))

# PGN 126992: DATE, TIME, LOOKUP, and a packed reserved nibble.
system_time = bytes([42, 1, 0x20, 0x4E]) + (4_529_678).to_bytes(4, "little")
add_pgn(126992, system_time)

# PGN 129038: MMSI, signed/scaled values, bit lookups, BINARY, SPARE, RESERVED.
ais = bytearray(28)
ais[0] = 1
ais[1:5] = (123_456_789).to_bytes(4, "little")
ais[5:9] = (-123_456_789).to_bytes(4, "little", signed=True)
ais[9:13] = (123_456_789).to_bytes(4, "little", signed=True)
ais[13:15] = (12_345).to_bytes(2, "little")
ais[15:17] = (6_789).to_bytes(2, "little")
ais[17:20] = bytes([5, 2, 1])
ais[20:22] = (1_234).to_bytes(2, "little")
ais[22:24] = (-321).to_bytes(2, "little", signed=True)
ais[24] = 2
add_pgn(129038, bytes(ais), sequence=1)

# PGN 129029: signed 64-bit fields with resolution must use le_int64().
gnss = bytearray(47)
gnss[0] = 11
gnss[1:3] = (20_000).to_bytes(2, "little")
gnss[3:7] = (4_529_678).to_bytes(4, "little")
gnss[7:15] = (12_345_678_900_000_000).to_bytes(8, "little", signed=True)
gnss[15:23] = (-23_456_789_000_000_000).to_bytes(8, "little", signed=True)
gnss[23:31] = (-12_345_678).to_bytes(8, "little", signed=True)
gnss[31] = 0x11
gnss[32] = 1
gnss[33] = 12
gnss[34:36] = (123).to_bytes(2, "little", signed=True)
gnss[36:38] = (234).to_bytes(2, "little", signed=True)
gnss[38:42] = (-567).to_bytes(4, "little", signed=True)
gnss[42] = 1
gnss[43:45] = (0x123).to_bytes(2, "little")
gnss[45:47] = (456).to_bytes(2, "little")
add_pgn(129029, bytes(gnss), sequence=5)

# PGN 130833: unsigned 64-bit values above 2^53 must remain exact.
vdr = bytearray(19)
vdr[:2] = (137 + (4 << 13)).to_bytes(2, "little")
vdr[3:11] = (0x0020000000000001).to_bytes(8, "little")
vdr[11:19] = (3).to_bytes(8, "little")
add_pgn(130833, bytes(vdr), sequence=2)

# PGN 130833 B&G variant: fixed strings and field-type lookup.
bg_rename = bytearray(30)
bg_rename[:2] = (381 + (4 << 13)).to_bytes(2, "little")
bg_rename[2:4] = (0x8000).to_bytes(2, "little")  # key 0, value length 8 bytes
bg_rename[6:14] = b"SHORT   "
bg_rename[14:30] = b"Long display nam"
add_pgn(130833, bytes(bg_rename), sequence=3)

# PGN 130824 B&G variant: dynamic key, 4-bit DYNAMIC_FIELD_LENGTH, signed value.
bg_dynamic = (381 + (4 << 13)).to_bytes(2, "little")
bg_dynamic += (11 + (2 << 12)).to_bytes(2, "little")
bg_dynamic += (-1234).to_bytes(2, "little", signed=True)
add_pgn(130824, bg_dynamic, sequence=4, fast_packet=True)


pcap_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 227)
records = []
for index, (arbitration_id, data) in enumerate(frames):
    packet = arbitration_id.to_bytes(4, "big") + bytes([8, 0, 0, 0]) + data
    records.append(struct.pack("<IIII", 1, index * 1000, len(packet), len(packet)) + packet)

output = Path(__file__).with_name("nmea2000-v10-type-audit.pcap")
output.write_bytes(pcap_header + b"".join(records))
print(f"Wrote {output} ({len(frames)} SocketCAN frames)")
