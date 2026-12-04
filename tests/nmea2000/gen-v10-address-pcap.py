#!/usr/bin/env python3
"""Build Canboat v10.0.0 ADDRESS boundary vectors for SocketCAN/TShark."""

import struct
from pathlib import Path


frames = []


def can_id(pgn, source=1, destination=255, priority=3):
    pgn_part = pgn & 0x3FFFF
    if ((pgn >> 8) & 0xFF) < 240:
        pgn_part = (pgn & 0x3FF00) | destination
    return 0x80000000 | (priority << 26) | (pgn_part << 8) | source


def add_pgn(pgn, payload, sequence=0):
    arbitration_id = can_id(pgn)
    if len(payload) <= 8:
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


manufacturer_industry = (1857 + (4 << 13)).to_bytes(2, "little")

# PGN 65332: exercise both Simnet key/knob variant definitions.
add_pgn(65332, manufacturer_industry + bytes([0, 132]) + bytes([0x34, 0x12, 1, 2]))
add_pgn(65332, manufacturer_industry + bytes([253, 133]) + bytes([0x78, 0x56, 9, 0]))

# PGN 130840: repeat the null/global boundaries at a later field offset.
for sequence, address in ((0, 254), (1, 255)):
    payload = bytearray(17)
    payload[:2] = manufacturer_industry
    payload[3] = 1  # dataType
    payload[4] = 2  # sourceClass
    payload[5] = address
    payload[7] = sequence
    payload[8:16] = (0x0123456789ABCDEF).to_bytes(8, "little")
    add_pgn(130840, bytes(payload), sequence=sequence)


pcap_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 227)
records = []
for index, (arbitration_id, data) in enumerate(frames):
    packet = arbitration_id.to_bytes(4, "big") + bytes([8, 0, 0, 0]) + data
    records.append(struct.pack("<IIII", 1, index * 1000, len(packet), len(packet)) + packet)

output = Path(__file__).with_name("nmea2000-v10-address.pcap")
output.write_bytes(pcap_header + b"".join(records))
print(f"Wrote {output} ({len(frames)} SocketCAN frames)")
