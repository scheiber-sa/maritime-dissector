#!/usr/bin/env python3
"""Build Canboat v10.0.0 static FLOAT vectors for SocketCAN/TShark."""

import struct
from pathlib import Path


frames = []


def can_id(pgn, source=1, destination=255, priority=3):
    pgn_part = pgn & 0x3FFFF
    if ((pgn >> 8) & 0xFF) < 240:
        pgn_part = (pgn & 0x3FF00) | destination
    return 0x80000000 | (priority << 26) | (pgn_part << 8) | source


def add_fast_packet(pgn, payload, sequence):
    arbitration_id = can_id(pgn)
    packets = [bytes([sequence << 5, len(payload)]) + payload[:6]]
    remaining = payload[6:]
    counter = 1
    while remaining:
        packets.append(bytes([(sequence << 5) | counter]) + remaining[:7].ljust(7, b"\xff"))
        remaining = remaining[7:]
        counter += 1
    frames.extend((arbitration_id, packet) for packet in packets)


# PGN 129045 has five static 32-bit FLOAT fields and uses 40 data bytes.
datum = bytearray(40)
for byte_offset, value in ((12, 1.25), (16, -2.5), (20, 0.5), (24, 1.5), (32, 298.257)):
    datum[byte_offset:byte_offset + 4] = struct.pack("<f", value)
datum[36:40] = b"TEST"
add_fast_packet(129045, bytes(datum), sequence=0)

# Garmin PGN 126720 documents >=1000 rad as "no active order" for this field.
header = (229 + (4 << 13)).to_bytes(2, "little")
header += (5904).to_bytes(2, "little") + bytes([4, 4, 0, 11, 0xFF])
for sequence, value in enumerate((1.25, -2.5, 1000.0), start=1):
    add_fast_packet(126720, header + struct.pack("<f", value), sequence=sequence)

# PGN 126208 also decodes a VARIABLE value using the target field's FLOAT type.
request = bytearray([0])
request += (129045).to_bytes(3, "little")
request += bytes([0xFF] * 6)  # transmission interval and offset: not scheduled
request.append(1)
request.append(4)  # PGN 129045 field index 4 is Rotation in X (FLOAT).
request.extend(struct.pack("<f", 1.25))
add_fast_packet(126208, bytes(request), sequence=6)


pcap_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 227)
records = []
for index, (arbitration_id, data) in enumerate(frames):
    packet = arbitration_id.to_bytes(4, "big") + bytes([8, 0, 0, 0]) + data.ljust(8, b"\xff")
    records.append(struct.pack("<IIII", 1, index * 1000, len(packet), len(packet)) + packet)

output = Path(__file__).with_name("nmea2000-v10-float.pcap")
output.write_bytes(pcap_header + b"".join(records))
print(f"Wrote {output} ({len(frames)} SocketCAN frames)")
