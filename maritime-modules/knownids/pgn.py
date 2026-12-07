#!/usr/bin/env python3
import os
import argparse
import json
from pathlib import Path
from collections import defaultdict

# Argument parsing
parser = argparse.ArgumentParser(
    description="Generate Lua PGN files from canboat.json for NMEA 2000 dissector."
)
parser.add_argument(
    '-p', '--pgn-json-path',
    type=Path,
    required=True,
    help='Path to a local Canboat JSON file'
)
args = parser.parse_args()
# Get the directory of this script
script_dir = os.path.dirname(os.path.abspath(__file__))

try:
    with args.pgn_json_path.expanduser().open(encoding="utf-8") as source_file:
        data = json.load(source_file)
    if not isinstance(data, dict) or not isinstance(data.get("PGNs"), list):
        raise ValueError("Canboat JSON must contain a PGNs list")
except (OSError, json.JSONDecodeError, ValueError) as error:
    parser.error(str(error))
print(
    f"Canboat source: {args.pgn_json_path.expanduser().resolve()}; "
    f"version {data.get('Version', 'unknown')}"
)

with open(os.path.join(script_dir, "pgn.lua"), "w") as f:
    f.write(f"""-- prevent wireshark loading this file as plugin
if not _G['maritimedissector'] then return end

-- WARNING: This file is generated automatically by ./pgn.py --

-- List of known PGN for NMEA 2000 (Source: https://github.com/canboat/canboat/blob/master/sources/NMEA_database_1_300.xml)
local known_pgns = {{\n""")

    pgn_descriptions = defaultdict(list)
    for pgn in data["PGNs"]:
        if pgn["Description"] not in pgn_descriptions[pgn["PGN"]]:
            pgn_descriptions[pgn["PGN"]].append(pgn["Description"])

    for pgn, descriptions in pgn_descriptions.items():
        description = descriptions[0] if len(descriptions) == 1 else "Multiple definitions"
        f.write(f"\t[{int(pgn)}]=\"{description}\",\n")

    f.write(f"""}}

return known_pgns""")

with open(os.path.join(script_dir, "pgn-fragmented.lua"), "w") as f:
    f.write(f"""-- prevent wireshark loading this file as plugin
if not _G['maritimedissector'] then return end

-- WARNING: This file is generated automatically by ./pgn.py --

-- List of fragmented PGN for NMEA 2000 (Source: https://github.com/canboat/canboat/blob/master/sources/NMEA_database_1_300.xml)
local fragmented_pgns = {{\n""")

    # Parse XML without repeating values
    fragmented = set()
    for pgn in data["PGNs"]:
        if pgn["Type"] == "Fast":
            if pgn["PGN"] in fragmented:
                continue
            fragmented.add(pgn["PGN"])
            f.write(f"\t[{int(pgn["PGN"])}]=true,\n")

    f.write(f"""}}

return fragmented_pgns""")
