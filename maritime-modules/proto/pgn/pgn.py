#!/usr/bin/env python3
import copy
import requests
import json
import os
import argparse
import re
import glob
from collections import defaultdict

LUA_KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
    "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return",
    "then", "true", "until", "while"
}

RDS_G0_UNICODE = (
    0x0020, 0x0021, 0x0022, 0x0023, 0x00A4, 0x0025, 0x0026, 0x0027, 0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F,
    0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047, 0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F,
    0x0050, 0x0051, 0x0052, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057, 0x0058, 0x0059, 0x005A, 0x005B, 0x005C, 0x005D, 0x2015, 0x005F,
    0x2551, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F,
    0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077, 0x0078, 0x0079, 0x007A, 0x007B, 0x007C, 0x007D, 0x00AF, 0x0000,
    0x00E1, 0x00E0, 0x00E9, 0x00E8, 0x00ED, 0x00EC, 0x00F3, 0x00F2, 0x00FA, 0x00F9, 0x00D1, 0x00C7, 0x015E, 0x00DF, 0x00A1, 0x0132,
    0x00E2, 0x00E4, 0x00EA, 0x00EB, 0x00EE, 0x00EF, 0x00F4, 0x00F6, 0x00FB, 0x00FC, 0x00F1, 0x00E7, 0x015F, 0x011F, 0x0131, 0x0133,
    0x00AA, 0x03B1, 0x00A9, 0x2030, 0x011E, 0x011B, 0x0148, 0x0151, 0x03C0, 0x20AC, 0x00A3, 0x0024, 0x2190, 0x2191, 0x2192, 0x2193,
    0x00BA, 0x00B9, 0x00B2, 0x00B3, 0x00B1, 0x0130, 0x0144, 0x0171, 0x00B5, 0x00BF, 0x00F7, 0x00B0, 0x00BC, 0x00BD, 0x00BE, 0x00A7,
    0x00C1, 0x00C0, 0x00C9, 0x00C8, 0x00CD, 0x00CC, 0x00D3, 0x00D2, 0x00DA, 0x00D9, 0x0158, 0x010C, 0x0160, 0x017D, 0x00D0, 0x013F,
    0x00C2, 0x00C4, 0x00CA, 0x00CB, 0x00CE, 0x00CF, 0x00D4, 0x00D6, 0x00DB, 0x00DC, 0x0159, 0x010D, 0x0161, 0x017E, 0x0111, 0x0140,
    0x00C3, 0x00C5, 0x00C6, 0x0152, 0x0177, 0x00DD, 0x00D5, 0x00D8, 0x00DE, 0x014A, 0x0154, 0x0106, 0x015A, 0x0179, 0x0166, 0x00F0,
    0x00E3, 0x00E5, 0x00E6, 0x0153, 0x0175, 0x00FD, 0x00F5, 0x00F8, 0x00FE, 0x014B, 0x0155, 0x0107, 0x015B, 0x017A, 0x0167, 0x0000,
)

# Argument parsing
parser = argparse.ArgumentParser(
    description="Generate NMEA2000 lua PGN dissector files from canboat.json."
)
parser.add_argument(
    '-p', '--pgn-json-path',
    type=str,
    default='../../docs/canboat.json',
    help='Path to pgn json path (default: ../../docs/canboat.json relative to this script)'
)
args = parser.parse_args()
json_path = args.pgn_json_path
# Get the directory of this script
script_dir = os.path.dirname(os.path.abspath(__file__))
# Resolve relative paths with respect to the script location so running from any cwd finds the repo copy.
if not os.path.isabs(json_path):
    json_path = os.path.abspath(os.path.join(script_dir, json_path))

def get_bitmask(length, offset): # Note Litle endian
    mask = 0x00
    while length > 0:
        mask = mask << 1 | 0x01
        length -= 1

    while offset > 0:
        mask = mask << 1
        offset -= 1
    return hex(mask)

def lua_escape(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')

def get_address_annotation(raw_value, tree_item):
    return (
        f'if {raw_value} <= 253 then {tree_item}:append_text(" (Claimable device address)")\n'
        f'    elseif {raw_value} == 254 then {tree_item}:append_text(" (Null address: device has not claimed or cannot claim an address)")\n'
        f'    elseif {raw_value} == 255 then {tree_item}:append_text(" (Global address: broadcast / all devices)") end'
    )

def get_float_semantics_annotation(field, raw_value, tree_item):
    description = field.get("Description", "")
    match = re.search(
        r"values at or above\s+([+-]?[0-9]+(?:\.[0-9]+)?)\s+\S+\s+signal\s+(.+?)[.]?$",
        description,
        re.IGNORECASE,
    )
    if not match:
        return ""
    threshold = float(match.group(1))
    meaning = match.group(2).strip()
    meaning = meaning[0].upper() + meaning[1:] if meaning else meaning
    meaning = meaning.replace("\\", "\\\\").replace('"', '\\"')
    return f'if {raw_value} >= {threshold:g} then {tree_item}:append_text(" ({meaning})") end'

def lua_identifier(value):
    value = re.sub(r'[^0-9A-Za-z_]', '_', str(value))
    if not value:
        value = "field"
    if value[0].isdigit() or value in LUA_KEYWORDS:
        value = "_" + value
    return value

def file_suffix(value):
    value = re.sub(r'[^0-9A-Za-z_]+', '_', str(value)).strip('_')
    return value or "variant"

def get_match_fields(pgn_full):
    matches = []
    for field in pgn_full.get("Fields", []):
        if "Match" not in field:
            continue
        if "BitOffset" not in field or "BitLength" not in field:
            continue
        matches.append({
            "id": field["Id"],
            "bit_offset": int(field["BitOffset"]),
            "bit_length": int(field["BitLength"]),
            "matches": [int(field["Match"])],
        })
    return matches

def lua_literal(value):
    if value is None:
        return "nil"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return f'"{lua_escape(value)}"'
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, list):
        return "{" + ", ".join(lua_literal(item) for item in value) + "}"
    if isinstance(value, dict):
        entries = []
        for key, item in value.items():
            if isinstance(key, int):
                lua_key = f"[{key}]"
            elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(key)):
                lua_key = str(key)
            else:
                lua_key = f"[{lua_literal(str(key))}]"
            entries.append(f"{lua_key} = {lua_literal(item)}")
        return "{" + ", ".join(entries) + "}"
    raise TypeError(f"Cannot emit {type(value).__name__} as a Lua literal")

def get_target_pgn_metadata():
    """Build the compact Canboat metadata needed by PGN 126208 VARIABLE values."""
    definitions = defaultdict(list)
    lookups = {}
    bit_lookups = {}
    for pgn in data.get("PGNs", []):
        fields = []
        for field in sorted(pgn.get("Fields", []), key=lambda item: int(item.get("Order", 0))):
            order = int(field.get("Order", 0))
            field_type = field.get("FieldType")
            if not order or not field_type:
                continue

            spec = {
                "id": field.get("Id", f"field_{order}"),
                "name": field.get("Name", field.get("Id", f"Field {order}")),
                "type": field_type,
                "bits": int(field["BitLength"]) if field.get("BitLength") is not None else None,
                "variable": bool(field.get("BitLengthVariable", False)),
                "signed": bool(field.get("Signed", False)),
                "resolution": field.get("Resolution", 1),
                "match": int(field["Match"]) if field.get("Match") is not None else None,
                "lookup_key": None,
                "bit_lookup_key": None,
            }
            lookup_name = field.get("LookupEnumeration")
            if lookup_name:
                spec["lookup_key"] = lookup_name
                lookup = LOOKUP_ENUMS.get(lookup_name, {})
                lookup_values = lookups.setdefault(lookup_name, {})
                for entry in lookup.get("EnumValues", []):
                    try:
                        key = int(entry.get("Value"))
                    except (TypeError, ValueError):
                        continue
                    label = entry.get("Name")
                    if label is not None:
                        lookup_values[key] = label
            if field_type == "INDIRECT_LOOKUP":
                indirect_name = field.get("LookupIndirectEnumeration")
                indirect = LOOKUP_INDIRECT_ENUMS.get(indirect_name, {})
                lookup_key = f"INDIRECT:{indirect_name}"
                spec["lookup_key"] = lookup_key
                lookup_values = lookups.setdefault(lookup_key, {})
                for entry in indirect.get("EnumValues", []):
                    try:
                        key = f'{int(entry["Value1"])},{int(entry["Value2"])}'
                    except (KeyError, TypeError, ValueError):
                        continue
                    label = entry.get("Name")
                    if label is not None:
                        lookup_values[key] = label
                spec["reference_order"] = field.get("LookupIndirectEnumerationFieldOrder")
            if field_type == "FIELDTYPE_LOOKUP":
                type_lookup_name = field.get("LookupFieldTypeEnumeration")
                type_lookup = LOOKUP_FIELD_TYPE_ENUMS.get(type_lookup_name, {})
                lookup_key = f"FIELD_TYPE:{type_lookup_name}"
                spec["lookup_key"] = lookup_key
                lookup_values = lookups.setdefault(lookup_key, {})
                for entry in type_lookup.get("EnumFieldTypeValues", []):
                    try:
                        key = int(entry.get("value", entry.get("Value")))
                    except (TypeError, ValueError):
                        continue
                    label = entry.get("name", entry.get("Name"))
                    if label is not None:
                        lookup_values[key] = label
            bit_lookup_name = field.get("LookupBitEnumeration")
            if bit_lookup_name:
                spec["bit_lookup_key"] = bit_lookup_name
                bit_lookup = LOOKUP_BIT_ENUMS.get(bit_lookup_name, {})
                bit_lookup_values = bit_lookups.setdefault(bit_lookup_name, {})
                for entry in bit_lookup.get("EnumBitValues", []):
                    try:
                        bit = int(entry["Bit"])
                    except (KeyError, TypeError, ValueError):
                        continue
                    label = entry.get("Name")
                    if label is not None:
                        bit_lookup_values[bit] = label
            fields.append((order, spec))

        repeat_start = pgn.get("RepeatingFieldSet1StartField")
        repeat_size = pgn.get("RepeatingFieldSet1Size")
        try:
            repeat_start = int(repeat_start) if repeat_start is not None else None
            repeat_size = int(repeat_size) if repeat_size is not None else None
        except (TypeError, ValueError):
            repeat_start = repeat_size = None
        definitions[int(pgn["PGN"])].append({
            "id": pgn.get("Id", ""),
            "fallback": bool(pgn.get("Fallback", False)),
            "repeat_start": repeat_start,
            "repeat_size": repeat_size,
            "repeat_sets": int(bool(pgn.get("RepeatingFieldSet1Size"))) + int(bool(pgn.get("RepeatingFieldSet2Size"))),
            "fields": {order: spec for order, spec in fields},
        })
    return {
        "definitions": dict(definitions),
        "lookups": lookups,
        "bit_lookups": bit_lookups,
    }

def write_target_pgn_metadata():
    metadata = get_target_pgn_metadata()
    lua_metadata = lua_literal(metadata)
    with open(os.path.join(script_dir, "pgn_126208_targets.lua"), "w") as f:
        f.write("-- Generated Canboat metadata used by PGN 126208 FIELD_INDEX decoding.\n")
        f.write("return " + lua_metadata + "\n")

def get_lookup_entries(lookup_name):
    entries = []
    lookup = LOOKUP_ENUMS.get(lookup_name)
    if not lookup:
        return entries
    for entry in lookup.get("EnumValues", []):
        value = entry.get("Value")
        name = entry.get("Name")
        if value is None or name is None:
            continue
        entries.append((int(value), lua_escape(name)))
    return entries

def get_dynamic_field_type_entries(lookup_name):
    lookup = LOOKUP_FIELD_TYPE_ENUMS.get(lookup_name)
    if not lookup:
        return []

    entries = []
    for entry in lookup.get("EnumFieldTypeValues", []):
        key_value = entry.get("value", entry.get("Value"))
        name = entry.get("name", entry.get("Name"))
        if key_value is None or name is None:
            continue
        try:
            key_value = int(key_value)
        except (TypeError, ValueError):
            continue

        field_type = entry.get("FieldType")
        bits = entry.get("Bits")
        try:
            bits = int(bits) if bits is not None else None
        except (TypeError, ValueError):
            bits = None

        lookup_values = {}
        lookup_name = entry.get("LookupEnumeration")
        if lookup_name and lookup_name in LOOKUP_ENUMS:
            for value_entry in LOOKUP_ENUMS[lookup_name].get("EnumValues", []):
                lookup_value = value_entry.get("Value")
                label = value_entry.get("Name")
                if lookup_value is None or label is None:
                    continue
                try:
                    lookup_values[int(lookup_value)] = label
                except (TypeError, ValueError):
                    continue

        bit_lookup_values = {}
        bit_lookup_name = entry.get("LookupBitEnumeration")
        if bit_lookup_name and bit_lookup_name in LOOKUP_BIT_ENUMS:
            for bit_entry in LOOKUP_BIT_ENUMS[bit_lookup_name].get("EnumBitValues", []):
                bit = bit_entry.get("Bit")
                label = bit_entry.get("Name")
                if bit is None or label is None:
                    continue
                try:
                    bit_lookup_values[int(bit)] = label
                except (TypeError, ValueError):
                    continue

        entries.append({
            "value": key_value,
            "name": name,
            "field_type": field_type,
            "bits": bits,
            "signed": bool(entry.get("Signed", False)),
            "resolution": entry.get("Resolution", 1),
            "unit": entry.get("Unit"),
            "lookup_values": lookup_values,
            "bit_lookup_values": bit_lookup_values,
        })
    return entries

def parse_field(field, pgn_full):
    pgn = pgn_full["PGN"]
    proto_prefix = pgn_full.get("_ProtoPrefix", f"nmea-2000-{pgn}")
    print_format = f"""{pgn:<6} {pgn_full["Id"]:<59} {field["Id"]:<31} {field["FieldType"]:<20}"""
    extra_protos = []
    extra_trees = []
    extra_names = []

    if "FieldType" not in field:
        if not field["Id"].endswith("RepeatAsNeeded") and not field["Id"].endswith("RepeatedAsNeeded"):
            print(f"{print_format} Missing Fieldtype")
        else:
            pass # TODO Handle those types
        return [], [], [], False

    ######### Dynamic field key
    if field["FieldType"] == "DYNAMIC_FIELD_KEY":
        if "BitOffset" not in field or "BitLength" not in field:
            print(f"{print_format} Missing BitOffset or BitLength")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = int(field["BitLength"])
        if bit_length > 32:
            print(f"{print_format} dynamic key bit length too long")
            return [], [], [], False

        proto_type = "ProtoField.uint8" if bit_length <= 8 else "ProtoField.uint16" if bit_length <= 16 else "ProtoField.uint32"
        proto = f'''local {field["Id"]} = {proto_type}("{proto_prefix}.{field["Id"]}", "{field["Name"]}")'''
        lookup_name = field.get("LookupFieldTypeEnumeration")
        type_entries = get_dynamic_field_type_entries(lookup_name) if lookup_name else []
        type_map = f"dynamic_types_{field['Id']}"
        map_entries = []
        for entry in type_entries:
            spec = [f'name = "{lua_escape(entry["name"])}"']
            if entry["field_type"]:
                spec.append(f'field_type = "{lua_escape(entry["field_type"])}"')
            if entry["bits"] is not None:
                spec.append(f'bits = {entry["bits"]}')
            spec.append(f'signed = {str(entry["signed"]).lower()}')
            spec.append(f'resolution = {entry["resolution"]}')
            if entry["unit"]:
                spec.append(f'unit = "{lua_escape(entry["unit"])}"')
            if entry["lookup_values"]:
                lookup_values = ", ".join(
                    f'[{value}] = "{lua_escape(label)}"'
                    for value, label in sorted(entry["lookup_values"].items())
                )
                spec.append(f'lookup = {{{lookup_values}}}')
            if entry["bit_lookup_values"]:
                bit_lookup_values = ", ".join(
                    f'[{bit}] = "{lua_escape(label)}"'
                    for bit, label in sorted(entry["bit_lookup_values"].items())
                )
                spec.append(f'bit_lookup = {{{bit_lookup_values}}}')
            map_entries.append(f'[{entry["value"]}] = {{{", ".join(spec)}}}')

        proto_types = f"local {type_map} = {{{', '.join(map_entries)}}}"
        tree = f'''local v_{field["Id"]}, rng_{field["Id"]} = read_bits_le(buffer, {bit_offset}, {bit_length})
    local {field["Id"]}_tree = subtree:add({field["Id"]}, rng_{field["Id"]}, v_{field["Id"]})
    local {field["Id"]}_type = {type_map}[v_{field["Id"]}]
    if {field["Id"]}_type then {field["Id"]}_tree:append_text(" (" .. {field["Id"]}_type.name .. ")") end'''
        return [proto, proto_types] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

    ######### Dynamic field length
    elif field["FieldType"] == "DYNAMIC_FIELD_LENGTH":
        if "BitOffset" not in field or "BitLength" not in field:
            print(f"{print_format} Missing BitOffset or BitLength")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = int(field["BitLength"])
        if bit_length > 32:
            print(f"{print_format} dynamic length bit length too long")
            return [], [], [], False

        proto_type = "ProtoField.uint8" if bit_length <= 8 else "ProtoField.uint16" if bit_length <= 16 else "ProtoField.uint32"
        proto = f'''local {field["Id"]} = {proto_type}("{proto_prefix}.{field["Id"]}", "{field["Name"]}")'''
        tree = f'''local v_{field["Id"]}, rng_{field["Id"]} = read_bits_le(buffer, {bit_offset}, {bit_length})
    subtree:add({field["Id"]}, rng_{field["Id"]}, v_{field["Id"]})'''
        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

    ######### Dynamic field value
    elif field["FieldType"] == "DYNAMIC_FIELD_VALUE":
        if "BitOffset" not in field:
            print(f"{print_format} Missing BitOffset")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        if bit_offset % 8 != 0:
            print(f"{print_format} BitOffset not divisible by 8")
            return [], [], [], False

        previous_fields = [
            f for f in pgn_full.get("Fields", [])
            if int(f.get("Order", 0)) < int(field.get("Order", 0))
        ]
        length_field = next(
            (f for f in reversed(previous_fields) if f.get("FieldType") == "DYNAMIC_FIELD_LENGTH"),
            None,
        )
        key_field = next(
            (f for f in reversed(previous_fields) if f.get("FieldType") == "DYNAMIC_FIELD_KEY"),
            None,
        )

        proto = f'''local {field["Id"]} = ProtoField.bytes("{proto_prefix}.{field["Id"]}", "{field["Name"]}")'''
        start = f"str_offset + {bit_offset // 8}"
        length_lines = []
        if length_field and "BitOffset" in length_field and "BitLength" in length_field:
            length_id = length_field["Id"]
            overhead = int(length_field.get("DynamicFieldLengthOverhead", 0))
            length_lines.append(
                f"local byte_len_{field['Id']} = math.max(v_{length_id} - {overhead}, 0)"
            )
        elif key_field and "LookupFieldTypeEnumeration" in key_field:
            key_id = key_field["Id"]
            length_lines.extend([
                f"local spec_{field['Id']} = dynamic_types_{key_id}[v_{key_id}]",
                f"local byte_len_{field['Id']} = spec_{field['Id']} and spec_{field['Id']}.bits and math.ceil(spec_{field['Id']}.bits / 8) or math.max(buffer:len() - start_{field['Id']}, 0)",
            ])
        else:
            length_lines.append(
                f"local byte_len_{field['Id']} = math.max(buffer:len() - start_{field['Id']}, 0)"
            )

        tree_lines = [
            f"local start_{field['Id']} = math.min(math.max({start}, 0), buffer:len())",
            *length_lines,
            f"local available_{field['Id']} = math.max(buffer:len() - start_{field['Id']}, 0)",
            f"byte_len_{field['Id']} = math.min(byte_len_{field['Id']}, available_{field['Id']})",
            f"local payload_{field['Id']} = buffer(start_{field['Id']}, byte_len_{field['Id']})",
            f"local {field['Id']}_tree = subtree:add({field['Id']}, payload_{field['Id']})",
        ]
        if key_field and "LookupFieldTypeEnumeration" in key_field:
            key_id = key_field["Id"]
            tree_lines.extend([
                f"local spec_{field['Id']} = dynamic_types_{key_id}[v_{key_id}]",
                f"if spec_{field['Id']} then",
                f"    local detail_{field['Id']} = spec_{field['Id']}.name",
                f"    local bits_{field['Id']} = spec_{field['Id']}.bits",
                f"    local raw_{field['Id']} = nil",
                f"    if spec_{field['Id']}.field_type == \"FLOAT\" and bits_{field['Id']} == 32 and byte_len_{field['Id']} >= 4 then",
                f"        raw_{field['Id']} = payload_{field['Id']}(0, 4):le_float()",
                f"    elseif bits_{field['Id']} and bits_{field['Id']} <= 53 and byte_len_{field['Id']} * 8 >= bits_{field['Id']} then",
                f"        raw_{field['Id']} = read_bits_le(payload_{field['Id']}, 0, bits_{field['Id']})",
                f"        if spec_{field['Id']}.signed and raw_{field['Id']} >= 2^(bits_{field['Id']} - 1) then raw_{field['Id']} = raw_{field['Id']} - 2^bits_{field['Id']} end",
                f"        raw_{field['Id']} = raw_{field['Id']} * (spec_{field['Id']}.resolution or 1)",
                f"    end",
                f"    local value_text_{field['Id']} = nil",
                f"    if raw_{field['Id']} ~= nil then",
                f"        value_text_{field['Id']} = string.format(\"%.10g\", raw_{field['Id']})",
                f"    elseif spec_{field['Id']}.bit_lookup then",
                f"        local hex_bytes_{field['Id']} = {{}}",
                f"        for byte_{field['Id']} = 0, byte_len_{field['Id']} - 1 do",
                f"            hex_bytes_{field['Id']}[#hex_bytes_{field['Id']} + 1] = string.format(\"%02x\", payload_{field['Id']}(byte_{field['Id']}, 1):uint())",
                f"        end",
                f"        value_text_{field['Id']} = \"0x\" .. table.concat(hex_bytes_{field['Id']})",
                f"    end",
                f"    if value_text_{field['Id']} then detail_{field['Id']} = detail_{field['Id']} .. \" = \" .. value_text_{field['Id']} end",
                f"    if spec_{field['Id']}.bit_lookup then",
                f"        local active_bits_{field['Id']} = {{}}",
                f"        for bit_{field['Id']} = 0, (bits_{field['Id']} or byte_len_{field['Id']} * 8) - 1 do",
                f"            local label_{field['Id']} = spec_{field['Id']}.bit_lookup[bit_{field['Id']}]",
                f"            local byte_index_{field['Id']} = math.floor(bit_{field['Id']} / 8)",
                f"            if label_{field['Id']} and byte_index_{field['Id']} < byte_len_{field['Id']} then",
                f"                local bit_value_{field['Id']} = math.floor(payload_{field['Id']}(byte_index_{field['Id']}, 1):uint() / 2^(bit_{field['Id']} % 8)) % 2",
                f"                if bit_value_{field['Id']} == 1 then table.insert(active_bits_{field['Id']}, label_{field['Id']}) end",
                f"            end",
                f"        end",
                f"        if #active_bits_{field['Id']} > 0 then detail_{field['Id']} = detail_{field['Id']} .. \" (\" .. table.concat(active_bits_{field['Id']}, \", \") .. \")\" end",
                f"    elseif raw_{field['Id']} ~= nil and spec_{field['Id']}.lookup and spec_{field['Id']}.lookup[raw_{field['Id']}] then",
                f"        detail_{field['Id']} = detail_{field['Id']} .. \" (\" .. spec_{field['Id']}.lookup[raw_{field['Id']}] .. \")\"",
                f"    elseif raw_{field['Id']} ~= nil and spec_{field['Id']}.unit then",
                f"        detail_{field['Id']} = detail_{field['Id']} .. \" \" .. spec_{field['Id']}.unit",
                f"    end",
                f"    {field['Id']}_tree:append_text(\" (\" .. detail_{field['Id']} .. \")\")",
                f"end",
            ])

        tree = "\n    ".join(tree_lines)
        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

    # PGN specific
    if pgn_full["PGN"] == 60928:
        if field["Id"] == "uniqueNumber":
            extra_protos.append(
                f'local uniqueNumber_hex = ProtoField.uint32("{proto_prefix}.uniqueNumber_hex", "Unique Number (HEX)", base.HEX)'
            )
            extra_trees.append(f"""subtree:add(uniqueNumber_hex, rng_{field["Id"]}, v_{field["Id"]})""")
            extra_names.append("uniqueNumber_hex")

    ######### Integer
    if field["FieldType"] in ["NUMBER", "DATE", "TIME", "DURATION", "PGN", "ISO_NAME", "MMSI", "ADDRESS"]: # uint8 uint16 uint32 int8 ...
        if "BitOffset" not in field or "BitLength" not in field:
            print(f"{print_format} Missing BitOffset or BitLength")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = int(field["BitLength"])

        # bit-sized (non byte-aligned) integers: use helper to extract arbitrary little-endian bit ranges
        if field.get("_CursorRelative") or bit_offset % 8 != 0 or bit_length % 8 != 0:
            scale = field.get("Resolution", 1)
            signed = field.get("Signed", False)

            proto = f"""local {field["Id"]} = ProtoField.double("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

            tree = f"""local v_{field["Id"]}, rng_{field["Id"]} = read_bits_le(buffer, {bit_offset}, {bit_length})
    {"if v_"+field["Id"]+" >= 2^(" + str(bit_length-1) + ") then v_"+field["Id"]+" = v_"+field["Id"]+" - 2^" + str(bit_length) + " end" if signed else ""}
    local tree_{field["Id"]} = subtree:add({field["Id"]}, rng_{field["Id"]}, v_{field["Id"]} * {scale})
    {get_address_annotation(f'v_{field["Id"]}', f'tree_{field["Id"]}') if field["FieldType"] == "ADDRESS" else ""}"""

            return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

        if "BitStart" in field and int(field["BitStart"]) % 8 != 0:
            print(f"{print_format} BitStart not divisible by 8")
            return [], [], [], False

        if bit_length % 8 != 0:
            print(f"{print_format} BitLength not divisible by 8")
            return [], [], [], False

        assert bit_offset % 8 == 0
        assert bit_length % 8 == 0

        if "Resolution" in field:
            scale = field["Resolution"]

            if "Signed" not in field: # NOTE default unsigned for DATE/TIME/DURATION/PGN/ISO_NAME/MMSI
                field["Signed"] = False

            # Keep unscaled 64-bit integers in Wireshark's exact integer
            # representation; Lua numbers cannot represent every UInt64 value.
            if bit_length == 64 and scale == 1 and not field.get("_CursorRelative"):
                proto_type = "ProtoField.int64" if field["Signed"] else "ProtoField.uint64"
                proto = f'''local {field["Id"]} = {proto_type}("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")'''
                byte_offset = bit_offset // 8
                reader = "le_int64" if field["Signed"] else "le_uint64"
                tree = f'''local raw_{field["Id"]} = buffer(str_offset + {byte_offset}, 8)
    subtree:add({field["Id"]}, raw_{field["Id"]}, raw_{field["Id"]}:{reader}())'''
                return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, False

            proto = f"""local {field["Id"]} = ProtoField.double("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

            if field["Signed"]:
                value_reader = f'le_int{"64():tonumber" if bit_length == 64 else ""}'
            else:
                value_reader = f'le_uint{"64():tonumber" if bit_length == 64 else ""}'

            byte_offset = int(field["BitOffset"]) // 8
            byte_length = int(field["BitLength"]) // 8
            value_expression = f'buffer(str_offset + {byte_offset}, {byte_length}):{value_reader}()'
            if field["FieldType"] == "ADDRESS":
                address_annotation = get_address_annotation(f'address_{field["Id"]}', f'tree_{field["Id"]}')
                tree = f"""local address_{field["Id"]} = {value_expression}
    local tree_{field["Id"]} = subtree:add({field["Id"]}, buffer(str_offset + {byte_offset}, {byte_length}), address_{field["Id"]} * {scale})
    {address_annotation}"""
            else:
                tree = f"""subtree:add({field["Id"]}, buffer(str_offset + {byte_offset}, {byte_length}), {value_expression} * {scale})"""

        else:
            assert False

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, False

    ######### Float
    elif field["FieldType"] == "FLOAT": # float32 resolution 1, signed 1
        assert int(field.get("BitStart", 0)) % 8 == 0
        assert int(field["BitOffset"]) % 8 == 0
        assert int(field["BitLength"]) == 32
        assert field["Signed"] == True

        proto = f"""local {field["Id"]} = ProtoField.float("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

        byte_offset = 0 if field.get("_CursorRelative") else int(field["BitOffset"]) // 8
        float_range = f"float_range_{field['Id']}"
        float_value = f"float_value_{field['Id']}"
        float_tree = f"float_tree_{field['Id']}"
        semantics_annotation = get_float_semantics_annotation(field, float_value, float_tree)
        tree = f"""local {float_range} = buffer(str_offset + {byte_offset}, {int(field["BitLength"]) // 8})
    local {float_value} = {float_range}:le_float()
    local {float_tree} = subtree:add({field["Id"]}, {float_range}, {float_value})
    {semantics_annotation}"""

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, False

    ######### Bit Lookup
    elif field["FieldType"] == "BITLOOKUP":
        if "BitOffset" not in field:
            print(f"{print_format} Missing BitOffset")
            return [], [], [], False

        if "BitLength" not in field:
            print(f"{print_format} Missing BitLength")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = int(field["BitLength"])
        bit_offset_expr = "cursor_bit" if field.get("_CursorRelative") else str(bit_offset)

        assert "Resolution" not in field or field["Resolution"] == 1
        assert field.get("Signed", False) == False

        is_wide_bitlookup = bit_length > 32
        if bit_length <= 8:
            proto_type = "ProtoField.uint8"
        elif bit_length <= 16:
            proto_type = "ProtoField.uint16"
        elif not is_wide_bitlookup:
            proto_type = "ProtoField.uint32"

        if is_wide_bitlookup:
            proto = f"""local {field["Id"]} = ProtoField.bytes("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""
            tree_lines = [
                f"""local value_bytes_{field["Id"]}, actual_bits_{field["Id"]} = read_bitstring(buffer, {bit_offset_expr}, {bit_length})""",
                f"""local value_tvb_{field["Id"]} = value_bytes_{field["Id"]}:tvb("NMEA 2000 {lua_escape(field["Name"])}")""",
                f"""local {field["Id"]}_tree = subtree:add({field["Id"]}, value_tvb_{field["Id"]}())""",
                f"""if actual_bits_{field["Id"]} < {bit_length} then {field["Id"]}_tree:append_text(" (truncated: " .. actual_bits_{field["Id"]} .. " of {bit_length} bits)") end""",
            ]
        else:
            proto = f"""local {field["Id"]} = {proto_type}("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""
            tree_lines = [
                f"""local v_{field["Id"]}, rng_{field["Id"]} = read_bits_le(buffer, {bit_offset_expr}, {bit_length})""",
                f"""    local {field["Id"]}_tree = subtree:add({field["Id"]}, rng_{field["Id"]}, v_{field["Id"]})""",
            ]

        bit_proto_lines = []
        bit_field_names = []
        bit_tree_lines = []

        lookup_name = field.get("LookupBitEnumeration")
        if lookup_name:
            bit_enum = LOOKUP_BIT_ENUMS.get(lookup_name)
            if bit_enum:
                for entry in sorted(bit_enum.get("EnumBitValues", []), key=lambda e: int(e.get("Bit", 0))):
                    if "Bit" not in entry:
                        continue
                    try:
                        bit_num = int(entry["Bit"])
                    except (ValueError, TypeError):
                        continue
                    if bit_num >= bit_length:
                        continue
                    bit_label = entry.get("Name", f"Bit {bit_num}")
                    bit_label = bit_label.replace("\\", "\\\\").replace("\"", "\\\"")
                    bit_var = f"""{field["Id"]}_bit_{bit_num}"""
                    bit_proto_lines.append(
                        f"""local {bit_var} = ProtoField.bool("{proto_prefix}.{field["Id"]}.bit_{bit_num}", "{bit_label}", base.NONE)"""
                    )
                    if is_wide_bitlookup:
                        bit_tree_lines.append(
                            f"""    if {bit_offset_expr} + {bit_num} < buffer:len() * 8 then
        local bit_value, bit_range = read_bits_le(buffer, {bit_offset_expr} + {bit_num}, 1)
        {field["Id"]}_tree:add({bit_var}, bit_range, bit_value == 1)
    end"""
                        )
                    else:
                        bit_tree_lines.append(
                            f"""    {field["Id"]}_tree:add({bit_var}, rng_{field["Id"]}, math.floor(v_{field["Id"]} / 2^{bit_num}) % 2 == 1)"""
                        )
                    bit_field_names.append(bit_var)
            else:
                print(f"{print_format} LookupBitEnumeration {lookup_name} not found")

        tree_lines.extend(bit_tree_lines)
        tree = "\n".join(tree_lines)

        return [proto] + bit_proto_lines + extra_protos, [tree] + extra_trees, [field["Id"]] + bit_field_names + extra_names, True

    ######### Other Lookup
    elif field["FieldType"] in ["LOOKUP", "INDIRECT_LOOKUP", "FIELDTYPE_LOOKUP"]:
        if "BitOffset" not in field:
            print(f"{print_format} Missing BitOffset")
            return [], [], [], False

        if "BitLength" not in field:
            if pgn not in ["129792", "129795", "129797"]:
                print(f"{print_format} Missing BitLength")
            else:
                pass # TODO handle these fields
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = int(field["BitLength"])
        bit_start = int(field.get("BitStart", 0))

        if bit_length > 32:
            print(f"{print_format} bit length too long")
            return [], [], [], False

        assert "Resolution" not in field or field["Resolution"] == 1
        assert field.get("Signed", False) == False

        simple_mask = bit_length <= 8 and bit_offset % 8 == 0 and (bit_offset - bit_start) % 8 == 0
        proto_type = "ProtoField.uint8" if simple_mask else "ProtoField.uint32"
        proto = f"""local {field["Id"]} = {proto_type}("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

        tree_lines = [
            f"""local v_{field["Id"]}, rng_{field["Id"]} = read_bits_le(buffer, {bit_offset}, {bit_length})""",
            f"""    local {field["Id"]}_tree = subtree:add({field["Id"]}, rng_{field["Id"]}, v_{field["Id"]})"""
        ]

        def build_lookup_entries(enumerator, key_names):
            entries = []
            for entry in enumerator.get(key_names, []):
                entry_value = None
                for key in ("value", "Value"):
                    if key in entry:
                        entry_value = entry[key]
                        break
                if entry_value is None:
                    continue
                try:
                    entry_value = int(entry_value)
                except (ValueError, TypeError):
                    continue
                entry_label = entry.get("name") or entry.get("Name") or f"Value {entry_value}"
                entry_label = entry_label.replace("\\", "\\\\").replace("\"", "\\\"")
                entries.append((entry_value, entry_label))
            return entries

        lookup_proto_lines = []
        lookup_entries = []
        enum_key = None
        lookup_name = None
        lookup_table = LOOKUP_ENUMS
        field_type = field["FieldType"]
        reference_field = None
        reference_bit_offset = None
        reference_bit_length = None
        reference_var = None
        if field_type == "FIELDTYPE_LOOKUP":
            lookup_name = field.get("LookupFieldTypeEnumeration")
            search_table = LOOKUP_FIELD_TYPE_ENUMS
            enum_key = "EnumFieldTypeValues"
        elif field_type == "INDIRECT_LOOKUP":
            lookup_name = field.get("LookupIndirectEnumeration")
            search_table = LOOKUP_INDIRECT_ENUMS
            enum_key = "EnumValues"
            reference_order = field.get("LookupIndirectEnumerationFieldOrder")
            if reference_order is not None:
                try:
                    reference_order = int(reference_order)
                except (TypeError, ValueError):
                    reference_order = None
            if reference_order is not None:
                ref_candidate = next((f for f in pgn_full["Fields"] if int(f.get("Order", -1)) == reference_order), None)
                if ref_candidate and "BitOffset" in ref_candidate and "BitLength" in ref_candidate:
                    reference_field = ref_candidate
                    reference_bit_offset = int(ref_candidate["BitOffset"])
                    reference_bit_length = int(ref_candidate["BitLength"])
                    reference_var = ref_candidate["Id"]
        else:
            lookup_name = field.get("LookupEnumeration")
            search_table = LOOKUP_ENUMS
            enum_key = "EnumValues"

        if lookup_name:
            lookup_enumerator = search_table.get(lookup_name)
            if lookup_enumerator:
                if field_type == "INDIRECT_LOOKUP":
                    lookup_entries = []
                    for entry in lookup_enumerator.get("EnumValues", []):
                        value1 = entry.get("Value1")
                        value2 = entry.get("Value2")
                        if value1 is None or value2 is None:
                            continue
                        try:
                            value1 = int(value1)
                            value2 = int(value2)
                        except (TypeError, ValueError):
                            continue
                        label = entry.get("Name", f"Value {value1}/{value2}")
                        label = label.replace("\\", "\\\\").replace("\"", "\\\"")
                        lookup_entries.append((value1, value2, label))
                else:
                    lookup_entries = build_lookup_entries(lookup_enumerator, enum_key)
                    lookup_entries.sort(key=lambda x: x[0])
                if lookup_entries:
                    lookup_table = f"""{field["Id"]}_lookup"""
                    if field_type == "INDIRECT_LOOKUP":
                        lookup_proto_lines.append(
                            f"""local {lookup_table} = {{{", ".join(f"[\"{v1},{v2}\"] = \"{lbl}\"" for v1, v2, lbl in lookup_entries)}}}"""
                        )
                    else:
                        lookup_proto_lines.append(
                            f"""local {lookup_table} = {{{", ".join(f"[{val}] = \"{lbl}\"" for val, lbl in lookup_entries)}}}"""
                        )
                    if field_type == "INDIRECT_LOOKUP":
                        if reference_field:
                            tree_lines.append(f"""    local v_{reference_var}, rng_{reference_var} = read_bits_le(buffer, {reference_bit_offset}, {reference_bit_length})""")
                            tree_lines.append(f"""    local lookup_key = tostring(v_{reference_var}) .. "," .. tostring(v_{field["Id"]})""")
                        else:
                            tree_lines.append(f"""    local lookup_key = tostring(v_{field["Id"]})""")
                        tree_lines.append(f"""    local lookup_label = {lookup_table}[lookup_key]""")
                    else:
                        tree_lines.append(f"""    local lookup_label = {lookup_table}[v_{field["Id"]}]""")
                    tree_lines.append(f"""    if lookup_label then {field["Id"]}_tree:append_text(" (" .. lookup_label .. ")") end""")
            else:
                descriptor_name = {
                    "FIELDTYPE_LOOKUP": "LookupFieldTypeEnumeration",
                    "INDIRECT_LOOKUP": "LookupIndirectEnumeration",
                }.get(field_type, "LookupEnumeration")
                print(f"{print_format} {descriptor_name} {lookup_name} not found")

        tree = "\n".join(tree_lines)

        return [proto] + lookup_proto_lines + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

    ######### Binary
    elif field["FieldType"] == "BINARY":
        if "BitOffset" not in field:
            print(f"{print_format} Missing BitOffset")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = field.get("BitLength")
        bit_length_variable = field.get("BitLengthVariable", False)
        bit_offset_expr = "cursor_bit" if field.get("_CursorRelative") else str(bit_offset)

        proto = f"""local {field["Id"]} = ProtoField.bytes("{proto_prefix}.{field["Id"]}", "{field["Name"]}")"""

        if bit_length_variable:
            if "BitLengthField" not in field:
                print(f"{print_format} Missing BitLengthField")
                return [], [], [], False

            referenced_order = int(field["BitLengthField"])
            length_field = next((f for f in pgn_full["Fields"] if int(f.get("Order", -1)) == referenced_order), None)
            if not length_field or "BitOffset" not in length_field or "BitLength" not in length_field:
                print(f"{print_format} Missing referenced field for variable BINARY length")
                return [], [], [], False
            if length_field.get("_CursorRelative"):
                print(f"{print_format} Referenced length field follows variable data; runtime reference is unsupported")
                return [], [], [], False

            length_bit_offset = int(length_field["BitOffset"])
            length_bit_length = int(length_field["BitLength"])
            tree = f"""local length_field_present_{field["Id"]} = {length_bit_offset + length_bit_length} <= buffer:len() * 8
    local requested_bits_{field["Id"]} = 0
    if length_field_present_{field["Id"]} then
        requested_bits_{field["Id"]} = read_bits_le(buffer, {length_bit_offset}, {length_bit_length})
    end
    local start_bit_{field["Id"]} = {bit_offset_expr}
    local value_bytes_{field["Id"]}, actual_bits_{field["Id"]} = read_bitstring(buffer, start_bit_{field["Id"]}, requested_bits_{field["Id"]})
    local value_tvb_{field["Id"]} = value_bytes_{field["Id"]}:tvb("NMEA 2000 {lua_escape(field["Name"])}")
    local item_{field["Id"]} = subtree:add({field["Id"]}, value_tvb_{field["Id"]}())
    if not length_field_present_{field["Id"]} then
        item_{field["Id"]}:append_text(" (truncated length field)")
    elseif actual_bits_{field["Id"]} < requested_bits_{field["Id"]} then
        item_{field["Id"]}:append_text(" (truncated: " .. actual_bits_{field["Id"]} .. " of " .. requested_bits_{field["Id"]} .. " bits)")
    end
    cursor_bit = start_bit_{field["Id"]} + actual_bits_{field["Id"]}
    str_offset = math.floor(cursor_bit / 8)"""
            return [proto], [tree], [field["Id"]], True

        if bit_length is None:
            print(f"{print_format} Missing BitLength")
            return [], [], [], False

        bit_length = int(bit_length)
        tree = f"""local value_bytes_{field["Id"]}, actual_bits_{field["Id"]} = read_bitstring(buffer, {bit_offset_expr}, {bit_length})
    local value_tvb_{field["Id"]} = value_bytes_{field["Id"]}:tvb("NMEA 2000 {lua_escape(field["Name"])}")
    local item_{field["Id"]} = subtree:add({field["Id"]}, value_tvb_{field["Id"]}())
    if actual_bits_{field["Id"]} < {bit_length} then
        item_{field["Id"]}:append_text(" (truncated: " .. actual_bits_{field["Id"]} .. " of {bit_length} bits)")
    end"""

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

    ######### String FIX
    elif field["FieldType"] == "STRING_FIX":
        if "BitOffset" not in field or "BitLength" not in field:
            print(f"{print_format} Missing BitOffset or BitLength")
            return [], [], [], False

        assert "BitStart" not in field or int(field["BitStart"]) == 0
        assert int(field["BitOffset"]) % 8 == 0
        assert int(field["BitLength"]) % 8 == 0

        proto = f"""local {field["Id"]} = ProtoField.string("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

        byte_offset = 0 if field.get("_CursorRelative") else int(field["BitOffset"]) // 8
        tree = f"""subtree:add({field["Id"]}, buffer(str_offset + {byte_offset}, {int(field["BitLength"]) // 8}))"""

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, False

    ######### Decimal BCD
    elif field["FieldType"] == "DECIMAL":
        if "BitOffset" not in field or "BitLength" not in field:
            print(f"{print_format} Missing BitOffset or BitLength")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = int(field["BitLength"])

        if bit_length % 8 != 0:
            print(f"{print_format} BitLength not divisible by 8")
            return [], [], [], False

        byte_offset = 0 if field.get("_CursorRelative") else bit_offset // 8
        byte_len = bit_length // 8

        proto = f"""local {field["Id"]} = ProtoField.string("{proto_prefix}.{field["Id"]}", "{field["Name"]}")"""

        tree = f"""local raw_{field["Id"]} = buffer(str_offset + {byte_offset}, {byte_len})
    local digits_{field["Id"]} = {{}}
    for i=0,{byte_len - 1} do
        local byte_{field["Id"]} = raw_{field["Id"]}(i,1):uint()
        local hi_{field["Id"]} = math.floor(byte_{field["Id"]} / 16)
        local lo_{field["Id"]} = byte_{field["Id"]} % 16
        digits_{field["Id"]}[#digits_{field["Id"]} + 1] = tostring(hi_{field["Id"]})
        digits_{field["Id"]}[#digits_{field["Id"]} + 1] = tostring(lo_{field["Id"]})
    end
    local decimal_{field["Id"]} = table.concat(digits_{field["Id"]})
    subtree:add({field["Id"]}, raw_{field["Id"]}):append_text(" (" .. decimal_{field["Id"]} .. ")")"""

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, False

    ######### String LAU
    elif field["FieldType"] in ["STRING_LAU", "STRING_LZ"]:
        if "BitOffset" not in field:
            field["BitOffset"] = 0 # Hack: we rely on str_offset

        assert "BitStart" not in field or int(field["BitStart"]) == 0
        assert int(field["BitOffset"]) % 8 == 0

        proto = f"""local {field["Id"]} = ProtoField.string("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}", base.UNICODE)"""
        byte_offset = 0 if field.get("_CursorRelative") else int(field["BitOffset"]) // 8

        if field["FieldType"] == "STRING_LAU":
            tree = f"""local start_{field["Id"]} = str_offset + {byte_offset}
    local declared_length_{field["Id"]} = 0
    local control_{field["Id"]} = nil
    if start_{field["Id"]} < buffer:len() then
        declared_length_{field["Id"]} = buffer(start_{field["Id"]}, 1):uint()
    end
    if start_{field["Id"]} + 1 < buffer:len() then
        control_{field["Id"]} = buffer(start_{field["Id"]} + 1, 1):uint()
    end
    local actual_length_{field["Id"]} = 0
    local value_{field["Id"]} = ""
    local item_{field["Id"]}
    if control_{field["Id"]} ~= nil and declared_length_{field["Id"]} >= 2 then
        local expected_length_{field["Id"]} = declared_length_{field["Id"]} - 2
        local payload_start_{field["Id"]} = start_{field["Id"]} + 2
        local available_{field["Id"]} = math.max(buffer:len() - payload_start_{field["Id"]}, 0)
        actual_length_{field["Id"]} = math.min(expected_length_{field["Id"]}, available_{field["Id"]})
        local raw_{field["Id"]} = ""
        if actual_length_{field["Id"]} > 0 then
            raw_{field["Id"]} = buffer(payload_start_{field["Id"]}, actual_length_{field["Id"]}):raw()
        end
        if control_{field["Id"]} == 0 then
            value_{field["Id"]} = utf16le_to_utf8(raw_{field["Id"]})
        elseif control_{field["Id"]} == 1 then
            raw_{field["Id"]} = trim_nmea_string(raw_{field["Id"]})
            value_{field["Id"]} = decode_nmea_text(raw_{field["Id"]})
        elseif control_{field["Id"]} ~= 255 then
            value_{field["Id"]} = raw_{field["Id"]}
        end
        value_{field["Id"]} = trim_nmea_string(value_{field["Id"]})
        item_{field["Id"]} = subtree:add({field["Id"]}, buffer(payload_start_{field["Id"]}, actual_length_{field["Id"]}), value_{field["Id"]})
        if control_{field["Id"]} == 255 then
            item_{field["Id"]}:append_text(" (unset)")
        elseif control_{field["Id"]} > 1 then
            item_{field["Id"]}:append_text(" (unknown string encoding " .. control_{field["Id"]} .. ")")
        end
        if actual_length_{field["Id"]} < expected_length_{field["Id"]} then
            item_{field["Id"]}:append_text(" (truncated)")
        end
        str_offset = payload_start_{field["Id"]} + actual_length_{field["Id"]}
    else
        item_{field["Id"]} = subtree:add({field["Id"]}, value_{field["Id"]})
        if start_{field["Id"]} >= buffer:len() then
            item_{field["Id"]}:append_text(" (truncated length byte)")
        elseif control_{field["Id"]} == nil then
            item_{field["Id"]}:append_text(" (truncated string header)")
        else
            item_{field["Id"]}:append_text(" (invalid string length)")
        end
        str_offset = buffer:len()
    end"""

        elif field["FieldType"] == "STRING_LZ":
            tree = f"""local start_{field["Id"]} = str_offset + {byte_offset}
    local declared_length_{field["Id"]} = 0
    if start_{field["Id"]} < buffer:len() then
        declared_length_{field["Id"]} = buffer(start_{field["Id"]}, 1):uint()
    end
    local payload_start_{field["Id"]} = start_{field["Id"]} + 1
    local available_{field["Id"]} = math.max(buffer:len() - payload_start_{field["Id"]}, 0)
    local actual_length_{field["Id"]} = math.min(declared_length_{field["Id"]}, math.max(available_{field["Id"]} - 1, 0))
    local value_{field["Id"]} = ""
    if actual_length_{field["Id"]} > 0 then
        value_{field["Id"]} = buffer(payload_start_{field["Id"]}, actual_length_{field["Id"]}):raw()
    end
    value_{field["Id"]} = trim_nmea_string(value_{field["Id"]})
    value_{field["Id"]} = {"rds_g0_to_utf8(value_" + field["Id"] + ")" if field.get("Encoding") == "RDS_G0" else "decode_nmea_text(value_" + field["Id"] + ")"}
    value_{field["Id"]} = trim_nmea_string(value_{field["Id"]})
    local item_{field["Id"]}
    if start_{field["Id"]} >= buffer:len() then
        item_{field["Id"]} = subtree:add({field["Id"]}, value_{field["Id"]})
        item_{field["Id"]}:append_text(" (truncated length byte)")
        str_offset = buffer:len()
    else
        item_{field["Id"]} = subtree:add({field["Id"]}, buffer(payload_start_{field["Id"]}, actual_length_{field["Id"]}), value_{field["Id"]})
        if available_{field["Id"]} < declared_length_{field["Id"]} + 1 then
            item_{field["Id"]}:append_text(" (truncated string)")
            str_offset = buffer:len()
        else
            str_offset = payload_start_{field["Id"]} + declared_length_{field["Id"]} + 1
        end
    end"""

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

    ######### Unknown
    elif field["FieldType"] in ["SPARE", "RESERVED"]:
        if "BitOffset" not in field or "BitLength" not in field:
            print(f"{print_format} Missing BitOffset or BitLength")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = int(field["BitLength"])
        bit_start = int(field.get("BitStart", 0))

        if bit_length > 32:
            proto = f"""local {field["Id"]} = ProtoField.bytes("{proto_prefix}.{field["Id"]}", "{field["Name"]}")"""
            bit_offset_expr = "cursor_bit" if field.get("_CursorRelative") else str(bit_offset)
            tree = f"""local reserved_bytes_{field["Id"]}, actual_bits_{field["Id"]} = read_bitstring(buffer, {bit_offset_expr}, {bit_length})
    local reserved_tvb_{field["Id"]} = reserved_bytes_{field["Id"]}:tvb("NMEA 2000 {lua_escape(field["Name"])}")
    local item_{field["Id"]} = subtree:add({field["Id"]}, reserved_tvb_{field["Id"]}())
    if actual_bits_{field["Id"]} < {bit_length} then
        item_{field["Id"]}:append_text(" (truncated: " .. actual_bits_{field["Id"]} .. " of {bit_length} bits)")
    end"""
            return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

        if not field.get("_CursorRelative") and bit_length <= 8 and bit_offset % 8 == 0 and (bit_offset - bit_start) % 8 == 0:
            proto = f"""local {field["Id"]} = ProtoField.uint8("{proto_prefix}.{field["Id"]}", "{field["Name"]}")"""
            tree = f"""subtree:add({field["Id"]}, buffer(str_offset + {bit_offset // 8}, 1))"""
            return [proto], [tree], [field["Id"]], False

        proto = f"""local {field["Id"]} = ProtoField.uint32("{proto_prefix}.{field["Id"]}", "{field["Name"]}")"""
        tree = f"""local v_{field["Id"]}, rng_{field["Id"]} = read_bits_le(buffer, {bit_offset}, {bit_length})
    subtree:add({field["Id"]}, rng_{field["Id"]}, v_{field["Id"]})"""

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

    else: # Unknown
        print(f"{print_format} Unsupported field type")
        return [], [], [], False

# Download NMEA2000 definition
if os.path.isfile(json_path):
    print(f"Using {json_path} ...")
    with open(json_path, "r") as f:
        data = json.load(f)
else:
    print("Downloading upstream canboat NMEA2000 definition ...")
    url = "https://raw.githubusercontent.com/canboat/canboat/refs/heads/master/docs/canboat.json"
    response = requests.get(url)
    data = json.loads(response.content)

LOOKUP_BIT_ENUMS = {
    entry["Name"]: entry
    for entry in data.get("LookupBitEnumerations", [])
    if "Name" in entry
}
LOOKUP_ENUMS = {
    entry["Name"]: entry
    for entry in data.get("LookupEnumerations", [])
    if "Name" in entry
}
LOOKUP_INDIRECT_ENUMS = {
    entry["Name"]: entry
    for entry in data.get("LookupIndirectEnumerations", [])
    if "Name" in entry
}
LOOKUP_FIELD_TYPE_ENUMS = {
    entry["Name"]: entry
    for entry in data.get("LookupFieldTypeEnumerations", [])
    if "Name" in entry
}

def write_bit_helper(f, include_rds_g0=False):
    f.write("""
local function read_bits_le(buf, bit_offset, bit_length)
    local byte_offset = math.floor(bit_offset / 8)
    local bit_in_byte = bit_offset % 8
    local needed_bits = bit_in_byte + bit_length
    local byte_len = math.ceil(needed_bits / 8)
    local raw
    if byte_len <= 4 then
        raw = buf(byte_offset, byte_len):le_uint()
    else
        raw = buf(byte_offset, byte_len):le_uint64():tonumber()
    end
    return math.floor(raw / 2^bit_in_byte) % 2^bit_length, buf(byte_offset, byte_len)
end

local function read_bitstring(buf, bit_offset, bit_length)
    local available_bits = math.max(buf:len() * 8 - bit_offset, 0)
    local actual_bits = math.min(bit_length, available_bits)
    local result = {}
    for output_bit = 0, actual_bits - 1, 8 do
        local bits_this_byte = math.min(8, actual_bits - output_bit)
        local source_bit = bit_offset + output_bit
        local byte_offset = math.floor(source_bit / 8)
        local bit_in_byte = source_bit % 8
        local value = math.floor(buf(byte_offset, 1):uint() / 2^bit_in_byte)
        if bit_in_byte > 0 and byte_offset + 1 < buf:len() then
            value = value + buf(byte_offset + 1, 1):uint() * 2^(8 - bit_in_byte)
        end
        value = math.floor(value) % 2^bits_this_byte
        result[#result + 1] = string.format("%02x", value)
    end
    return ByteArray.new(table.concat(result)), actual_bits
end

local function utf8_encode_codepoint(codepoint)
    if codepoint < 0x80 then
        return string.char(codepoint)
    elseif codepoint < 0x800 then
        return string.char(0xc0 + math.floor(codepoint / 64), 0x80 + codepoint % 64)
    elseif codepoint < 0x10000 then
        return string.char(0xe0 + math.floor(codepoint / 4096), 0x80 + math.floor(codepoint / 64) % 64, 0x80 + codepoint % 64)
    end
    return string.char(0xf0 + math.floor(codepoint / 262144), 0x80 + math.floor(codepoint / 4096) % 64, 0x80 + math.floor(codepoint / 64) % 64, 0x80 + codepoint % 64)
end

local function utf16le_to_utf8(raw)
    local output = {}
    local index = 1
    local function add_codepoint(codepoint)
        output[#output + 1] = utf8_encode_codepoint(codepoint)
    end
    while index + 1 <= #raw do
        local first = raw:byte(index) + raw:byte(index + 1) * 256
        index = index + 2
        if first >= 0xd800 and first <= 0xdbff and index + 1 <= #raw then
            local second = raw:byte(index) + raw:byte(index + 1) * 256
            if second >= 0xdc00 and second <= 0xdfff then
                add_codepoint(0x10000 + (first - 0xd800) * 1024 + second - 0xdc00)
                index = index + 2
            else
                add_codepoint(0xfffd)
            end
        elseif first >= 0xd800 and first <= 0xdfff then
            add_codepoint(0xfffd)
        else
            add_codepoint(first)
        end
    end
    if index <= #raw then add_codepoint(0xfffd) end
    return table.concat(output)
end

local function is_valid_utf8(raw)
    local index = 1
    while index <= #raw do
        local first = raw:byte(index)
        if first <= 0x7f then
            index = index + 1
        elseif first >= 0xc2 and first <= 0xdf then
            local second = raw:byte(index + 1)
            if not second or second < 0x80 or second > 0xbf then return false end
            index = index + 2
        elseif first == 0xe0 then
            local second, third = raw:byte(index + 1, index + 2)
            if not second or second < 0xa0 or second > 0xbf or not third or third < 0x80 or third > 0xbf then return false end
            index = index + 3
        elseif (first >= 0xe1 and first <= 0xec) or (first >= 0xee and first <= 0xef) then
            local second, third = raw:byte(index + 1, index + 2)
            if not second or second < 0x80 or second > 0xbf or not third or third < 0x80 or third > 0xbf then return false end
            index = index + 3
        elseif first == 0xed then
            local second, third = raw:byte(index + 1, index + 2)
            if not second or second < 0x80 or second > 0x9f or not third or third < 0x80 or third > 0xbf then return false end
            index = index + 3
        elseif first == 0xf0 then
            local second, third, fourth = raw:byte(index + 1, index + 3)
            if not second or second < 0x90 or second > 0xbf or not third or third < 0x80 or third > 0xbf or not fourth or fourth < 0x80 or fourth > 0xbf then return false end
            index = index + 4
        elseif first >= 0xf1 and first <= 0xf3 then
            local second, third, fourth = raw:byte(index + 1, index + 3)
            if not second or second < 0x80 or second > 0xbf or not third or third < 0x80 or third > 0xbf or not fourth or fourth < 0x80 or fourth > 0xbf then return false end
            index = index + 4
        elseif first == 0xf4 then
            local second, third, fourth = raw:byte(index + 1, index + 3)
            if not second or second < 0x80 or second > 0x8f or not third or third < 0x80 or third > 0xbf or not fourth or fourth < 0x80 or fourth > 0xbf then return false end
            index = index + 4
        else
            return false
        end
    end
    return true
end

local function latin1_to_utf8(raw)
    local output = {}
    for index = 1, #raw do output[#output + 1] = utf8_encode_codepoint(raw:byte(index)) end
    return table.concat(output)
end

local function decode_nmea_text(raw)
    if is_valid_utf8(raw) then return raw end
    return latin1_to_utf8(raw)
end

local function trim_nmea_string(value)
    local nul = value:find("%z")
    if nul then value = value:sub(1, nul - 1) end
    while #value > 0 do
        local last = value:byte(#value)
        if last == 0xff or last == 0 or last == 64 or last == 9 or last == 10 or last == 13 or last == 32 then
            value = value:sub(1, #value - 1)
        else
            break
        end
    end
    return value
end
""")
    if include_rds_g0:
        entries = ", ".join(
            f"[{byte}] = {codepoint}"
            for byte, codepoint in enumerate(RDS_G0_UNICODE, start=0x20)
        )
        f.write("""
local rds_g0_to_unicode = {@RDS_G0_ENTRIES@}
local function rds_g0_to_utf8(raw)
    local output = {}
    for index = 1, #raw do
        local byte = raw:byte(index)
        local codepoint = rds_g0_to_unicode[byte] or byte
        output[#output + 1] = utf8_encode_codepoint(codepoint)
    end
    return table.concat(output)
end
""".replace("@RDS_G0_ENTRIES@", entries))

def generate_pgn_file(pgn, module_suffix=None):
    pgn_id = pgn["PGN"]
    lua_name = pgn.get("_LuaName", f"NMEA_2000_{pgn_id}")
    proto_name = pgn.get("_ProtoName", f"nmea-2000-{pgn_id}")
    proto_description = pgn["Description"]
    if module_suffix:
        proto_description += f" [{module_suffix}]"
    module_file = f"pgn_{pgn_id}{'_' + module_suffix if module_suffix else ''}.lua"

    if pgn_id == 126208 and any(
        field.get("FieldType") in ("FIELD_INDEX", "VARIABLE")
        for field in pgn.get("Fields", [])
    ):
        return generate_pgn126208_file(pgn, module_suffix)

    fieldnames = []
    proto_fields = []
    tree_nodes = []
    need_bit_helper = False
    used_field_ids = set()

    variable_tail = False
    cursor_relative_fields = set()
    for field in pgn["Fields"]:
        base_id = lua_identifier(field["Id"])
        field_id = base_id
        suffix = 2
        while field_id in used_field_ids:
            field_id = f"{base_id}_{suffix}"
            suffix += 1
        field["Id"] = field_id
        used_field_ids.add(field_id)

        # Canboat omits offsets for fields whose positions follow a variable
        # length field. Treat that tail as a sequential cursor layout. The
        # static prefix continues to use the ordinary BitOffset path.
        if variable_tail and "BitOffset" not in field:
            field["BitOffset"] = 0
            field["_CursorRelative"] = True
            cursor_relative_fields.add(field_id)
        elif variable_tail and "BitOffset" in field:
            definition_name = pgn.get("Id", f"PGN_{pgn_id}")
            field_type = field.get("FieldType", "UNKNOWN")
            print(
                f"{pgn_id:<6} {definition_name:<59} {field_id:<31} "
                f"{field_type:<20} Explicit BitOffset after variable-length field; cursor shift cannot be inferred"
            )

        proto, tree, name, helper = parse_field(field, pgn)
        if field_id in cursor_relative_fields:
            tree = [
                node.replace("read_bits_le(buffer, 0,", "read_bits_le(buffer, cursor_bit,")
                    .replace("buffer(str_offset + 0,", "buffer(math.floor(cursor_bit / 8),")
                for node in tree
            ]
            tree_nodes.append("str_offset = math.floor(cursor_bit / 8)")
            if field.get("BitLength") is not None:
                tree_nodes.append(
                    f"if cursor_bit + {int(field['BitLength'])} > buffer:len() * 8 then return true, pgn_dissector.description end"
                )
        proto_fields += proto
        tree_nodes += tree
        fieldnames += name
        need_bit_helper = need_bit_helper or helper

        if field_id in cursor_relative_fields:
            field_type = field.get("FieldType")
            if field_type in ("STRING_LAU", "STRING_LZ"):
                tree_nodes.append("cursor_bit = str_offset * 8")
            elif field.get("BitLengthVariable") and field_type != "BINARY":
                tree_nodes.append("cursor_bit = str_offset * 8")
            elif field.get("BitLength") is not None:
                tree_nodes.extend([
                    f"cursor_bit = cursor_bit + {int(field['BitLength'])}",
                    "str_offset = math.floor(cursor_bit / 8)",
                ])

        is_variable_length = (
            field.get("FieldType") in ("STRING_LAU", "STRING_LZ", "DYNAMIC_FIELD_VALUE")
            or field.get("BitLengthVariable")
        )
        if is_variable_length:
            if field.get("FieldType") == "DYNAMIC_FIELD_VALUE":
                tree_nodes.extend([
                    f"str_offset = start_{field_id} + byte_len_{field_id}",
                    "cursor_bit = str_offset * 8",
                ])
            elif field.get("FieldType") == "BINARY" and field.get("BitLengthVariable"):
                # The binary tree computes an exact bit cursor from its
                # announced length, including a partial final byte.
                pass
            else:
                tree_nodes.append("cursor_bit = str_offset * 8")
            variable_tail = True

    if pgn_id == 60928:
        proto_prefix = pgn.get("_ProtoPrefix", f"nmea-2000-{pgn_id}")
        iso_name_proto = f'local isoName = ProtoField.uint64("{proto_prefix}.isoName", "isoName", base.HEX)'
        iso_name_tree = """local isoName_range = buffer(str_offset, 8)
    subtree:add(isoName, isoName_range, isoName_range:le_uint64())"""
        proto_fields.insert(0, iso_name_proto)
        tree_nodes.insert(0, iso_name_tree)
        fieldnames.insert(0, "isoName")

    # Write pgn_***.lua files
    with open(os.path.join(script_dir, module_file), "w") as f:

        f.write(f"""-- prevent wireshark loading this file as plugin
if not _G['maritimedissector'] then return end

-- WARNING: This file is generated automatically by ./pgn.py --

local proto = Proto("{proto_name}", "{lua_escape(proto_description)} ({pgn_id})")
local pgn_dissector = {{}}
pgn_dissector.description = "{lua_escape(pgn["Description"])}"
""")

        for field in proto_fields:
            f.write(f"""{field}\n""")

        match_fields = get_match_fields(pgn)
        if need_bit_helper or match_fields:
            write_bit_helper(f, any(field.get("Encoding") == "RDS_G0" for field in pgn.get("Fields", [])))

        f.write(f"""\nproto.fields = {{{",".join(fieldnames)}}}

function pgn_dissector.matches(buffer)
""")
        if match_fields:
            for match in match_fields:
                byte_offset = match["bit_offset"] // 8
                byte_len = (match["bit_offset"] % 8 + match["bit_length"] + 7) // 8
                match_condition = " and ".join(f"""v_{match["id"]} ~= {value}""" for value in match["matches"])
                f.write(f"""    if buffer:len() < {byte_offset + byte_len} then return false end
    local v_{match["id"]} = read_bits_le(buffer, {match["bit_offset"]}, {match["bit_length"]})
    if {match_condition} then return false end
""")
            f.write("""    return true
end
""")
        else:
            f.write("""    return true
end
""")

        f.write(f"""
function pgn_dissector.describe(buffer)
    if pgn_dissector.matches(buffer) then
        return pgn_dissector.description
    end

    return nil
end

function pgn_dissector.dissector(buffer, pinfo, tree)
    local subtree_title = "PGN {pgn_id} ({lua_escape(pgn["Description"])})"
    local subtree = tree:add(proto, buffer(), subtree_title)
    local str_offset = 0
    local cursor_bit = 0\n\n""")

        for node in tree_nodes:
            f.write(f"""    {node}\n""")

        f.write(f"""    return true, pgn_dissector.description
end

return pgn_dissector
""")
    return module_file[:-4], lua_name, match_fields

def generate_pgn126208_file(pgn, module_suffix=None):
    """Generate the cursor-based Group Function variants from Canboat metadata."""
    pgn_id = pgn["PGN"]
    lua_name = pgn.get("_LuaName", f"NMEA_2000_{pgn_id}")
    proto_name = pgn.get("_ProtoName", f"nmea-2000-{pgn_id}")
    proto_prefix = pgn.get("_ProtoPrefix", f"nmea-2000-{pgn_id}")
    module_file = f"pgn_{pgn_id}{'_' + module_suffix if module_suffix else ''}.lua"
    layout_pgn = copy.deepcopy(pgn)
    fields = sorted(layout_pgn.get("Fields", []), key=lambda field: int(field.get("Order", 0)))
    repeat_start = int(pgn.get("RepeatingFieldSet1StartField", 0) or 0)
    header_fields = [field for field in fields if repeat_start and int(field.get("Order", 0)) < repeat_start]

    # Canboat omits offsets after the standardized PGN and manufacturer fields.
    # Those header fields are consecutive; only the records after them are cursor based.
    header_end_bit = 0
    for field in header_fields:
        bit_length = int(field.get("BitLength", 0) or 0)
        if "BitOffset" not in field:
            field["BitOffset"] = header_end_bit
        bit_offset = int(field["BitOffset"])
        header_end_bit = max(header_end_bit, bit_offset + bit_length)

    proto_fields = []
    tree_nodes = []
    fieldnames = []
    used_field_ids = set()
    need_bit_helper = True

    for field in header_fields:
        base_id = lua_identifier(field["Id"])
        field_id = base_id
        suffix = 2
        while field_id in used_field_ids:
            field_id = f"{base_id}_{suffix}"
            suffix += 1
        field["Id"] = field_id
        used_field_ids.add(field_id)
        proto, tree, name, helper = parse_field(field, layout_pgn)
        proto_fields.extend(proto)
        tree_nodes.extend(tree)
        fieldnames.extend(name)
        need_bit_helper = need_bit_helper or helper

    # Repeating indexes and values are emitted as repeatable fields. Their
    # target-specific meaning is appended after the entire selector set is read.
    repeated_ids = {}
    repeated_lookups = {}
    for field in fields:
        if int(field.get("Order", 0)) < repeat_start:
            continue
        field_type = field.get("FieldType")
        field_id = lua_identifier(field.get("Id", "field"))
        if field_type == "FIELD_INDEX" or field_id == "parameter":
            proto_type = "ProtoField.uint8"
            display_name = field.get("Name", "Parameter field index")
        elif field_type == "VARIABLE":
            proto_type = "ProtoField.bytes"
            display_name = field.get("Name", "Parameter value")
        elif field.get("FieldType") == "LOOKUP" and int(field.get("BitLength", 0) or 0) < 8:
            proto_type = "ProtoField.uint8"
            display_name = field.get("Name", "Parameter")
        else:
            continue
        if field_id in repeated_ids:
            continue
        repeated_ids[field_id] = proto_type
        if proto_type == "ProtoField.uint8":
            proto_fields.append(
                f'local {field_id} = {proto_type}("{proto_prefix}.{field_id}", "{lua_escape(display_name)}")'
            )
        else:
            proto_fields.append(
                f'local {field_id} = {proto_type}("{proto_prefix}.{field_id}", "{lua_escape(display_name)}")'
            )
        fieldnames.append(field_id)
        lookup_name = field.get("LookupEnumeration")
        lookup_entries = get_lookup_entries(lookup_name) if lookup_name else []
        if lookup_entries:
            lookup_table = f"{field_id}_lookup"
            entries = ", ".join(f'[{value}] = "{label}"' for value, label in lookup_entries)
            proto_fields.append(f"local {lookup_table} = {{{entries}}}")
            repeated_lookups[field_id] = lookup_table

    pgn_field = next((field for field in header_fields if field.get("Id") == "pgn"), None)
    count_fields = {
        field.get("Id"): field
        for field in header_fields
        if field.get("Id") in ("numberOfSelectionPairs", "numberOfParameters")
    }
    selector_fields = []
    for field in header_fields:
        field_id = field.get("Id")
        if field_id not in ("manufacturerCode", "industryCode"):
            continue
        selector_index = 1 if field_id == "manufacturerCode" else 3
        selector_fields.append(
            f"selectors[{selector_index}] = read_bits_le(buffer, {int(field['BitOffset'])}, {int(field['BitLength'])})"
        )

    match_fields = get_match_fields(pgn)
    description = lua_escape(pgn["Description"])
    if module_suffix:
        description += f" [{lua_escape(module_suffix)}]"

    lines = [
        "-- prevent wireshark loading this file as plugin",
        "if not _G['maritimedissector'] then return end",
        "",
        "-- WARNING: This file is generated automatically by ./pgn.py --",
        "",
        f'local proto = Proto("{proto_name}", "{description} ({pgn_id})")',
        "local pgn_dissector = {}",
        f'pgn_dissector.description = "{description}"',
        'local target_metadata = require "maritime-modules.proto.pgn.pgn_126208_targets"',
        "local target_definitions = target_metadata.definitions",
    ]
    lines.extend(proto_fields)
    lines.append(f"proto.fields = {{{', '.join(fieldnames)}}}")
    lines.extend([
        "",
        "local function read_bits_le(buf, bit_offset, bit_length)",
        "    local byte_offset = math.floor(bit_offset / 8)",
        "    local bit_in_byte = bit_offset % 8",
        "    local byte_length = math.ceil((bit_in_byte + bit_length) / 8)",
        "    local range = buf(byte_offset, byte_length)",
        "    local raw = byte_length <= 4 and range:le_uint() or range:le_uint64():tonumber()",
        "    return math.floor(raw / 2^bit_in_byte) % 2^bit_length, range",
        "end",
        "",
        "local function target_field(definition, index)",
        "    if not definition or index < 1 then return nil end",
        "    if definition.fields[index] then return definition.fields[index] end",
        "    if definition.repeat_sets ~= 1 or not definition.repeat_start or not definition.repeat_size then return nil end",
        "    local max_order = 0",
        "    for order in pairs(definition.fields) do if order > max_order then max_order = order end end",
        "    if definition.repeat_start + definition.repeat_size - 1 ~= max_order or index < definition.repeat_start then return nil end",
        "    local mapped = definition.repeat_start + ((index - definition.repeat_start) % definition.repeat_size)",
        "    return definition.fields[mapped]",
        "end",
        "",
        "local function target_candidates(target_pgn, selectors)",
        "    local all = target_definitions[target_pgn] or {}",
        "    local candidates = {}",
        "    local fallbacks = {}",
        "    for _, definition in ipairs(all) do",
        "        local matches = true",
        "        for order, field in pairs(definition.fields) do",
        "            if field.match ~= nil and selectors[order] ~= nil and selectors[order] ~= field.match then matches = false; break end",
        "        end",
        "        if matches then",
        "            if definition.fallback then table.insert(fallbacks, definition)",
        "            else table.insert(candidates, definition)",
        "            end",
        "        end",
        "    end",
        "    if #candidates > 0 then return candidates end",
        "    return fallbacks",
        "end",
        "",
        "local function selected_target_definition(target_pgn, selectors)",
        "    local candidates = target_candidates(target_pgn, selectors)",
        "    if #candidates ~= 1 then return nil end",
        "    local definition = candidates[1]",
        "    if definition.fallback then return definition end",
        "    for order, field in pairs(definition.fields) do",
        "        if field.match ~= nil and selectors[order] == nil then return nil end",
        "    end",
        "    return definition",
        "end",
        "",
        "local function has_packed_industry_selector(target_pgn)",
        "    for _, definition in ipairs(target_definitions[target_pgn] or {}) do",
        "        if definition.fields[3] and definition.fields[3].id == \"industryCode\" then return true end",
        "    end",
        "    return false",
        "end",
        "",
        "local function candidate_fields(target_pgn, index, selectors)",
        "    local candidates = target_candidates(target_pgn, selectors)",
        "    local fields = {}",
        "    if #candidates == 0 then return fields end",
        "    for _, definition in ipairs(candidates) do",
        "        local field = target_field(definition, index)",
        "        if not field then return {} end",
        "        table.insert(fields, field)",
        "    end",
        "    return fields",
        "end",
        "",
        "local function encoded_value_length(fields, buffer, cursor)",
        "    if #fields == 0 then return nil end",
        "    local length = nil",
        "    for _, field in ipairs(fields) do",
        "        local current = nil",
        "        if field.variable and field.type == \"STRING_LAU\" and cursor < buffer:len() then",
        "            current = math.max(buffer(cursor, 1):uint(), 2)",
        "        elseif field.variable and field.type == \"STRING_LZ\" and cursor < buffer:len() then",
        "            current = buffer(cursor, 1):uint() + 2",
        "        elseif field.variable then",
        "            current = nil",
        "        elseif field.bits and field.bits > 0 then",
        "            current = math.ceil(field.bits / 8)",
        "        end",
        "        if not current or (length and length ~= current) then return nil end",
        "        length = current",
        "    end",
        "    return length",
        "end",
        "",
        "local function raw_numeric(range, bit_length)",
        "    if not bit_length or bit_length < 1 or bit_length > 64 then return nil end",
        "    local raw = range:len() <= 4 and range:le_uint() or range:le_uint64():tonumber()",
        "    return math.floor(raw % 2^bit_length)",
        "end",
        "",
        "local function raw_hex(range)",
        "    local bytes = {}",
        "    for index = 0, range:len() - 1 do bytes[#bytes + 1] = string.format(\"%02x\", range(index, 1):uint()) end",
        "    return table.concat(bytes)",
        "end",
        "",
        "local function decode_target_value(field, range)",
        "    if not field then return nil end",
        "    if field.type == \"FLOAT\" and range:len() >= 4 then return range(0, 4):le_float() end",
        "    if field.type == \"STRING_LAU\" and range:len() >= 2 then return range(2, range:len() - 2):string() end",
        "    if field.type == \"STRING_LZ\" and range:len() >= 2 then return range(1, range:len() - 2):string() end",
        "    if field.type == \"STRING_FIX\" then",
        "        return range:string()",
        "    end",
        "    if field.type == \"BINARY\" or field.type == \"DYNAMIC_FIELD_VALUE\" then return nil end",
        "    local value = raw_numeric(range, field.bits)",
        "    if value == nil then return nil end",
        "    if field.signed and field.bits < 64 and value >= 2^(field.bits - 1) then value = value - 2^field.bits end",
        "    if field.resolution and field.resolution ~= 1 then value = value * field.resolution end",
        "    return value",
        "end",
        "",
        "local function describe_target_value(field, range)",
        "    if not field then return \"raw value (target field unresolved)\" end",
        "    if field.bit_lookup_key and field.bits and field.bits > 53 then",
        "        local text = field.name .. \" = 0x\" .. raw_hex(range)",
        "        local bit_lookup = target_metadata.bit_lookups[field.bit_lookup_key]",
        "        local active = {}",
        "        if bit_lookup then",
        "            for bit, label in pairs(bit_lookup) do",
        "                local byte_index = math.floor(bit / 8)",
        "                if byte_index < range:len() and math.floor(range(byte_index, 1):uint() / 2^(bit % 8)) % 2 == 1 then table.insert(active, label) end",
        "            end",
        "        end",
        "        if #active > 0 then text = text .. \" (\" .. table.concat(active, \", \") .. \")\" end",
        "        return text",
        "    end",
        "    local value = decode_target_value(field, range)",
        "    if value == nil then return field.name .. \" (\" .. field.type .. \")\" end",
        "    local text = field.name .. \" = \" .. tostring(value)",
        "    local lookup_values = field.lookup_key and target_metadata.lookups[field.lookup_key]",
        "    local lookup = lookup_values and lookup_values[value]",
        "    if lookup then text = text .. \" (\" .. lookup .. \")\" end",
        "    local bit_lookup = field.bit_lookup_key and target_metadata.bit_lookups[field.bit_lookup_key]",
        "    if bit_lookup and field.bits then",
        "        local active = {}",
        "        for bit, label in pairs(bit_lookup) do if math.floor(value / 2^bit) % 2 == 1 then table.insert(active, label) end end",
        "        if #active > 0 then text = text .. \" (\" .. table.concat(active, \", \") .. \")\" end",
        "    end",
        "    return text",
        "end",
        "",
        "local function read_pair_records(buffer, subtree, cursor, count, target_pgn, selectors, index_proto, value_proto, records, update_selectors)",
        "    records = records or {}",
        "    for _ = 1, count do",
        "        if cursor + 1 > buffer:len() then return cursor, records, false end",
        "        local index_range = buffer(cursor, 1)",
        "        local index = index_range:uint()",
        "        local index_item = subtree:add(index_proto, index_range, index)",
        "        cursor = cursor + 1",
        "        local fields = candidate_fields(target_pgn, index, selectors)",
        "        local length = encoded_value_length(fields, buffer, cursor)",
        "        if not length then",
        "            local remaining = math.max(buffer:len() - cursor, 0)",
        "            local raw = buffer(cursor, remaining)",
        "            local item = subtree:add(value_proto, raw)",
        "            table.insert(records, {index = index, range = raw, value_item = item, index_item = index_item, unresolved = true})",
        "            return buffer:len(), records, false",
        "        end",
        "        local available = math.max(buffer:len() - cursor, 0)",
        "        local actual = math.min(length, available)",
        "        local value_range = buffer(cursor, actual)",
        "        local value_item = subtree:add(value_proto, value_range)",
        "        table.insert(records, {index = index, range = value_range, value_item = value_item, index_item = index_item, truncated = actual < length})",
        "        if actual < length then",
        "            return buffer:len(), records, false",
        "        end",
        "        if update_selectors and #fields > 0 and fields[1].bits then",
        "            local selector_value = raw_numeric(value_range, fields[1].bits)",
        "            if selector_value ~= nil then selectors[index] = selector_value end",
        "            if index == 1 and fields[1].id == \"manufacturerCode\" and value_range:len() >= 2 and has_packed_industry_selector(target_pgn) then",
        "                selectors[1] = raw_numeric(value_range, 11)",
        "                selectors[3] = read_bits_le(value_range, 13, 3)",
        "            end",
        "        end",
        "        cursor = cursor + length",
        "    end",
        "    return cursor, records, true",
        "end",
        "",
        "local function read_index_records(buffer, subtree, cursor, count, target_pgn, selectors, index_proto, records)",
        "    records = records or {}",
        "    for _ = 1, count do",
        "        if cursor + 1 > buffer:len() then return cursor, records, false end",
        "        local range = buffer(cursor, 1)",
        "        local index = range:uint()",
        "        local item = subtree:add(index_proto, range, index)",
        "        table.insert(records, {index = index, index_item = item})",
        "        cursor = cursor + 1",
        "    end",
        "    return cursor, records, true",
        "end",
        "",
    ])
    lines.extend([
        "",
        "function pgn_dissector.matches(buffer)",
    ])
    for match in match_fields:
        byte_offset = match["bit_offset"] // 8
        byte_len = (match["bit_offset"] % 8 + match["bit_length"] + 7) // 8
        condition = " and ".join(f"v ~= {value}" for value in match["matches"])
        lines.append(f"    if buffer:len() < {byte_offset + byte_len} then return false end")
        lines.append(f"    local v = read_bits_le(buffer, {match['bit_offset']}, {match['bit_length']})")
        lines.append(f"    if {condition} then return false end")
    lines.extend([
        "    return true",
        "end",
        "",
        "function pgn_dissector.describe(buffer)",
        "    if pgn_dissector.matches(buffer) then return pgn_dissector.description end",
        "    return nil",
        "end",
        "",
        "function pgn_dissector.dissector(buffer, pinfo, tree)",
        "    if buffer:len() < " + str((header_end_bit + 7) // 8) + " then return true, pgn_dissector.description end",
        f'    local subtree = tree:add(proto, buffer(), "PGN {pgn_id} ({description})")',
        "    local str_offset = 0",
    ])
    lines.extend(f"    {node}" for node in tree_nodes)
    lines.extend([
        "    local target_pgn = " + (
            f"read_bits_le(buffer, {int(pgn_field['BitOffset'])}, {int(pgn_field['BitLength'])})"
            if pgn_field else "nil"
        ),
        "    local selectors = {}",
    ])
    lines.extend(f"    {assignment}" for assignment in selector_fields)
    lines.append(f"    local cursor = {((header_end_bit + 7) // 8)}")
    lines.extend([
        "    local records = {}",
        "    local complete = true",
    ])
    function_code = int(fields[0].get("Match", -1)) if fields else -1
    if function_code in (0, 1):
        count_field = count_fields.get("numberOfParameters")
        count_expr = (
            f"read_bits_le(buffer, {int(count_field['BitOffset'])}, {int(count_field['BitLength'])})"
            if count_field else "0"
        )
        lines.append(f"    local count = {count_expr}")
        lines.append("    cursor, records, complete = read_pair_records(buffer, subtree, cursor, count, target_pgn, selectors, parameter, value, records, true)")
    elif function_code == 2:
        count_field = count_fields.get("numberOfParameters")
        count_expr = (
            f"read_bits_le(buffer, {int(count_field['BitOffset'])}, {int(count_field['BitLength'])})"
            if count_field else "0"
        )
        lines.extend([
            f"    local count = {count_expr}",
            "    for _ = 1, count do",
            "        if cursor * 8 + 4 > buffer:len() * 8 then break end",
            "        local raw, range = read_bits_le(buffer, cursor * 8, 4)",
            "        local parameter_item = subtree:add(parameter, range, raw)",
            "        cursor = cursor + 0.5",
            "    end",
        ])
        if "parameter" in repeated_lookups:
            lines.insert(-2, f"        local lookup_label = {repeated_lookups['parameter']}[raw]")
            lines.insert(-2, "        if lookup_label then parameter_item:append_text(\" (\" .. lookup_label .. \")\") end")
    elif function_code == 3:
        selections = count_fields.get("numberOfSelectionPairs")
        parameters = count_fields.get("numberOfParameters")
        selection_expr = f"read_bits_le(buffer, {int(selections['BitOffset'])}, {int(selections['BitLength'])})" if selections else "0"
        parameter_expr = f"read_bits_le(buffer, {int(parameters['BitOffset'])}, {int(parameters['BitLength'])})" if parameters else "0"
        lines.extend([
            f"    local selection_count = {selection_expr}",
            "    cursor, records, complete = read_pair_records(buffer, subtree, cursor, selection_count, target_pgn, selectors, selectionParameter, selectionValue, records, true)",
            f"    local parameter_count = {parameter_expr}",
            "    local index_records = {}",
            "    cursor, index_records, complete = read_index_records(buffer, subtree, cursor, parameter_count, target_pgn, selectors, parameter, index_records)",
            "    for _, record in ipairs(index_records) do table.insert(records, record) end",
        ])
    elif function_code in (4, 5, 6):
        selections = count_fields.get("numberOfSelectionPairs")
        parameters = count_fields.get("numberOfParameters")
        selection_expr = f"read_bits_le(buffer, {int(selections['BitOffset'])}, {int(selections['BitLength'])})" if selections else "0"
        parameter_expr = f"read_bits_le(buffer, {int(parameters['BitOffset'])}, {int(parameters['BitLength'])})" if parameters else "0"
        lines.extend([
            f"    local selection_count = {selection_expr}",
            "    cursor, records, complete = read_pair_records(buffer, subtree, cursor, selection_count, target_pgn, selectors, selectionParameter, selectionValue, records, true)",
            f"    local parameter_count = {parameter_expr}",
            "    cursor, records, complete = read_pair_records(buffer, subtree, cursor, parameter_count, target_pgn, selectors, parameter, value, records, false)",
        ])
    else:
        lines.append("    -- No dynamic record layout is defined for this Canboat variant.")
    lines.extend([
        "    local definition = selected_target_definition(target_pgn, selectors)",
        "    for _, record in ipairs(records) do",
        "        local field = definition and target_field(definition, record.index) or nil",
        "        if record.index_item and field then record.index_item:append_text(\" (\" .. field.name .. \" / \" .. field.type .. \")\") end",
        "        if record.value_item then",
        "            local text = record.truncated and \"truncated target value\" or describe_target_value(field, record.range)",
        "            if not definition then text = \"unresolved target definition: \" .. text end",
        "            record.value_item:append_text(\" (\" .. text .. \")\")",
        "        end",
        "    end",
        "    return true, pgn_dissector.description",
        "end",
        "",
        "return pgn_dissector",
    ])

    with open(os.path.join(script_dir, module_file), "w") as f:
        f.write("\n".join(lines) + "\n")
    return module_file[:-4], lua_name, match_fields

def generate_duplicate_dispatcher(pgn_id, variants, fallback_variant=None):
    lua_name = f"NMEA_2000_{pgn_id}"
    has_manufacturer_selector = any(
        any(match["id"] == "manufacturerCode" for match in match_fields)
        for _, _, match_fields in variants
    )
    manufacturer_entries = get_lookup_entries("MANUFACTURER_CODE") if has_manufacturer_selector else []
    with open(os.path.join(script_dir, f"pgn_{pgn_id}.lua"), "w") as f:
        f.write(f"""-- prevent wireshark loading this file as plugin
if not _G['maritimedissector'] then return end

-- WARNING: This file is generated automatically by ./pgn.py --

local variants = {{
""")
        for variant in variants:
            module_name, _, _ = variant
            f.write(f"""    require "maritime-modules.proto.pgn.{module_name}",
""")
        f.write("""}
""")
        if fallback_variant:
            f.write(f"""local fallback = require "maritime-modules.proto.pgn.{fallback_variant[0]}"
""")
        else:
            f.write("""local fallback = nil
""")
        if manufacturer_entries:
            f.write(f"""
local manufacturer_lookup = {{{", ".join(f"[{value}] = \"{name}\"" for value, name in manufacturer_entries)}}}

local function read_bits_le(buf, bit_offset, bit_length)
    local byte_offset = math.floor(bit_offset / 8)
    local bit_in_byte = bit_offset % 8
    local needed_bits = bit_in_byte + bit_length
    local byte_len = math.ceil(needed_bits / 8)
    local raw
    if byte_len <= 4 then
        raw = buf(byte_offset, byte_len):le_uint()
    else
        raw = buf(byte_offset, byte_len):le_uint64():tonumber()
    end
    return math.floor(raw / 2^bit_in_byte) % 2^bit_length, buf(byte_offset, byte_len)
end

local function describe_unknown_manufacturer(buffer)
    if buffer:len() < 2 then return nil end
    local manufacturer_code = read_bits_le(buffer, 0, 11)
    local manufacturer = manufacturer_lookup[manufacturer_code]
    if manufacturer ~= nil then
        return manufacturer .. ": Unknown"
    end

    return "Manufacturer " .. manufacturer_code .. ": Unknown"
end
""")
        else:
            f.write("""
local function describe_unknown_manufacturer(buffer)
    return nil
end
""")

        f.write(f"""
{lua_name} = {{}}

function {lua_name}.describe(buffer)
    for _, variant in ipairs(variants) do
        local description = variant.describe(buffer)
        if description ~= nil then
            return description
        end
    end

    if fallback ~= nil then
        return fallback.describe(buffer)
    end

    local unknown_manufacturer_description = describe_unknown_manufacturer(buffer)
    if unknown_manufacturer_description ~= nil then
        return unknown_manufacturer_description
    end

    return nil
end

function {lua_name}.dissector(buffer, pinfo, tree)
    for _, variant in ipairs(variants) do
        if variant.matches(buffer) then
            local ok, description = variant.dissector(buffer, pinfo, tree)
            return ok, description
        end
    end

    if fallback ~= nil and fallback.matches(buffer) then
        local ok, description = fallback.dissector(buffer, pinfo, tree)
        return ok, description
    end

    if describe_unknown_manufacturer(buffer) ~= nil then
        return false
    end

    return false
end

return {lua_name}
""")

def match_specificity(pgn):
    return len(match_constraints(pgn))


def match_constraints(pgn):
    constraints = {}
    for field in pgn.get("Fields", []):
        if "Match" not in field or "BitOffset" not in field or "BitLength" not in field:
            continue
        start = int(field["BitOffset"])
        bit_length = int(field["BitLength"])
        value = int(field["Match"])
        for bit_index in range(bit_length):
            constraints[start + bit_index] = (value >> bit_index) & 1
    return constraints


def match_rules_overlap(first, second):
    first_constraints = match_constraints(first)
    second_constraints = match_constraints(second)
    return all(
        bit not in second_constraints or second_constraints[bit] == value
        for bit, value in first_constraints.items()
    )


# Parse NMEA2000 definition
created = []
pgn_groups = defaultdict(list)
print(f"""PGN{"":<3} PGN_Id{"":<53} FieldId{"":<24} FieldType{"":<11} Error""")
for pgn in data["PGNs"]:
    pgn_groups[pgn["PGN"]].append(pgn)

# Remove old generated modules so a later run with a different Canboat
# version cannot leave unreferenced variant dissectors behind.
for generated_file in glob.glob(os.path.join(script_dir, "pgn_[0-9]*.lua")):
    os.remove(generated_file)

write_target_pgn_metadata()

for pgn_id, pgns in pgn_groups.items():
    created.append(pgn_id)
    if len(pgns) == 1:
        pgns[0]["_LuaName"] = f"NMEA_2000_{pgn_id}"
        pgns[0]["_ProtoName"] = f"nmea-2000-{pgn_id}"
        pgns[0]["_ProtoPrefix"] = f"nmea-2000-{pgn_id}"
        generate_pgn_file(pgns[0])
        continue

    variants = []
    fallback_variants = []
    used_suffixes = set()
    # Check the most discriminating definitions first. Canboat's explicit
    # Fallback definition is emitted separately and used only if none match.
    ordered_pgns = sorted(
        pgns,
        key=lambda pgn: (bool(pgn.get("Fallback")), -match_specificity(pgn)),
    )
    specific_pgns = [
        pgn for pgn in ordered_pgns
        if not pgn.get("Fallback") and match_specificity(pgn) > 0
    ]
    for index, first in enumerate(specific_pgns):
        for second in specific_pgns[index + 1:]:
            if (
                match_specificity(first) == match_specificity(second)
                and match_rules_overlap(first, second)
            ):
                print(
                    f"{pgn_id:<6} {first['Id']} / {second['Id']} "
                    "Overlapping Match selectors; Canboat order is retained"
                )
    for index, pgn in enumerate(ordered_pgns, start=1):
        suffix = file_suffix(pgn.get("Id", f"variant_{index}"))
        if suffix in used_suffixes:
            suffix = f"{suffix}_{index}"
        used_suffixes.add(suffix)
        lua_suffix = lua_identifier(suffix)
        pgn["_LuaName"] = f"NMEA_2000_{pgn_id}_{lua_suffix}"
        pgn["_ProtoName"] = f"nmea-2000-{pgn_id}-{suffix}"
        pgn["_ProtoPrefix"] = f"nmea-2000-{pgn_id}-{suffix}"
        generated_variant = generate_pgn_file(pgn, suffix)
        if pgn.get("Fallback"):
            fallback_variants.append(generated_variant)
        else:
            variants.append(generated_variant)

    if len(fallback_variants) > 1:
        print(f"{pgn_id:<6} Multiple Canboat fallback definitions; using {fallback_variants[0][0]}")
    fallback_variant = fallback_variants[0] if fallback_variants else None
    generate_duplicate_dispatcher(pgn_id, variants, fallback_variant)

with open(os.path.join(script_dir, "pgn.lua"), "w") as f:
    f.write(f"""-- prevent wireshark loading this file as plugin
if not _G['maritimedissector'] then return end

-- WARNING: This file is generated automatically by ./pgn.py --

local pgn_dissector = {{}}

""")

    # Deduplicate PGNs while preserving order (some PGNs have multiple definitions)
    unique_created = []
    seen = set()
    for c in created:
        if c not in seen:
            unique_created.append(c)
            seen.add(c)

    for c in unique_created:
        f.write(f"NMEA_2000_{c} = require \"maritime-modules.proto.pgn.pgn_{c}\"\n")

    f.write(f"""\nfunction pgn_dissector.describe(buffer, pgn)\n""")

    for idx, c in enumerate(unique_created):
        f.write(f"""    {"if" if idx == 0 else "elseif"} pgn == {c} then
        return NMEA_2000_{c}.describe(buffer)\n""")

    f.write(f"""    else
        return nil
    end
end

function pgn_dissector.dissector(buffer, pinfo, tree, pgn)\n""")

    for idx, c in enumerate(unique_created):
        f.write(f"""    {"if" if idx == 0 else "elseif"} pgn == {c} then
        local ok, description = NMEA_2000_{c}.dissector(buffer, pinfo, tree)
        if ok == false then return false end
        return true, description\n""")

    f.write(f"""    else
        return false
    end

    return true
end

return pgn_dissector""")
