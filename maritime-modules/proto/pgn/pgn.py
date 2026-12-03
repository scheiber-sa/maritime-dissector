#!/usr/bin/env python3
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
        value = entry.get("value", entry.get("Value"))
        name = entry.get("name", entry.get("Name"))
        if value is None or name is None:
            continue
        try:
            value = int(value)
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
                value = value_entry.get("Value")
                label = value_entry.get("Name")
                if value is None or label is None:
                    continue
                try:
                    lookup_values[int(value)] = label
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
            "value": value,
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
                f"    elseif bits_{field['Id']} and bits_{field['Id']} <= 32 and byte_len_{field['Id']} * 8 >= bits_{field['Id']} then",
                f"        raw_{field['Id']} = read_bits_le(payload_{field['Id']}, 0, bits_{field['Id']})",
                f"        if spec_{field['Id']}.signed and raw_{field['Id']} >= 2^(bits_{field['Id']} - 1) then raw_{field['Id']} = raw_{field['Id']} - 2^bits_{field['Id']} end",
                f"        raw_{field['Id']} = raw_{field['Id']} * (spec_{field['Id']}.resolution or 1)",
                f"    end",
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
                f"        if #active_bits_{field['Id']} > 0 then detail_{field['Id']} = detail_{field['Id']} .. \": \" .. table.concat(active_bits_{field['Id']}, \", \") end",
                f"    elseif raw_{field['Id']} ~= nil and spec_{field['Id']}.lookup and spec_{field['Id']}.lookup[raw_{field['Id']}] then",
                f"        detail_{field['Id']} = detail_{field['Id']} .. \": \" .. spec_{field['Id']}.lookup[raw_{field['Id']}]",
                f"    elseif raw_{field['Id']} ~= nil then",
                f"        detail_{field['Id']} = detail_{field['Id']} .. \": \" .. string.format(\"%.10g\", raw_{field['Id']})",
                f"        if spec_{field['Id']}.unit then detail_{field['Id']} = detail_{field['Id']} .. \" \" .. spec_{field['Id']}.unit end",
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
        if bit_offset % 8 != 0 or bit_length % 8 != 0:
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
            proto = f"""local {field["Id"]} = ProtoField.double("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

            if "Signed" not in field: # NOTE default unsigned for DATE/TIME/DURATION/PGN/ISO_NAME/MMSI
                field["Signed"] = False

            if field["Signed"]:
                value_reader = f'le_int{"64():tonumber" if field["BitLength"] == "64" else ""}'
            else:
                value_reader = f'le_uint{"64():tonumber" if field["BitLength"] == "64" else ""}'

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
        assert int(field["BitStart"]) % 8 == 0
        assert int(field["BitOffset"]) % 8 == 0
        assert int(field["BitLength"]) == 32
        assert field["Signed"] == True

        proto = f"""local {field["Id"]} = ProtoField.float("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

        tree = f"""subtree:add({field["Id"]}, buffer(str_offset + {int(field["BitOffset"]) // 8}, {int(field["BitLength"]) // 8}))"""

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

        if bit_length > 32:
            print(f"{print_format} bit length too long")
            return [], [], [], False

        assert "Resolution" not in field or field["Resolution"] == 1
        assert field.get("Signed", False) == False

        if bit_length <= 8:
            proto_type = "ProtoField.uint8"
        elif bit_length <= 16:
            proto_type = "ProtoField.uint16"
        else:
            proto_type = "ProtoField.uint32"

        proto = f"""local {field["Id"]} = {proto_type}("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

        tree_lines = [
            f"""local v_{field["Id"]}, rng_{field["Id"]} = read_bits_le(buffer, {bit_offset}, {bit_length})""",
            f"""    local {field["Id"]}_tree = subtree:add({field["Id"]}, rng_{field["Id"]}, v_{field["Id"]})"""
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
                    bit_label = entry.get("Name", f"Bit {bit_num}")
                    bit_label = bit_label.replace("\\", "\\\\").replace("\"", "\\\"")
                    bit_var = f"""{field["Id"]}_bit_{bit_num}"""
                    bit_proto_lines.append(
                        f"""local {bit_var} = ProtoField.bool("{proto_prefix}.{field["Id"]}.bit_{bit_num}", "{bit_label}", base.NONE)"""
                    )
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

        if bit_length_variable:
            if "BitLengthField" not in field:
                print(f"{print_format} Missing BitLengthField")
                return [], [], [], False

            referenced_order = int(field["BitLengthField"])
            length_field = next((f for f in pgn_full["Fields"] if int(f.get("Order", -1)) == referenced_order), None)
            if not length_field or "BitOffset" not in length_field or "BitLength" not in length_field:
                print(f"{print_format} Missing referenced field for variable BINARY length")
                return [], [], [], False

            length_bit_offset = int(length_field["BitOffset"])
            length_bit_length = int(length_field["BitLength"])
            byte_offset = bit_offset // 8

            proto = f"""local {field["Id"]} = ProtoField.bytes("{proto_prefix}.{field["Id"]}", "{field["Name"]}")"""

            tree = f"""local v_bits_{field["Id"]} = read_bits_le(buffer, {length_bit_offset}, {length_bit_length})
    local start_{field["Id"]} = str_offset + {byte_offset}
    local byte_len_{field["Id"]} = math.ceil(v_bits_{field["Id"]} / 8)
    local available_{field["Id"]} = math.max(buffer:len() - start_{field["Id"]}, 0)
    byte_len_{field["Id"]} = math.min(byte_len_{field["Id"]}, available_{field["Id"]})
    subtree:add({field["Id"]}, buffer(start_{field["Id"]}, byte_len_{field["Id"]}))
    str_offset = start_{field["Id"]} + byte_len_{field["Id"]}"""
            return [proto], [tree], [field["Id"]], True

        if bit_length is None:
            print(f"{print_format} Missing BitLength")
            return [], [], [], False

        bit_length = int(bit_length)
        has_following = any(int(f.get("Order", 0)) > int(field.get("Order", 0)) for f in pgn_full.get("Fields", []))

        if bit_length <= 64 and has_following:
            if bit_length <= 8:
                proto_type = "ProtoField.uint8"
            elif bit_length <= 16:
                proto_type = "ProtoField.uint16"
            elif bit_length <= 32:
                proto_type = "ProtoField.uint32"
            else:
                proto_type = "ProtoField.uint64"

            proto = f"""local {field["Id"]} = {proto_type}("{proto_prefix}.{field["Id"]}", "{field["Name"]}", base.HEX)"""
            tree = f"""local v_{field["Id"]}, rng_{field["Id"]} = read_bits_le(buffer, {bit_offset}, {bit_length})
    subtree:add({field["Id"]}, rng_{field["Id"]}, v_{field["Id"]})"""
            return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, True

        if bit_offset % 8 != 0:
            print(f"{print_format} BitOffset not divisible by 8")
            return [], [], [], False

        byte_len = (bit_length + 7) // 8
        byte_offset = bit_offset // 8
        proto = f"""local {field["Id"]} = ProtoField.bytes("{proto_prefix}.{field["Id"]}", "{field["Name"]}")"""
        tree = f"""subtree:add({field["Id"]}, buffer(str_offset + {byte_offset}, {byte_len}))"""

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, False

    ######### String FIX
    elif field["FieldType"] == "STRING_FIX":
        if "BitOffset" not in field or "BitLength" not in field:
            print(f"{print_format} Missing BitOffset or BitLength")
            return [], [], [], False

        assert "BitStart" not in field or int(field["BitStart"]) == 0
        assert int(field["BitOffset"]) % 8 == 0
        assert int(field["BitLength"]) % 8 == 0

        proto = f"""local {field["Id"]} = ProtoField.string("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""

        tree = f"""subtree:add({field["Id"]}, buffer(str_offset + {int(field["BitOffset"]) // 8}, {int(field["BitLength"]) // 8}))"""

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

        byte_offset = bit_offset // 8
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
        # Variable encoding 1. byte length 2. byte type (0 UNICODE, 1 ASCII)
        # TODO Problem: other fields after a STRING_LAU may change their position depending on the length of the string

        if "BitOffset" not in field:
            field["BitOffset"] = 0 # Hack: we rely on str_offset

        assert "BitStart" not in field or int(field["BitStart"]) == 0
        assert int(field["BitOffset"]) % 8 == 0

        proto = f"""local {field["Id"]} = ProtoField.string("{proto_prefix}.{field["Id"]}", "{field["Name"]}{" ("+field["Unit"]+")" if "Unit" in field else ""}")"""
        byte_offset = int(field["BitOffset"]) // 8

        if field["FieldType"] == "STRING_LAU":
             tree = f"""local start_length = str_offset + {byte_offset}
    local length = 0
    if buffer:len() > start_length then
        length = math.max(buffer(start_length, 1):uint() - 2, 0)
    end
    local start = start_length + 2
    local available = math.max(buffer:len() - start, 0)
    local actual_len = math.min(length, available)
    local payload_buf
    if start < buffer:len() then
        payload_buf = buffer(start, actual_len)
    else
        payload_buf = buffer(buffer:len(), 0)
    end
    subtree:add({field["Id"]}, payload_buf)
    str_offset = start_length + 2 + actual_len"""

        elif field["FieldType"] == "STRING_LZ":
            tree = f"""local length_{field["Id"]} = buffer(str_offset + {byte_offset}, 1):uint()
    local payload_start_{field["Id"]} = str_offset + {byte_offset} + 1
    local available_{field["Id"]} = math.max(buffer:len() - payload_start_{field["Id"]}, 0)
    local string_len_{field["Id"]} = math.min(length_{field["Id"]}, math.max(available_{field["Id"]} - 1, 0))
    subtree:add({field["Id"]}, buffer(payload_start_{field["Id"]}, string_len_{field["Id"]}))
    str_offset = str_offset + length_{field["Id"]} + 2"""

        return [proto] + extra_protos, [tree] + extra_trees, [field["Id"]] + extra_names, False

    ######### Unknown
    elif field["FieldType"] in ["SPARE", "RESERVED"]:
        if "BitOffset" not in field or "BitLength" not in field:
            print(f"{print_format} Missing BitOffset or BitLength")
            return [], [], [], False

        bit_offset = int(field["BitOffset"])
        bit_length = int(field["BitLength"])
        bit_start = int(field.get("BitStart", 0))

        if bit_length > 32:
            print(f"{print_format} spare/reserved too long")
            return [], [], [], False

        if bit_length <= 8 and bit_offset % 8 == 0 and (bit_offset - bit_start) % 8 == 0:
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

def write_bit_helper(f):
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
""")

def generate_pgn_file(pgn, module_suffix=None):
    pgn_id = pgn["PGN"]
    lua_name = pgn.get("_LuaName", f"NMEA_2000_{pgn_id}")
    proto_name = pgn.get("_ProtoName", f"nmea-2000-{pgn_id}")
    proto_description = pgn["Description"]
    if module_suffix:
        proto_description += f" [{module_suffix}]"
    module_file = f"pgn_{pgn_id}{'_' + module_suffix if module_suffix else ''}.lua"

    fieldnames = []
    proto_fields = []
    tree_nodes = []
    need_bit_helper = False
    used_field_ids = set()

    for field in pgn["Fields"]:
        base_id = lua_identifier(field["Id"])
        field_id = base_id
        suffix = 2
        while field_id in used_field_ids:
            field_id = f"{base_id}_{suffix}"
            suffix += 1
        field["Id"] = field_id
        used_field_ids.add(field_id)

        proto, tree, name, helper = parse_field(field, pgn)
        proto_fields += proto
        tree_nodes += tree
        fieldnames += name
        need_bit_helper = need_bit_helper or helper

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
            write_bit_helper(f)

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
    local str_offset = 0\n\n""")

        for node in tree_nodes:
            f.write(f"""    {node}\n""")

        f.write(f"""    return true, pgn_dissector.description
end

return pgn_dissector
""")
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
