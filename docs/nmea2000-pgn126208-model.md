# PGN 126208: model for FIELD_INDEX and VARIABLE

This note records the Canboat v10.0.0 semantics used to generate dynamic
parameter fields in PGN 126208 and the runtime checks performed for that
implementation.

## The reference relationship

The relationship is both an index into another PGN definition and a
dependent-width/value relationship:

1. The `pgn` field in PGN 126208 names the *referenced PGN*.
2. A `FIELD_INDEX` is a **1-based** index into that PGN definition's field
   list. Canboat maps it to the field with that order. If the index is beyond
   the fixed field list, Canboat maps it into a single trailing repeating
   field set when the definition has exactly one such set; it cannot resolve
   an index past the fixed fields when there are two repeating sets or the
   repeating set is not at the end.
3. The value following an index is `VARIABLE`: its field type and encoded
   width come from the referenced field, not from PGN 126208's own definition.
   Values therefore need to be parsed using the referenced field's type and
   length rules. The value ends on a byte boundary before the next record.
4. If the referenced PGN has several definitions, the target definition must
   be selected using the selector fields and values supplied in the
   parameters (often Manufacturer Code plus a later manufacturer-specific
   discriminator). The selected definition determines the field type and
   width. If the selector values do not resolve a definition, decoding must
   retain the raw bytes rather than guess a vendor-specific field layout.

Conceptually, normalize each record to this shape before emitting Lua:

```text
GroupFunctionParameter {
    target_pgn,
    target_definition,       # selected Canboat definition, or unresolved
    index,                   # 1-based field index in that definition
    target_field,            # resolved Canboat field, or unresolved
    encoded_value,           # raw bytes, bounded by the resolved field width
    value_type,              # target_field.FieldType
    value_bit_length,        # target_field.BitLength / resolved type width
}
```

This distinction matters: the wire record contains an index and value, but
the value is not a fixed `PGN 126208` field. It is a value of a field in the
separately referenced PGN. A selection value has the same relationship as a
parameter value; it is not a special fixed-width encoding.

## Where Canboat v10.0.0 uses these types

| Group Function | Repeating data | Relationship |
| --- | --- | --- |
| Request (`functionCode=0`) | `numberOfParameters`; then `parameter: FIELD_INDEX`, `value: VARIABLE` pairs | Each value describes a requested parameter in the referenced PGN. |
| Command (`functionCode=1`) | `numberOfParameters`; then `parameter: FIELD_INDEX`, `value: VARIABLE` pairs | Each value supplies a parameter to write in the referenced PGN. |
| Acknowledge (`functionCode=2`) | `numberOfParameters`; then `parameter: LOOKUP` values | These are `PARAMETER_FIELD` acknowledgement/error codes, **not** `FIELD_INDEX`, and have no corresponding `VARIABLE` value. |
| Read Fields (`functionCode=3`) | `numberOfSelectionPairs` selection `FIELD_INDEX`/`VARIABLE` pairs; then `numberOfParameters` parameter indexes | Selection values derive their type and width from the referenced fields; the parameter indexes request fields without values. |
| Read Fields Reply (`functionCode=4`) | Selection `FIELD_INDEX`/`VARIABLE` pairs, followed by parameter `FIELD_INDEX`/`VARIABLE` pairs | Both values derive their type and width from their corresponding referenced field. |
| Write Fields (`functionCode=5`) | Selection `FIELD_INDEX`/`VARIABLE` pairs, followed by parameter `FIELD_INDEX`/`VARIABLE` pairs | Selector values and write values use their referenced target fields. |
| Write Fields Reply (`functionCode=6`) | Selection `FIELD_INDEX`/`VARIABLE` pairs, followed by parameter `FIELD_INDEX`/`VARIABLE` pairs | Same two dynamic pair sets as the reply/write layouts in Canboat. |

The `RepeatingFieldSet*` metadata in Canboat gives the pair counts for the
fixed/variable records, but some offsets are absent because proprietary PGNs
insert Manufacturer Code, reserved bits, and Industry Code after the target
PGN. The parser must derive the cursor from the function code and target PGN;
it must not treat the later count/index fields as having one universal offset.

## Proposed generation stages

1. Load and group all Canboat definitions for each referenced PGN.
2. Resolve a field index against each candidate definition using Canboat's
   1-based order and trailing-repeat rule.
3. Use parameter index/value records to select a candidate definition by its
   `Match` fields. For proprietary PGNs, account for the Manufacturer Code and
   Industry Code convention; the industry code can be included in parameter
   1's packed header when parameter 3 is absent.
4. Once a candidate is selected, parse each `VARIABLE` with that field's
   `FieldType`, width, lookup metadata, and variable-size rules. Keep raw
   bytes and mark the definition unresolved if selection or type resolution
   fails.
5. Advance the payload cursor by the actual encoded value length, rounded to
   the next byte, then parse the next field-index/value record.
6. Bounds-check all reads and handle truncated records without reading beyond
   the reassembled PGN payload.

The target field can itself have a variable size. A zero or variable bit
length cannot be treated as an ordinary zero-byte numeric field: its type may
carry its own size prefix (for example a variable-length string), depend on
other metadata, or be unresolved in a fallback definition. Such cases need
explicit handling and a raw-byte fallback.

## Canboat v10.0.0 references

- [Canboat v10.0.0 `canboat.json`](https://github.com/canboat/canboat/blob/v10.0.0/docs/canboat.json): definitions for PGN 126208 and the `FIELD_INDEX` and `VARIABLE` field types.
- [Canboat v10.0.0 `analyzer/pgn.c`](https://github.com/canboat/canboat/blob/v10.0.0/analyzer/pgn.c): `getParameterField()` documents 1-based indexing and the trailing repeating-set rule; `getMatchingPgnByParameters()` resolves target definitions from parameter values.
- [Canboat v10.0.0 `analyzer/print.c`](https://github.com/canboat/canboat/blob/v10.0.0/analyzer/print.c): `fieldPrintVariable()` resolves the preceding field index against the referenced PGN and decodes the value using that target field's type.

## Generation and runtime validation

The generator now resolves target definitions from Canboat metadata, maps
1-based field indexes including a single trailing repeating set, decodes
fixed-width numeric, floating-point, lookup, and fixed- or variable-length
string values, and
preserves raw bytes if a variant or variable width cannot be resolved. The
reassembled PGN payload is trimmed to the advertised fast-packet length so
padding bytes cannot be mistaken for value data.

The Canboat JSON used was version `10.0.0`. The configured local path
`/home/aaillet/work/canboat/docs/canboat.json` was absent in this environment;
the shared v10.0.0 tag snapshot was copied to a temporary file for generation.
The generators were run with:

```sh
python3 maritime-modules/knownids/pgn.py --pgn-json-path /tmp/vscode-agent-codex-sandbox-yQ6Z3L/canboat-v10.0.0.json
python3 maritime-modules/proto/pgn/pgn.py --pgn-json-path /tmp/vscode-agent-codex-sandbox-yQ6Z3L/canboat-v10.0.0.json
```

Runtime checks used TShark 4.2.2 and the repository plugin with
`-X lua_script:./maritime-dissector.lua`:

- [nmea2000-126208-generated-request.pcap](../tests/nmea2000/nmea2000-126208-generated-request.pcap): function 0, target PGN 127505, field index 2. Raw lookup value `1` displayed as `Type = 1 (Water)`.
- [nmea2000-126208-generated-vendor-variant.pcap](../tests/nmea2000/nmea2000-126208-generated-vendor-variant.pcap): target PGN 130817, packed Manufacturer Code 275 / Industry Code 4 selector, then field index 4. The selected Navico definition displayed `Feature Id = 4660`.
- [nmea2000-126208-generated-ambiguous-variant.pcap](../tests/nmea2000/nmea2000-126208-generated-ambiguous-variant.pcap): target PGN 130817, field index 4 without selector values. Since candidate widths differ, the generator retained the remaining `34 12` bytes and labeled the target definition unresolved.
- [nmea2000-126208-generated-repeating-field.pcap](../tests/nmea2000/nmea2000-126208-generated-repeating-field.pcap): target PGN 127503 field index 13 mapped through its single trailing repeating set to `Line`; lookup value `1` displayed as `Line = 1 (Line 2)`.
- [nmea2000-126208-generated-ack.pcap](../tests/nmea2000/nmea2000-126208-generated-ack.pcap): function 2 acknowledgement parameter value `4` displayed as `Access denied`.
- [nmea2000-126208-generated-read-write.pcap](../tests/nmea2000/nmea2000-126208-generated-read-write.pcap): exercises function codes 1 and 3–6, including selection `FIELD_INDEX`/`VARIABLE` pairs and parameter values.
- A separate truncated synthetic request ended after the field index. TShark displayed `<MISSING> (truncated target value)` and reported no Lua error.

All six checked-in synthetic captures decoded without TShark Lua errors.
The full `tests/test.sh` suite was not run: `pytest` and the `lua` executable
are unavailable in this environment. The personal Wireshark plugin path was
absent, and no files were installed there.
