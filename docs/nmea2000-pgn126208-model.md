# PGN 126208: model for FIELD_INDEX and VARIABLE

This note records the Canboat v10.0.0 semantics needed before generating the
dynamic parameter fields in PGN 126208. It is a generator contract, not a
claim that those fields are already decoded by the Wireshark plugin.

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
| Read Fields (`functionCode=3`) | `numberOfSelectionPairs` selection indexes; then `numberOfParameters` parameter indexes | This definition contains `FIELD_INDEX` fields but no `VARIABLE` fields. The parameter indexes request fields; selection values are represented only in the reply. |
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
