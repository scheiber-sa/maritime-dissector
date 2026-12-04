# NMEA 2000 dissector generator: remaining work

This list reflects the generator and the Canboat `v10.0.0` definition at
`/home/aaillet/work/canboat/docs/canboat.json`. It is an implementation plan,
not a claim that the listed behavior has already been validated in Wireshark.
See [AGENTS.md](./AGENTS.md) for repository context and generation commands.

## Current state

Already implemented on the current branch:

- Multiple Canboat definitions for one PGN, with generated variant dissectors
  and a dispatcher. The dispatcher checks `Match` selectors, orders more
  specific variants first, supports a `Fallback` definition, and reports
  overlapping selectors. See
  [pgn.py](./maritime-modules/proto/pgn/pgn.py).
- Canboat `DYNAMIC_FIELD_KEY`, `DYNAMIC_FIELD_LENGTH`, and
  `DYNAMIC_FIELD_VALUE` fields.
- `ADDRESS` values as numeric fields, with display annotations for claimable
  addresses `0..253`, null address `254`, and global address `255`.
- `FLOAT` is recognized for static fields and dynamic values; the generator
  does not report it as an unsupported type. Static values use little-endian
  IEEE-754 decoding, and Canboat's documented Garmin no-order threshold is
  displayed as an annotation while preserving the numeric value.
- Unscaled 64-bit integer fields use Wireshark's exact `UInt64`/`Int64`
  representation. Scaled 64-bit integers use the 64-bit TvbRange readers.

The latest generation audit against the Canboat `v10.0.0` snapshot reports
one diagnostic: an overlapping `Match` selector warning for PGN 129808.
Generation no longer reports the previously unsupported `FIELD_INDEX`/
`VARIABLE` fields, missing offsets after variable fields, unaligned binary
values, reserved fields wider than 32 bits, or wide `BITLOOKUP` fields.

These are generator diagnostics, not proof of complete runtime support.
Regenerate against the exact JSON snapshot before comparing future counts.
Variable binary/string layouts now have focused TShark coverage, but other
types and the generated dissector as a whole still need the validation listed
below; in particular, verify little-endian static `FLOAT` decoding and the
`ADDRESS` rendering in TShark/Wireshark.

## Remaining work

### 1. Close the Canboat v10.0.0 type and layout gaps

- [x] Inspect each `FIELD_INDEX` and `VARIABLE` use in PGN 126208. They are
  both 1-based indexes into the referenced PGN's definition and dependent-type
  values whose width and decoding rules come from that field. The model and
  variant-by-variant inventory are documented in
  [nmea2000-pgn126208-model.md](./docs/nmea2000-pgn126208-model.md).
- [x] Implement generation from that model: resolve target definitions using
  parameter selector values, map indexes with Canboat's trailing-repeat rule,
  decode supported values by the referenced field type, and preserve raw bytes
  when the target definition is ambiguous or unresolved. Implementation and
  synthetic TShark checks are documented in
  [nmea2000-pgn126208-model.md](./docs/nmea2000-pgn126208-model.md).
- [x] Handle layouts where Canboat omits offsets after variable-length fields.
  The generator now advances a bit cursor through supported sequential tails,
  bounds-checks fixed-width reads, and reports layouts that retain explicit
  offsets after a variable field because their cursor shift cannot be inferred.
  A synthetic PGN 129808 capture validates fields after a variable telephone
  number; see [INFO.md](./tests/nmea2000/INFO.md).
- [x] Review variable-length `BINARY`, `STRING`, lookup, and reserved/spare
  fields. Binary lengths are interpreted in bits, including unaligned starts
  and partial final bytes; `STRING_LAU`/`STRING_LZ` lengths and encodings are
  parsed with truncation handling; wide reserved/spare fields are preserved
  as bytes. Single-byte text follows Canboat's valid-UTF-8/Latin-1 fallback,
  and `RDS_G0` uses the Canboat character mapping. Focused vectors are recorded
  in [INFO.md](./tests/nmea2000/INFO.md).
- [x] Review `BITLOOKUP` widths beyond the current integer-decoding limits.
  Wide values are displayed as raw bytes to avoid lossy 64-bit integer
  conversion; named bit flags are decoded individually with bounds checks.
  Values wider than the field's declared width are ignored. A TShark vector
  covers the 40-bit and 64-bit Canboat v10.0.0 definitions, including a
  truncated 64-bit field; see [INFO.md](./tests/nmea2000/INFO.md).
- [x] For every field with a lookup, display the value alongside its enum
  string representation, including lookup-backed dynamic fields. Numeric
  dynamic lookup values now show both the number and label; wide bit masks use
  exact hexadecimal bytes with their active labels. See the lookup vectors in
  [INFO.md](./tests/nmea2000/INFO.md).
- [x] Validate every supported type against v10.0.0 definitions, including
  signed/unsigned numbers, scaled values, enums, bit lookups, strings, binary,
  `FLOAT`, `ADDRESS`, `DYNAMIC_FIELD_*`, selector fields, and exact 64-bit
  integer handling. The current type-by-type inventory and focused TShark
  results are recorded in [INFO.md](./tests/nmea2000/INFO.md).
- [x] Verify `FLOAT` end to end using known byte vectors for 32-bit little-
  endian values, including sign, fractional values, and the Garmin no-order
  threshold documented by Canboat. Static and PGN 126208 dynamic results are
  recorded in [INFO.md](./tests/nmea2000/INFO.md).
- [x] Verify `ADDRESS` on representative PGNs and raw values `0`, `253`, `254`,
  and `255`; ensure the annotation does not alter the numeric field value. The
  two-PGN TShark check is recorded in [INFO.md](./tests/nmea2000/INFO.md).

### 2. Validate multiple-definition PGNs

- [ ] Add or identify packet vectors for each dispatcher path: each explicit
  variant, fallback, no matching selector, unknown manufacturer, and
  truncated selector data.
- [ ] Validate selectors that use the manufacturer ID plus a later
  manufacturer-specific discriminator. Ensure the correct definition is
  selected and only its fields are registered/displayed.
- [ ] Review overlapping selectors. Confirm whether source ordering is the
  intended resolution for equal-specificity overlaps; otherwise make the
  ambiguity explicit and avoid presenting the selected definition as certain.
- [ ] Check that regeneration removes stale variant files when a definition
  disappears or changes ID.
- [ ] Check duplicate field IDs and Lua identifiers after sanitization for
  collisions within and across variants.

### 3. Evaluate a generator redesign

Do this evaluation before expanding the existing field handlers further:

- [ ] Write down a normalized intermediate representation for PGNs and
  fields. It should represent fixed offsets, cursor-relative fields,
  variable lengths, repetition, type-dependent payloads, selectors, and
  fallback definitions separately from Lua output details.
- [ ] Prototype cursor-based parsing for variable layouts, with explicit
  bounds checks and a consistent result for truncated packets. Compare the
  prototype against current generated Lua for fixed-layout PGNs.
- [ ] Separate the stages conceptually (and, if useful, into modules): load
  Canboat JSON; validate/normalize; select variants; emit Lua; report
  diagnostics. Keep the public command-line interface stable where practical.
- [ ] Replace ad hoc `print` diagnostics with structured diagnostics carrying
  PGN, definition, field, reason, and severity. Offer a concise summary and a
  strict mode suitable for CI while retaining a useful permissive mode for
  partially supported databases.
- [ ] Make output generation deterministic and safe: validate the whole input
  before deleting existing generated files, write to temporary files before
  replacing outputs, and remove only generator-owned outputs.
- [ ] Decide whether splitting `pgn.py` into modules materially improves
  maintainability after the intermediate representation and parser design are
  clear. Avoid a mechanical file split that preserves the current hidden
  coupling.
- [ ] Record the design choice and trade-offs here before replacing the
  current generator. Compare diagnostic quality, generated output diffs,
  support coverage, and regression results.

### 4. Regression checks and user-facing documentation

- [ ] Add focused checks for generator behavior and representative generated
  Lua. Cover static `FLOAT`, all `ADDRESS` boundaries, dynamic key/length/value
  combinations, duplicate PGN dispatch, overlap diagnostics, fallback, and
  malformed/truncated data.
- [ ] Run the repository suite only after confirming the personal Wireshark
  plugin directory does not contain this dissector; `tests/test.sh` rejects an
  installed plugin because it can affect results.
- [ ] Exercise representative v10.0.0 PCAPs with TShark and inspect decoded
  fields and Lua errors. Update
  [tests/nmea2000/INFO.md](./tests/nmea2000/INFO.md) with what was actually
  validated.
- [ ] Update the NMEA 2000 section of [README.md](./README.md) with the
  supported type coverage and the exact Canboat source/version workflow.

