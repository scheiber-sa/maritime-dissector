can.pcap is a merged file of all 3 can0-*pcap files from https://github.com/canboat/canboat/tree/master/samples

We have split the large file into the different PGN for debugging.

List of supported or validated NMEA2000 PGN (WIP)

- nmea2000-59392.pcap
- nmea2000-59904.pcap
- nmea2000-60928.pcap
- nmea2000-61184.pcap
- nmea2000-65280.pcap
- nmea2000-65284.pcap
- nmea2000-65285.pcap
- nmea2000-65293.pcap
- nmea2000-65295.pcap
- nmea2000-65301.pcap
- nmea2000-65304.pcap
- nmea2000-65305.pcap
- nmea2000-65309.pcap
- nmea2000-65312.pcap
- nmea2000-65313.pcap
- nmea2000-65317.pcap
- nmea2000-65323.pcap
- nmea2000-65341.pcap
- nmea2000-65350.pcap
- nmea2000-65408.pcap
- nmea2000-126208.pcap
- nmea2000-126208-generated-request.pcap (synthetic Canboat v10.0.0 Request: target PGN 127505 lookup field value `1` displayed as Water)
- nmea2000-126208-generated-vendor-variant.pcap (synthetic target PGN 130817: Manufacturer Code 275 / Industry Code 4 selects Navico's Feature ID field)
- nmea2000-126208-generated-ambiguous-variant.pcap (synthetic target PGN 130817 without selectors: target value remains raw when variant widths conflict)
- nmea2000-126208-generated-repeating-field.pcap (synthetic target PGN 127503 field index 13 resolves through the trailing repeat set to Line)
- nmea2000-126208-generated-ack.pcap (synthetic function 2 acknowledgement lookup value 4 displays as Access denied)
- nmea2000-126208-generated-read-write.pcap (synthetic function codes 1 and 3-6 exercise command, read, and write parameter records)
- nmea2000-129808-generated-variable-layout.pcap (synthetic Canboat v10.0.0 DSC distress message: variable telephone number followed by decoded latitude, longitude, and later fixed fields)
- nmea2000-126992.pcap (System time) OK
- nmea2000-126993.pcap (Heartbeat) OK
- nmea2000-126996.pcap (Product Information) OK
- nmea2000-126998.pcap (Configuration Information) OK
- nmea2000-127237.pcap (Heading/Track control) OK
- nmea2000-127245.pcap (Rudder) OK
- nmea2000-127250.pcap (Vessel Heading) OK
- nmea2000-127251.pcap (Rate of Turn) OK
- nmea2000-127252.pcap (Heave) OK
- nmea2000-127257.pcap (Attitude) OK
- nmea2000-127258.pcap (Magnetic Variation) OK
- nmea2000-127488.pcap (Engine Parameters, Rapid Update) OK
- nmea2000-127489.pcap (Engine Parameters, Dynamic) OK
- nmea2000-127493.pcap (Transmission Parameters, Dynamic) OK
- nmea2000-127503.pcap (AC Input Status) OK
- nmea2000-127504.pcap (AC Output Status) OK
- nmea2000-127505.pcap (Fluid Level) OK
- nmea2000-127506.pcap (DC Detailed Status) OK
- nmea2000-127507.pcap (Charger Status) OK
- nmea2000-127508.pcap (Battery Status) OK
- nmea2000-127509.pcap (Charger Status) OK
- nmea2000-127744.pcap (AC Power / Current - Phase A) OK
- nmea2000-127745.pcap (AC Power / Current - Phase B) OK
- nmea2000-127746.pcap (AC Power / Current - Phase C) OK
- nmea2000-127747.pcap (AC Voltage / Frequency - Phase A) OK
- nmea2000-127748.pcap (AC Voltage / Frequency - Phase B) OK
- nmea2000-127749.pcap (AC Voltage / Frequency - Phase C) OK
- nmea2000-128000.pcap (Leeway Angle) OK
- nmea2000-128259.pcap (Speed) OK
- nmea2000-128267.pcap (Water Depth) OK
- nmea2000-128275.pcap (Distance Log) OK
- nmea2000-129025.pcap (Position, Rapid Update) OK
- nmea2000-129026.pcap (COG & SOG, Rapid Update) OK
- nmea2000-129029.pcap **LUA ERROR 8Byte Error**
- nmea2000-129038.pcap (AIS Class A Position Report) OK
- nmea2000-129039.pcap (AIS Class B Position Report) OK
- nmea2000-129283.pcap (Cross Track Error) OK
- nmea2000-129284.pcap (Navigation Data) OK
- nmea2000-129285.pcap **LUA ERROR tvb error**
- nmea2000-129539.pcap (GNSS DOPs) OK
- nmea2000-129540.pcap (GNSS Sats in View) parase variable data
- nmea2000-129793.pcap (AIS UTC and Date Report) OK
- nmea2000-129794.pcap (AIS Class A Static and Voyage Related Data) OK
- nmea2000-129797.pcap (AIS Binary Broadcast Message) OK
- nmea2000-129803.pcap (AIS Interrogation) OK
- nmea2000-129809.pcap (AIS Class B static data (msg 24 Part A)) OK
- nmea2000-129810.pcap (AIS Class B static data (msg 24 Part B)) OK
- nmea2000-130306.pcap (Wind Data) OK
- nmea2000-130310.pcap (Environmental Parameters (obsolete))
- nmea2000-130311.pcap (Environmental Parameters) OK
- nmea2000-130312.pcap (Temperature) OK
- nmea2000-130314.pcap (Actual Pressure) OK
- nmea2000-130316.pcap (Temperature Extended Range) OK
- nmea2000-130578.pcap (Vessel Speed Components) OK
- nmea2000-130817.pcap *unsupported since definition is ambiguous*
- nmea2000-130820.pcap
- nmea2000-130822.pcap
- nmea2000-130823.pcap
- nmea2000-130824.pcap
- nmea2000-130825.pcap
- nmea2000-130840.pcap
- nmea2000-130842.pcap *removed since PCAP seems broken*
- nmea2000-130845.pcap
- nmea2000-130846.pcap
- nmea2000-130847.pcap
- nmea2000-130850.pcap
- nmea2000-130860.pcap

`nmea2000-129808-generated-variable-layout.pcap` was decoded with TShark 4.2.2
and the repository plugin. After the variable-length telephone number, the
cursor decoded latitude `12.3456789`, longitude `-45.6789012`, and the
remaining fixed fields through `dscExpansionFieldData = OK`; the output matched
the checked-in JSON. A separate capture truncated inside the following
latitude was also decoded without a Lua error, and the incomplete latitude was
not displayed.

## Variable-length field generation (Canboat v10.0.0)

The generator was run against the Canboat `v10.0.0` JSON snapshot. The usual
local source path `/home/aaillet/work/canboat/docs/canboat.json` was not present
in this environment, so generation used the snapshot at
`/tmp/vscode-agent-codex-sandbox-yQ6Z3L/canboat-v10.0.0.json`. TShark 4.2.2
loaded the generated repository plugin with
`-X lua_script:./maritime-dissector.lua`.

- [nmea2000-variable-binary-v10.pcap](./nmea2000-variable-binary-v10.pcap)
  checks the 13-bit PGN 129797 binary payload, a 30-bit unaligned binary value
  in PGN 65280, and a 45-bit reserved field in PGN 65285.
- [nmea2000-variable-strings-v10.pcap](./nmea2000-variable-strings-v10.pcap)
  checks ASCII and UTF-16LE `STRING_LAU`, valid UTF-8 and Latin-1 fallback, an
  unset LAU string, ordinary `STRING_LZ`, and PGN 130820 `RDS_G0` (`0x91`
  displays as `ä`).
- [nmea2000-variable-truncated-v10.pcap](./nmea2000-variable-truncated-v10.pcap)
  checks short binary, LAU, and LZ payloads. TShark displays truncation
  annotations and reports no Lua errors.

All three captures were decoded with TShark and the repository plugin. The
expected text and byte values were checked in the verbose output; the captures
produced no TShark/Lua errors.

## Wide bit lookups (Canboat v10.0.0)

[nmea2000-wide-bitlookup-v10.pcap](./nmea2000-wide-bitlookup-v10.pcap)
checks the 40-bit Furuno `galileoDisable` field and the 64-bit Fusion
`capabilities` field. Both retain their raw byte values and show their
enumerated boolean bits; the Fusion field is also tested with only 32 of its
64 bits present. TShark 4.2.2 displayed the expected active bits, marked the
truncated field, and reported no Lua errors.

## Lookup values and labels (Canboat v10.0.0)

- [nmea2000-dynamic-lookups-v10.pcap](./nmea2000-dynamic-lookups-v10.pcap)
  checks PGN 130845 dynamic lookup key 4863 and value 11, displayed as
  `Backlight level = 11 (20%)`, plus the 64-bit `Alert bits` value rendered
  exactly as hex with its active enum labels.
- [nmea2000-126208-wide-bitlookup-v10.pcap](./nmea2000-126208-wide-bitlookup-v10.pcap)
  checks a PGN 126208 request that selects the Fusion System Capabilities
  definition, then displays the 64-bit value alongside its active labels.
- The existing
  [nmea2000-126208-generated-request.pcap](./nmea2000-126208-generated-request.pcap)
  displays the static function code as `0 (Request)` and the dynamic target
  value as `1 (Water)`.

All three paths were checked with TShark 4.2.2 and the repository plugin; no
Lua errors were reported.

## Canboat v10.0.0 field-type audit

The audit used the `10.0.0` Canboat JSON snapshot at
`/tmp/vscode-agent-codex-sandbox-yQ6Z3L/canboat-v10.0.0.json`. It contains 647
PGN definitions, 24 distinct field types, and no fields without a `FieldType`.
Generation completed without unsupported-type diagnostics. The only generator
diagnostic was the known overlapping `Match` selector warning for PGN 129808.

The following vectors exercise the type paths found in the snapshot. All
listed rows were checked with TShark 4.2.2 and the repository plugin.

| Canboat field type | v10.0.0 fields | Runtime vector |
| --- | ---: | --- |
| `ADDRESS` | 20 | [ADDRESS boundaries](./nmea2000-v10-address.pcap), PGNs 65332 and 130840. |
| `BINARY` | 155 | [Variable binary](./nmea2000-variable-binary-v10.pcap) and [wide bit lookup](./nmea2000-wide-bitlookup-v10.pcap). |
| `BITLOOKUP` | 47 | [Wide bit lookup](./nmea2000-wide-bitlookup-v10.pcap) and [PGN 126208 wide lookup](./nmea2000-126208-wide-bitlookup-v10.pcap). |
| `DATE`, `TIME` | 21, 25 | [Type audit](./nmea2000-v10-type-audit.pcap), PGN 126992. |
| `DECIMAL` | 6 | [Variable layout](./nmea2000-129808-generated-variable-layout.pcap), PGN 129808. |
| `DURATION`, `PGN` | 71, 19 | [Generated request](./nmea2000-126208-generated-request.pcap), PGN 126208. |
| `DYNAMIC_FIELD_KEY`, `DYNAMIC_FIELD_LENGTH`, `DYNAMIC_FIELD_VALUE` | 8, 9, 11 | [Type audit](./nmea2000-v10-type-audit.pcap), B&G key/value PGN 130824; [dynamic lookup](./nmea2000-dynamic-lookups-v10.pcap), PGN 130845. |
| `FIELD_INDEX`, `VARIABLE` | 10, 9 | [Generated PGN 126208 vectors](./nmea2000-126208-generated-read-write.pcap) cover request, command, read, and write records. |
| `FLOAT` | 16 | [FLOAT vectors](./nmea2000-v10-float.pcap), PGNs 129045, 126720, and 126208. |
| `INDIRECT_LOOKUP`, `ISO_NAME` | 5, 16 | [Type audit](./nmea2000-v10-type-audit.pcap), PGN 60928; the device function resolves to EPIRB and the packed NAME is shown as `0xc2288211e7e0007b`. |
| `LOOKUP` | 1,698 | [Type audit](./nmea2000-v10-type-audit.pcap), [dynamic lookup](./nmea2000-dynamic-lookups-v10.pcap), and [PGN 126208 request](./nmea2000-126208-generated-request.pcap). |
| `MMSI` | 45 | [Type audit](./nmea2000-v10-type-audit.pcap), PGN 129038, value `123456789`. |
| `NUMBER` | 2,099 | [Type audit](./nmea2000-v10-type-audit.pcap), including signed/scaled values in PGNs 129029/129038 and a 64-bit value in PGN 130833. |
| `RESERVED`, `SPARE` | 789, 82 | [Type audit](./nmea2000-v10-type-audit.pcap), PGNs 60928 and 129038; [variable binary](./nmea2000-variable-binary-v10.pcap) checks wide reserved data. |
| `STRING_FIX` | 44 | [Type audit](./nmea2000-v10-type-audit.pcap), B&G PGN 130833. |
| `STRING_LAU`, `STRING_LZ` | 69, 25 | [Variable strings](./nmea2000-variable-strings-v10.pcap). |

The type-audit PCAP is reproducible with
[`gen-v10-type-audit-pcap.py`](./gen-v10-type-audit-pcap.py). It contains
synthetic Canboat v10.0.0 vectors for the ISO NAME and indirect lookup in PGN
60928, DATE/TIME in PGN 126992, MMSI and signed/scaled fields in PGNs 129038
and 129029, exact 64-bit counters in PGN 130833, its B&G fixed-string variant,
and a signed dynamic value whose declared length is two bytes in PGN 130824.
TShark displayed the expected values (`Date = 20000`, `Time = 452.9678`,
`Latitude = 1.23456789`, `Longitude = -2.3456789`, `Altitude = -12.345678`,
`Memory Capacity = 9007199254740993`, `Rudder Angle = -0.1234 rad`) without
Lua errors.

The 64-bit vector exposed a generator bug: Canboat JSON stores `BitLength` as a
number, but the generated reader compared it to the string `"64"`. It therefore
called `le_uint()` on an eight-byte range and TShark reported a Lua error. The
generator now compares the numeric length, uses `le_uint64()`/`le_int64()` for
scaled values, and emits exact `ProtoField.uint64`/`ProtoField.int64` fields
when a 64-bit integer has unit resolution. The vector confirms the unsigned
value `9007199254740993` is preserved exactly, beyond Lua's exact integer
range.

The focused TShark checks covered all checked-in `nmea2000-*.pcap` captures at
this point (16 captures); none produced a Lua error. The full repository test
suite was not run because `pytest` and the `lua` executable are unavailable in
this environment.

## FLOAT values (Canboat v10.0.0)

The v10.0.0 snapshot contains 16 `FLOAT` fields. They are 32-bit, signed,
little-endian IEEE-754 values with resolution 1. Canboat does not set
`UnknownValue`, `OutOfRangeValue`, or `ReservedValue` on these fields. The
`headingToSteer` field in Garmin PGN 126720 documents one semantic sentinel:
values at or above `1000 rad` mean there is no active order.

[`nmea2000-v10-float.pcap`](./nmea2000-v10-float.pcap) is reproducible with
[`gen-v10-float-pcap.py`](./gen-v10-float-pcap.py). TShark 4.2.2 with the
repository plugin showed:

- PGN 129045 static FLOATs: rotations `1.25`, `-2.5`, and `0.5` rad; scale
  `1.5`; ellipsoid flattening inverse `298.257`.
- Garmin PGN 126720 static `headingToSteer`: `1.25`, `-2.5`, and `1000`. The
  last value remains numeric and displays the annotation `(No active order)`.
- PGN 126208 request: its `VARIABLE` value for PGN 129045 field index 4 was
  decoded as `Rotation in X = 1.25` using the target field's FLOAT metadata.

The first runtime run exposed that adding a FLOAT field with only its TvbRange
used the wrong byte order: the value `1.25` appeared as approximately
`5.75e-41`. Static FLOAT generation now calls `le_float()` and supplies the
decoded number to Wireshark. The semantic annotation is derived from
Canboat's `Description`, and does not replace or clamp the numeric value. The
dynamic `VARIABLE` decoder already used `le_float()`; its target-field path is
now covered by the same PCAP. No Lua errors occurred.

## ADDRESS values (Canboat v10.0.0)

Canboat defines `ADDRESS` as one unsigned byte. All values are meaningful:
`0..253` are claimable device addresses, `254` is the null address, and `255`
is the global/broadcast address. The generator keeps the field numeric and
appends the matching explanation to its display text.

[`nmea2000-v10-address.pcap`](./nmea2000-v10-address.pcap) is reproducible with
[`gen-v10-address-pcap.py`](./gen-v10-address-pcap.py). It exercises values
`0` and `253` in the Simnet Key/Knob definitions of PGN 65332, then `254` and
`255` in the later `sourceAddress` field of PGN 130840. TShark 4.2.2 displayed
the claimable, null, and global annotations. Its JSON field values remained
the original numbers `0`, `253`, `254`, and `255`; no Lua errors occurred.
