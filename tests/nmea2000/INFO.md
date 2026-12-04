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
