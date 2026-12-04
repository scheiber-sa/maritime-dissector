-- prevent wireshark loading this file as plugin
if not _G['maritimedissector'] then return end

can_id_f = Field.new("can.id")

local parser_nmea = require "maritime-modules.parser.nmea2000"
local idtranslator = require "maritime-modules.idtranslator"
local pgn_dissector = require "maritime-modules.proto.pgn.pgn"
local fragmented_pgns = require "maritime-modules.knownids.pgn-fragmented" -- Lookup table for PGN if they are long or single frames.

-- Load PGN dissectors --

-- Dissector for NMEA 2000 sentences
NMEA_2000 = Proto("nmea-2000", "NMEA 2000")

local pgn = ProtoField.uint32("nmea-2000.pgn", "Parameter Group Number")
local pgn_name = ProtoField.string("nmea-2000.pgn_name", "PGN Name")
local src = ProtoField.uint32("nmea-2000.src", "Source")
local dst = ProtoField.uint32("nmea-2000.dst", "Destination")
local prio = ProtoField.uint32("nmea-2000.prio", "Priority")
local data = ProtoField.bytes("nmea-2000.data", "data")
local frag_data = ProtoField.bytes("nmea-2000.frag_data", "Fragmented data")
-- for long frames --
local seq = ProtoField.uint8("nmea-2000.seq", "Sequence Number", base.DEC, NULL, 0xe0)
local counter = ProtoField.uint8("nmea-2000.counter", "Frame Counter", base.DEC, NULL, 0x1f)
local len = ProtoField.uint8("nmea-2000.len", "Length (Bytes)")

NMEA_2000.fields = {pgn, pgn_name, src, dst, prio, data, frag_data, seq, counter, len}
NMEA_2000.experts = {}

-- Buffer for long frames
local frag_buffer = {}
local frag_pgn_names = {}
local defragmented = {}

function is_fast(pgn)
    -- https://canboat.github.io/canboat/canboat.html cf PGN Ranges
    if 0x1ED00 <= pgn and pgn <= 0x1EE00 then
        return true
    elseif pgn == 0x1EF00 then
        return true
    elseif 0x1FF00 <= pgn and pgn <= 0x1FFFF then
        return true
    elseif 0x1F000 <= pgn and pgn <= 0x1FEFF then
        return fragmented_pgns[pgn] ~= nil
    else
        return false
    end
end

function fragment_complete(fragment)
    length = 0

    for k, v in pairs(fragment["frames"]) do
        length = length + #v
    end
    return length >= fragment["length"]
end

function get_fragment_data(fragment)
    frame = 0
    data = fragment["frames"][0]

    while #data < fragment["length"] do
        frame = frame + 1
        data = data .. fragment["frames"][frame]
    end
    return data:sub(1, fragment["length"])
end

function get_closest(key, time)
    closest = 0
    for k, v in pairs(defragmented[key]) do
        if math.abs(time - k) < math.abs(closest - time) then
            closest = k
        end
    end

    if closest == 0 or math.abs(closest - time) > 0.5 then -- NOTE 0.5 seconds is an assumption --
        return nil
    else
        return closest
    end
end

local function pgn_subtree_title(pgn_id, pgn_trans)
    return "NMEA 2000, PGN: " .. pgn_id .. " (" .. pgn_trans .. ")"
end

local function update_pgn_subtree_title(subtree, pgn_id, pgn_trans)
    if pgn_trans ~= nil then
        subtree:set_text(pgn_subtree_title(pgn_id, pgn_trans))
    end
end

function NMEA_2000.dissector(buffer, pinfo, tree)
    local pgn_id = parser_nmea:extract_pgn(can_id_f())
    local pgn_trans = idtranslator:get_pgn_translation(pgn_id)
    local dissected_pgn_trans = nil
    local pgn_name_value = pgn_trans
    local fast = is_fast(pgn_id)
    local seq_
    local counter_
    local key

    if fast then
        seq_ = bit32.rshift(buffer(0, 1):uint(), 5)
        counter_ = bit32.band(buffer(0, 1):uint(), 0x1f)
        key = string.format("%d-%d-%d-%d", pgn_id, parser_nmea:extract_src(can_id_f()), parser_nmea:extract_dst(can_id_f()), seq_)
        if counter_ == 0 and buffer:len() > 2 then
            local partial_len = math.min(buffer:len() - 2, 6)
            pgn_name_value = pgn_dissector.describe(buffer(2, partial_len):tvb("Partial Fast Packet Data"), pgn_id) or pgn_trans
            frag_pgn_names[key] = pgn_name_value
        elseif frag_pgn_names[key] ~= nil then
            pgn_name_value = frag_pgn_names[key]
        elseif defragmented[key] ~= nil and get_closest(key, pinfo.abs_ts) ~= nil then
            pgn_name_value = pgn_dissector.describe(ByteArray.tvb(defragmented[key][get_closest(key, pinfo.abs_ts)], "Reassembled Data"), pgn_id) or pgn_trans
        end
    else
        pgn_name_value = pgn_dissector.describe(buffer, pgn_id) or pgn_trans
    end

    local subtree = tree:add(NMEA_2000, buffer(), pgn_subtree_title(pgn_id, pgn_name_value))

    subtree:add(pgn, pgn_id)
    subtree:add(pgn_name, pgn_name_value)
    subtree:add(src, parser_nmea:extract_src(can_id_f()))
    subtree:add(dst, parser_nmea:extract_dst(can_id_f()))
    subtree:add(prio, parser_nmea:extract_prio(can_id_f()))

    if fast then -- handle fragmented messages
        subtree:add(seq, buffer(0, 1))
        subtree:add(counter, buffer(0, 1))

        if counter_ == 0 then -- only in first packet has length--
            subtree:add(len, buffer(1, 1))
        end

        if counter_ == 0 or frag_buffer[key] ~= nil then -- Handle live fragmentation before cached reassembly

            if counter_ == 0 or frag_buffer[key] == nil then
                frag_buffer[key] = {}
                frag_buffer[key]["frames"] = {}
                frag_buffer[key]["length"] = 99999
            end

            if counter_ == 0 then -- only in first packet has length--
                frag_buffer[key]["time"] = pinfo.abs_ts
                frag_buffer[key]["length"] = buffer(1, 1):uint()
                frag_buffer[key]["frames"][counter_] = buffer(2, 6):raw()

            else
                frag_buffer[key]["frames"][counter_] = buffer(1, 7):raw()
            end

            if fragment_complete(frag_buffer[key]) then
                if defragmented[key] == nil then
                    defragmented[key] = {}
                end

                defragmented[key][frag_buffer[key]["time"]] = ByteArray.new(get_fragment_data(frag_buffer[key]), true)
                subtree:add(frag_data, ByteArray.tvb(defragmented[key][frag_buffer[key]["time"]], "Reassembled Data")())
                local ok
                ok, dissected_pgn_trans = pgn_dissector.dissector(ByteArray.tvb(defragmented[key][frag_buffer[key]["time"]], "Reassembled Data"), pinfo, subtree, pgn_id)
                if ok ~= false then
                    update_pgn_subtree_title(subtree, pgn_id, dissected_pgn_trans)
                end
                frag_pgn_names[key] = nil
                frag_buffer[key] = nil
            else
                if counter_ == 0 then
                    subtree:add(frag_data, buffer(2, 6))
                else
                    subtree:add(frag_data, buffer(1, 7))
                end
            end

        elseif defragmented[key] ~= nil and get_closest(key, pinfo.abs_ts) ~= nil then -- Lookup fragmented packet
            subtree:add(frag_data, ByteArray.tvb(defragmented[key][get_closest(key, pinfo.abs_ts)], "Reassembled Data")())
            local ok
            ok, dissected_pgn_trans = pgn_dissector.dissector(ByteArray.tvb(defragmented[key][get_closest(key, pinfo.abs_ts)], "Reassembled Data"), pinfo, subtree, pgn_id)
            if ok ~= false then
                update_pgn_subtree_title(subtree, pgn_id, dissected_pgn_trans)
            end

        else
            if counter_ == 0 then
                subtree:add(frag_data, buffer(2, 6))
            else
                subtree:add(frag_data, buffer(1, 7))
            end

        end

    else

        -- Parse single-frame pgn types --
        local ok
        ok, dissected_pgn_trans = pgn_dissector.dissector(buffer, pinfo, subtree, pgn_id)
        if ok == false then
            if pgn_id == 59904 then
                subtree:add(data, buffer(0, 3))
            else
                subtree:add(data, buffer(0, 8))
            end
        else
            update_pgn_subtree_title(subtree, pgn_id, dissected_pgn_trans)
        end
    end

    pinfo.cols.protocol = NMEA_2000.name
end

return NMEA_2000
