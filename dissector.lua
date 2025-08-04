
-- source https://devforum.roblox.com/t/base64-encoding-and-decoding-in-lua/1719860
function from_base64(data)
    local b = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    data = string.gsub(data, '[^'..b..'=]', '')
    return (data:gsub('.', function(x)
        if (x == '=') then return '' end
        local r,f='',(b:find(x)-1)
        for i=6,1,-1 do r=r..(f%2^i-f%2^(i-1)>0 and '1' or '0') end
        return r;
    end):gsub('%d%d%d?%d?%d?%d?%d?%d?', function(x)
        if (#x ~= 8) then return '' end
        local c=0
        for i=1,8 do c=c+(x:sub(i,i)=='1' and 2^(8-i) or 0) end
        return string.char(c)
    end))
end

local CONSTANT_TCP_PORT = 1234

local leak_protocol = Proto("leak", "Leak Protocol")

local LEAK_OP_CODES = {[1]="CLIENT_LOGIN", [2]="SERVER_MESSAGE", [3]="CLIENT_REQUEST_FILELIST", [4]="SERVER_RETURN_FILELIST", [5]="CLIENT_REQUEST_FILE", [6]="SERVER_RETURN_FILE"}
local MESSAGE_TYPES = {[1]="MESSAGE_INFO", [2]="MESSAGE_SUCCESS", [3]="MESSAGE_ERROR"}
local ENCODING = {[1]="PLAINTEXT", [2]="BASE64"}


leak_protocol.fields.packetlen = ProtoField.uint16("leak.packetlen", "Packet Length", base.DEC)
leak_protocol.fields.opcode = ProtoField.uint8("leak.opcode", "Operation Code", base.HEX, LEAK_OP_CODES)

leak_protocol.fields.username = ProtoField.string("leak.login.username", "Username", base.ASCII)
leak_protocol.fields.password = ProtoField.string("leak.login.password", "Password", base.ASCII)
leak_protocol.fields.otp = ProtoField.string("leak.login.otp", "One Time Password", base.ASCII)

leak_protocol.fields.messagetype = ProtoField.uint8("leak.message.messagetype", "Message Type", base.HEX, MESSAGE_TYPES)
leak_protocol.fields.messagelen = ProtoField.uint16("leak.message.messagelen", "Message Length", base.DEC)
leak_protocol.fields.message = ProtoField.string("leak.message.message", "Message", base.ASCII)

leak_protocol.fields.filecnt = ProtoField.uint16("leak.file.filecnt", "File Count", base.DEC)
leak_protocol.fields.fileid = ProtoField.uint32("leak.file.fileid", "File ID", base.DEC)
leak_protocol.fields.filelen = ProtoField.uint16("leak.file.filelen", "File Length", base.DEC)
leak_protocol.fields.fileencoding = ProtoField.uint8("leak.file.fileencoding", "File Encoding", base.HEX, ENCODING)
leak_protocol.fields.filecontent = ProtoField.string("leak.file.filecontent", "File Content", base.ASCII)

function leak_protocol.dissector(buffer, pinfo, tree)
    pinfo.cols.protocol = leak_protocol.name
    local subtree = tree:add(leak_protocol, buffer(), "Leak Protocol")

    local offset = 0
    local length_buf = buffer:len()
    local length_packet = buffer(offset, 2):uint()
    subtree:add(leak_protocol.fields.packetlen, buffer(offset,2))
    offset=offset+2
    
    local opcode = buffer(offset, 1):uint()
    subtree:add(leak_protocol.fields.opcode, buffer(offset,1))
    offset=offset+1

    if LEAK_OP_CODES[opcode] == "CLIENT_LOGIN" then
        subtree:add(leak_protocol.fields.username, buffer(offset,16))
        offset=offset+16
        -- TODO
        -- Password
        subtree:add(leak_protocol.fields.password, buffer(offset, 16))
        offset = offset + 16
        -- otp
        subtree:add(leak_protocol.fields.otp, buffer(offset, 4))
        offset = offset + 4

    elseif LEAK_OP_CODES[opcode] == "SERVER_MESSAGE" then
        subtree:add(leak_protocol.fields.messagetype, buffer(offset,1))
        offset=offset+1
        -- TODO
        local message_length = buffer(offset, 2):uint()
        subtree:add(leak_protocol.fields.messagelen, buffer(offset, 2))
        offset = offset + 2
        subtree:add(leak_protocol.fields.message, buffer(offset, message_length))
        offset = offset + message_length

    elseif LEAK_OP_CODES[opcode] == "CLIENT_REQUEST_FILELIST" then

    elseif LEAK_OP_CODES[opcode] == "SERVER_RETURN_FILELIST" then
        -- TODO
        local file_count = buffer(offset, 2):uint()
        subtree:add(leak_protocol.fields.filecnt, buffer(offset, 2))
        offset = offset + 2
        -- file ids
        for i = 1, file_count do
            subtree:add(leak_protocol.fields.fileid, buffer(offset, 4))
            offset = offset + 4
            subtree:add(leak_protocol.fields.filelen, buffer(offset, 2))
            offset = offset + 2
        end

    elseif LEAK_OP_CODES[opcode] == "CLIENT_REQUEST_FILE" then
        -- TODO
        subtree:add(leak_protocol.fields.fileid, buffer(offset, 4))
        offset = offset + 4

    elseif LEAK_OP_CODES[opcode] == "SERVER_RETURN_FILE" then
        -- TODO
        -- file id
        subtree:add(leak_protocol.fields.fileid, buffer(offset, 4))
        offset = offset + 4
        -- file len 
        local file_length = buffer(offset, 2):uint()
        subtree:add(leak_protocol.fields.filelen, buffer(offset, 2))
        offset = offset + 2

        -- file encoding
        local encoding_byte_offset = offset + file_length
        local encoding_type = buffer(encoding_byte_offset, 1):uint()
        subtree:add(leak_protocol.fields.fileencoding, buffer(encoding_byte_offset, 1))
        

        if encoding_type == 1 then
            subtree:add(leak_protocol.fields.filecontent, buffer(offset, file_length))
        elseif encoding_type == 2 then
            local file_data = buffer(offset, file_length):string()
            local decoded_content = from_base64(file_data)
            subtree:add(leak_protocol.fields.filecontent, buffer(offset, file_length), decoded_content)
        end

    else
        payloadtree:set_text("Unknown operation code")
    end
end

local tcp_port = DissectorTable.get("tcp.port")
tcp_port:add(CONSTANT_TCP_PORT, leak_protocol)