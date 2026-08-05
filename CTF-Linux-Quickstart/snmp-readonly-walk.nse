local nmap = require "nmap"
local shortport = require "shortport"
local snmp = require "snmp"
local stdnse = require "stdnse"

description = [[
Performs read-only SNMPv1 GET requests for the standard SNMP system OIDs.
This works with minimal IoT agents that do not implement GET-NEXT walks.
]]

author = "RBMG Blue Team"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"safe", "discovery"}

portrule = shortport.portnumber(161, "udp", {"open", "open|filtered"})

action = function(host, port)
  local community = stdnse.get_script_args("snmpcommunity") or "public"
  local requested_version = stdnse.get_script_args(SCRIPT_NAME .. ".version")
  local version = (requested_version == "2c") and 1 or 0
  local helper = snmp.Helper:new(host, port, community, {
    timeout = 5000,
    version = version,
  })
  helper:connect()

  local walk_oid = stdnse.get_script_args(SCRIPT_NAME .. ".oid")
  if walk_oid then
    local status, entries = helper:walk(walk_oid)
    if not status or not entries or #entries == 0 then
      return nil
    end

    local walk_output = {}
    for _, entry in ipairs(entries) do
      local value = entry.value
      if type(value) == "table" and value._snmp == "\x06" then
        value = snmp.oid2str(value)
      end
      walk_output[#walk_output + 1] = string.format(
        "%s = %s", tostring(entry.oid), tostring(value)
      )
    end
    nmap.set_port_state(host, port, "open")
    return stdnse.format_output(true, walk_output)
  end

  local oids = {
    {"sysDescr",    "1.3.6.1.2.1.1.1.0"},
    {"sysObjectID", "1.3.6.1.2.1.1.2.0"},
    {"sysUpTime",   "1.3.6.1.2.1.1.3.0"},
    {"sysContact",  "1.3.6.1.2.1.1.4.0"},
    {"sysName",     "1.3.6.1.2.1.1.5.0"},
    {"sysLocation", "1.3.6.1.2.1.1.6.0"},
    {"sysServices", "1.3.6.1.2.1.1.7.0"},
  }

  local output = {}
  for _, item in ipairs(oids) do
    local status, response = helper:get({reqId=28428}, item[2])
    local value = response and response[1] and response[1][1]
    if status and value ~= nil then
      if type(value) == "table" and value._snmp == "\x06" then
        value = snmp.oid2str(value)
      end
      output[#output + 1] = string.format(
        "%s (%s) = %s", item[1], item[2], tostring(value)
      )
    end
  end

  if #output == 0 then
    return nil
  end

  nmap.set_port_state(host, port, "open")
  return stdnse.format_output(true, output)
end
