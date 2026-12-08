-- lactssl-plugin-files: {"i18n.json":"d68916cd20d9dfec38c64d7f0cf6570a3389cb940f9e36caf0e1eb9a120ee693","plugin.json":"bb81b1e7cedd0cf4da4d4278e24899c6918a5ec0791dd4659948557547082b2e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ns1",
  name = "NS1",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
    { name = "dns.records", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write", "network:http", "network:https", "network:private" },
  metadata = {
    providers = {
      {
        fields = {
          {
            key = "ns1_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "ns1",
        name = "NS1",
      },
    },
  },
}

local base_url = "https://api.nsone.net/v1"
local ttl = 120
local doh_urls = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local second_level = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true, ["co.il"] = true,
  ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true, ["com.my"] = true,
  ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true, ["com.br"] = true,
}

local function unfqdn(name)
  return (string.gsub(lactssl.util.trim(name or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring((response and response.status) or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local owner = lower(unfqdn(tostring(record.name)))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(unfqdn(fqdn)))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function zone_is_suffix(zone, fqdn)
  return #labels_of(zone) >= 2 and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function find_zone(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and zone_is_suffix(owner, fqdn) then return owner end
  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and zone_is_suffix(owner, candidate) then return owner end
  end
  return guessed_zone(fqdn)
end

local function api_key_of(ctx)
  local key = lactssl.cfg.string(ctx.config or {}, "ns1_api_key", "")
  if key == "" then return nil, "ns1 API key is required" end
  return key
end

local function call(ctx, method, path, payload)
  local key, keyErr = api_key_of(ctx)
  if not key then return nil, keyErr end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-NSONE-Key"] = key,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function record_path(zone, fqdn)
  return "/zones/" .. lactssl.encoding.url_path_escape(zone)
    .. "/" .. lactssl.encoding.url_path_escape(unfqdn(fqdn)) .. "/TXT"
end

local function decode(response)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data = lactssl.json.decode(response.body)
  if type(data) ~= "table" then return {} end
  return data
end

local function error_message(data, response)
  if type(data) == "table" then
    if data.message ~= nil and tostring(data.message) ~= "" then return tostring(data.message) end
    if data.error ~= nil and tostring(data.error) ~= "" then return tostring(data.error) end
  end
  return describe(response)
end

local function missing(response, data)
  if response.status == 404 then return true end
  return lower(tostring((type(data) == "table" and data.message) or "")) == "record not found"
end

local function answers_of(record)
  local answers = {}
  if type(record) == "table" and type(record.answers) == "table" then
    for _, answer in ipairs(record.answers) do
      local rdata = type(answer) == "table" and answer.answer or nil
      if type(rdata) == "table" and #rdata > 0 then
        local values = {}
        for _, item in ipairs(rdata) do values[#values + 1] = tostring(item) end
        answers[#answers + 1] = { answer = values }
      end
    end
  end
  return answers
end

local function resolve(ctx)
  local _, keyErr = api_key_of(ctx)
  if keyErr then return nil, keyErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)
  return { challenge = challenge, fqdn = fqdn, zone = zone }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end

  local existingResponse, err = call(ctx, "GET", record_path(state.zone, state.fqdn))
  if err then return nil, err end
  local existing = decode(existingResponse)

  local answers = answers_of(existing)
  answers[#answers + 1] = { answer = { state.challenge.value } }
  if not existingResponse.ok and not missing(existingResponse, existing) then
    return nil, "ns1 get record failed: " .. error_message(existing, existingResponse)
  end

  if missing(existingResponse, existing) or existingResponse.status == 404 then
    local createResponse, createErr = call(ctx, "PUT", record_path(state.zone, state.fqdn), {
      zone = state.zone,
      domain = state.fqdn,
      type = "TXT",
      ttl = ttl,
      answers = { { answer = { state.challenge.value } } },
      filters = lactssl.json.array({}),
    })
    if createErr then return nil, createErr end
    if not createResponse.ok then
      local data = decode(createResponse)
      return nil, "ns1 create record failed: " .. error_message(data, createResponse)
    end
    return true
  end

  local updateResponse, updateErr = call(ctx, "POST", record_path(state.zone, state.fqdn), {
    answers = answers,
  })
  if updateErr then return nil, updateErr end
  if not updateResponse.ok then
    local data = decode(updateResponse)
    return nil, "ns1 update record failed: " .. error_message(data, updateResponse)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end

  local response, err = call(ctx, "GET", record_path(state.zone, state.fqdn))
  if err then return nil, err end
  local data = decode(response)
  if missing(response, data) then return true end
  if not response.ok then
    return nil, "ns1 get record failed: " .. error_message(data, response)
  end

  local answers = answers_of(data)
  local kept = {}
  local removed = false
  for _, answer in ipairs(answers) do
    local hit = false
    for _, value in ipairs(answer.answer) do
      if value == state.challenge.value then hit = true end
    end
    if hit then removed = true else kept[#kept + 1] = answer end
  end
  if not removed then return true end

  if #kept == 0 then
    local deleteResponse, deleteErr = call(ctx, "DELETE", record_path(state.zone, state.fqdn))
    if deleteErr then return nil, deleteErr end
    if not deleteResponse.ok and deleteResponse.status ~= 404 then
      local details = decode(deleteResponse)
      return nil, "ns1 delete record failed: " .. error_message(details, deleteResponse)
    end
    return true
  end

  local updateResponse, updateErr = call(ctx, "POST", record_path(state.zone, state.fqdn), {
    answers = kept,
  })
  if updateErr then return nil, updateErr end
  if not updateResponse.ok then
    local details = decode(updateResponse)
    return nil, "ns1 update record failed: " .. error_message(details, updateResponse)
  end
  return true
end

return plugin
