-- lactssl-plugin-files: {"i18n.json":"2e946d287000a8df861f6c8db173b8e92314e666f9556d6ac0fe66066c5e2ab4","plugin.json":"8b032c25e05e22a2d0603e6986e4d4eb4cc4967c6066369be3d48f1b4792fb81"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "regfish",
  name = "Regfish",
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
            key = "regfish_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "regfish",
        name = "Regfish",
      },
    },
  },
}

local base_url = "https://api.regfish.de"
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
  return (string.gsub(name or "", "%.$", ""))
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
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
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

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "regfish_api_key", "")
end

local function call(ctx, method, path, payload)
  local key = api_key(ctx)
  if key == "" then return nil, "regfish api key is required" end

  local request = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["x-api-key"] = key,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    request.headers["Content-Type"] = "application/json"
    request.json = payload
  end
  return lactssl.http.request(request)
end

-- unwrap 解析 regfish 的统一响应包 {"success":bool,"code":n,"message":"..","error":"..","response":..}
local function unwrap(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return nil end
  local data = lactssl.json.decode(response.body)
  if type(data) ~= "table" then
    return nil, "regfish " .. action .. " returned invalid JSON"
  end
  if data.success == false then
    local message = tostring(data.message or data.error or "")
    if message == "" then message = "code " .. tostring(data.code or 0) end
    return nil, "regfish " .. action .. " failed: " .. message, data
  end
  return data.response, nil, data
end

local function new_record(challenge)
  return {
    name = challenge.fqdn,
    type = "TXT",
    data = challenge.value,
    ttl = ttl,
  }
end

local function list_records(ctx, zone)
  local response, err = call(ctx, "GET", "/dns/" .. lactssl.encoding.url_path_escape(zone) .. "/rr", nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "regfish list records failed: " .. describe(response)
  end
  local payload, decodeErr = unwrap(response, "list records")
  if decodeErr then return nil, decodeErr end
  if type(payload) ~= "table" then return {} end
  return payload
end

local function delete_by_id(ctx, id)
  local response, err = call(ctx, "DELETE", "/dns/rr/" .. lactssl.encoding.url_path_escape(tostring(id)), nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "regfish delete record failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "regfish api key is required" end

  local challenge = lactssl.record.get(ctx)

  local response, err = call(ctx, "POST", "/dns/rr", new_record(challenge))
  if err then return nil, err end
  if not response.ok then
    return nil, "regfish create record failed: " .. describe(response)
  end
  local _, decodeErr = unwrap(response, "create record")
  if decodeErr then return nil, decodeErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "regfish api key is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  -- 优先按区域列出记录，按名称 + TXT + 值删除。
  if zone and zone ~= "" then
    local records, listErr = list_records(ctx, zone)
    if records then
      for _, record in ipairs(records) do
        local name = lower(unfqdn(tostring(record.name or "")))
        if string.upper(tostring(record.type or "")) == "TXT"
          and tostring(record.data or "") == challenge.value
          and name == fqdn
          and record.id ~= nil then
          local ok, deleteErr = delete_by_id(ctx, record.id)
          if not ok then return nil, deleteErr end
        end
      end
      -- 列表可读取且没有命中：说明已经被清理。
      return true
    end
  end

  -- 回退：ACME 受限凭据不允许读取。重新提交同一条记录是幂等的，
  -- 会返回既有记录 ID，随后即可删除。
  local response, err = call(ctx, "POST", "/dns/rr", new_record(challenge))
  if err then return nil, err end
  if not response.ok then
    local text = lower(describe(response))
    if response.status == 404 or lactssl.util.contains(text, "not found") then return true end
    return nil, "regfish create record for cleanup failed: " .. describe(response)
  end
  local payload, decodeErr = unwrap(response, "create record for cleanup")
  if decodeErr then return nil, decodeErr end
  if type(payload) == "table" and payload.id ~= nil then
    return delete_by_id(ctx, payload.id)
  end
  return true
end

return plugin
