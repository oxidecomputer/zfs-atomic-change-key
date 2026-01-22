-- Dynamically generated change-key script (no properties)
-- Parameters are embedded to avoid exposing key in process arguments

local dataset = "{dataset}"
local new_key = "{hex_key}"
local SUCCESS = "{success_marker}"
local ERROR = "{error_marker}"
local err

-- Verify dataset exists
if not zfs.exists(dataset) then
    return {{
        [ERROR] = "Dataset does not exist: " .. dataset
    }}
end

-- Change the encryption key (format is "hex" for hex-encoded key)
err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    return {{
        [ERROR] = "Failed to change key",
        error_code = err
    }}
end

return {{
    [SUCCESS] = true,
    dataset = dataset
}}
