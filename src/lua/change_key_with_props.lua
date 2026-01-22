-- Dynamically generated change-key script with rollback support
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

-- Phase 1: Read current property values for potential rollback
local saved_props = {{}}
{read_properties_code}
-- Phase 2: Set all properties to new values
{set_properties_code}
-- Phase 3: Change the encryption key (point of no return)
err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    -- Key change failed - rollback all properties (best effort)
{rollback_code}
    return {{
        [ERROR] = "Failed to change key",
        error_code = err
    }}
end

return {{
    [SUCCESS] = true,
    dataset = dataset
}}
