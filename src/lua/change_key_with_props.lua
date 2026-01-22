-- Dynamically generated change-key script with rollback support
-- Parameters are embedded to avoid exposing key in process arguments

local dataset = "{dataset}"
local new_key = "{hex_key}"
local SUCCESS = "{success_marker}"
local ERROR = "{error_marker}"

local props = {properties_lua}

-- Verify dataset exists
if not zfs.exists(dataset) then
    return {{
        [ERROR] = "Dataset does not exist: " .. dataset
    }}
end

-- Phase 1: Read current property values for potential rollback
-- Note: zfs.get_prop returns nil for unset properties (not "-" like CLI)
-- We use a marker table to distinguish "was nil" from "not saved yet"
local saved_props = {{}}
local was_unset = {{}}
for _, prop in ipairs(props) do
    local val = zfs.get_prop(dataset, prop.name)
    if val == nil then
        was_unset[prop.name] = true
    else
        saved_props[prop.name] = val
    end
end

-- Rollback helper: restore properties from saved_props (best effort)
-- For properties that were previously unset, use inherit to remove them.
local function rollback(up_to_index)
    for j = 1, up_to_index do
        local name = props[j].name
        if was_unset[name] then
            -- Property was unset before; use inherit to remove it
            zfs.sync.inherit(dataset, name)
        elseif saved_props[name] then
            -- Property had a value; restore it
            zfs.sync.set_prop(dataset, name, saved_props[name])
        end
    end
end

-- Phase 2: Set all properties to new values
for i, prop in ipairs(props) do
    local err = zfs.sync.set_prop(dataset, prop.name, prop.value)
    if err ~= 0 then
        rollback(i - 1)
        return {{ [ERROR] = "Failed to set " .. prop.name, error_code = err }}
    end
end

-- Phase 3: Change the encryption key (point of no return)
local err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    rollback(#props)
    return {{
        [ERROR] = "Failed to change key",
        error_code = err
    }}
end

return {{
    [SUCCESS] = true,
    dataset = dataset
}}
