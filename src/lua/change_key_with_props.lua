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
local saved_props = {{}}
for _, prop in ipairs(props) do
    local val = zfs.get_prop(dataset, prop.name)
    if val ~= "-" then
        saved_props[prop.name] = val
    end
end

-- Phase 2: Set all properties to new values
for i, prop in ipairs(props) do
    local err = zfs.sync.set_prop(dataset, prop.name, prop.value)
    if err ~= 0 then
        -- Rollback properties set so far (best effort)
        for j = 1, i - 1 do
            if saved_props[props[j].name] then
                zfs.sync.set_prop(dataset, props[j].name, saved_props[props[j].name])
            end
        end
        return {{ [ERROR] = "Failed to set " .. prop.name, error_code = err }}
    end
end

-- Phase 3: Change the encryption key (point of no return)
local err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    -- Key change failed - rollback all properties (best effort)
    for _, prop in ipairs(props) do
        if saved_props[prop.name] then
            zfs.sync.set_prop(dataset, prop.name, saved_props[prop.name])
        end
    end
    return {{
        [ERROR] = "Failed to change key",
        error_code = err
    }}
end

return {{
    [SUCCESS] = true,
    dataset = dataset
}}
