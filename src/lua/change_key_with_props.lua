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

-- Verify dataset is encrypted
local encryption = zfs.get_prop(dataset, "encryption")
if encryption == "off" then
    return {{
        [ERROR] = "Dataset is not encrypted: " .. dataset
    }}
end

-- Verify this dataset is an encryption root (not inheriting encryption)
local encroot = zfs.get_prop(dataset, "encryptionroot")
if encroot ~= dataset then
    return {{
        [ERROR] = "Dataset is not an encryption root (inherits from " .. encroot .. "): " .. dataset
    }}
end

-- Verify the encryption key is loaded
local keystatus = zfs.get_prop(dataset, "keystatus")
if keystatus ~= "available" then
    return {{
        [ERROR] = "Encryption key is not loaded (keystatus=" .. keystatus .. "): " .. dataset
    }}
end

-- Phase 1: Read current property values for potential rollback
-- Note: zfs.get_prop returns two values: (value, source)
-- - value is nil for unset properties (not "-" like CLI)
-- - source is the dataset name where the property was set, or nil if unset
-- We track three states: unset, inherited (source != current dataset), local
local saved_props = {{}}
local was_unset = {{}}
local was_inherited = {{}}
for _, prop in ipairs(props) do
    local val, source = zfs.get_prop(dataset, prop.name)
    if val == nil then
        -- Property is not set on this dataset or any ancestor
        was_unset[prop.name] = true
    elseif source ~= dataset then
        -- Property is inherited from an ancestor (source is the ancestor's name)
        was_inherited[prop.name] = true
    else
        -- Property is locally set on this dataset
        saved_props[prop.name] = val
    end
end

-- Rollback helper: restore properties from saved_props (best effort)
-- For properties that were previously unset OR inherited, use inherit.
-- For properties that were locally set, restore the original value.
local function rollback(up_to_index)
    for j = 1, up_to_index do
        local name = props[j].name
        if was_unset[name] or was_inherited[name] then
            -- Property was unset or inherited; use inherit to restore that state
            zfs.sync.inherit(dataset, name)
        elseif saved_props[name] then
            -- Property had a local value; restore it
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
