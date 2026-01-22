-- Dynamically generated change-key script with rollback support
-- Parameters are embedded to avoid exposing key in process arguments

local dataset = "{dataset}"
local new_key = "{new_key}"
local keyformat = "{keyformat}"
local SUCCESS = "{success_marker}"
local ERROR = "{error_marker}"

local props = {properties_lua}

-- Verify dataset exists
if not zfs.exists(dataset) then
    return {{
        [ERROR] = "Dataset does not exist: " .. dataset
    }}
end

-- Verify dataset is ready for key change using zfs.check.change_key
-- This validates in one call that the dataset is:
-- 1. Encrypted (not encryption=off)
-- 2. An encryption root (not inheriting encryption from parent)
-- 3. Has its key loaded (keystatus=available)
-- Note: zfs.get_prop doesn't reliably expose encryption properties in channel
-- programs, so we use zfs.check.change_key instead.
local check_err = zfs.check.change_key(dataset, new_key, keyformat)
if check_err ~= 0 then
    return {{
        [ERROR] = "Dataset is not ready for key change (not encrypted, not an encryption root, or key not loaded): " .. dataset,
        error_code = check_err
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
local err = zfs.sync.change_key(dataset, new_key, keyformat)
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
