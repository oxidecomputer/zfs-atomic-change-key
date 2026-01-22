
-- Set property: {name}
err = zfs.sync.set_prop(dataset, "{name}", "{value}")
if err ~= 0 then
    -- Rollback properties set so far (best effort)
{rollback_already_set}
    return {{{{ [ERROR] = "Failed to set {name}", error_code = err }}}}
end
