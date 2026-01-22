
-- Verify dataset exists
if not zfs.exists(dataset) then
    return {{
        [ERROR] = "Dataset does not exist: " .. dataset
    }}
end
