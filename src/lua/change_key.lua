
-- Change the encryption key (format is "hex" for hex-encoded key)
err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    return {{
        [ERROR] = "Failed to change key",
        error_code = err
    }}
end
