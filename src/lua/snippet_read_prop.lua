
-- Read current value of {name}
local val_{var} = zfs.get_prop(dataset, "{name}")
if val_{var} ~= "-" then
    saved_props["{name}"] = val_{var}
end
