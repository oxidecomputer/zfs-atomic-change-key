{indent}if saved_props["{name}"] then
{indent}    zfs.sync.set_prop(dataset, "{name}", saved_props["{name}"])
{indent}end
