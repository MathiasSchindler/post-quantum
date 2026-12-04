# Retain the compiler's registrar in ordinary text and hand off its single
# Mach-O initializer slot to our explicit startup call list.
function fail(message) {
    print "ASan initializer: " message " in " FILENAME > "/dev/stderr"
    failed = 1
    exit 1
}

/^[ \t]*\.section[ \t]+__DATA,__mod_init_func,mod_init_funcs([ \t]|$)/ {
    if (section++) fail("multiple initializer sections")
    in_table = 1
    next
}
in_table && /^[ \t]*\.p2align[ \t]/ && !entry { next }
in_table && /^[ \t]*\.quad[ \t]/ {
    if (entry++ || $2 != "_asan.module_ctor") fail("unexpected initializer")
    next
}
in_table { in_table = 0 }

# Padded strings must stay regular data: coalescing them drops redzones.
/^[ \t]*\.section[ \t]+__TEXT,__asan_cstring([ \t]|$)/ {
    print "\t.section\t__TEXT,__const"
    next
}

/^_asan\.module_ctor:/ {
    if (ctor++) fail("multiple compiler registrars")
    print "\t.globl\t" alias
    print alias ":"
}
{ print }

END {
    if (!failed && (section != 1 || entry != 1 || ctor != 1))
        fail("expected one compiler registrar and initializer slot")
}
