"""A candidate group that claims more sites than its rule has members names
none of them (the MIPS ``gp``-prologue wrapper rule that fires at every
function of a PIC binary)."""

from types import SimpleNamespace

from stelftools.match import MAX_ALIASES, MAX_OBJFILES
from stelftools.match.heuristics.unique_site import drop_overfull_groups
from stelftools.match.yara import rule_members, rule_sites


def _rule(aliases, objfiles, offsets):
    meta = (("aliases", ", ".join(aliases)), ("type", "func"), ("size", "24"))
    if objfiles is not None:
        meta += (("objfiles", ", ".join(objfiles)),)
    matches = [SimpleNamespace(offset=o, length=24) for o in offsets]
    return SimpleNamespace(metadata=meta, patterns=[SimpleNamespace(matches=matches)])


def _entry(names, size=24):
    return {"names": list(names), "size": size, "detected": True, "category": "library function"}


def test_members_is_the_larger_list_and_a_capped_list_is_unbounded():
    assert rule_members({"aliases": "__GI_strcpy, strcpy", "objfiles": "strcpy@libc.a"}) == 2
    assert rule_members({"aliases": "read_int", "objfiles": "a@libc.a, b@libc.a, c@libc.a"}) == 3
    assert rule_members({"aliases": "two_way_long_needle"}) == 1
    capped = ", ".join("o%d@libc.a" % i for i in range(MAX_OBJFILES))
    assert rule_members({"aliases": "elf_machine_matches_host", "objfiles": capped}) is None
    many = ", ".join("f%d" % i for i in range(MAX_ALIASES))
    assert rule_members({"aliases": many, "objfiles": "x@libc.a"}) is None


def test_rule_sites_counts_call_targets_only_and_pools_same_named_rules():
    symtab = [(0x100, 0x1000, 0x10000000)]
    rules = [
        _rule(["lcong48", "srand48"], ["lcong48@libc.a", "srand48@libc.a"], [0x200, 0x300, 0x400, 0x500]),
        _rule(["needle"], ["strstr@libc.a"], [0x600]),
        _rule(["needle"], ["strcasestr@libc.a"], [0x700]),
    ]
    entries = {0x10000200, 0x10000300, 0x10000400, 0x10000600, 0x10000700}
    got = rule_sites(rules, symtab, entries)
    assert got[frozenset(["lcong48", "srand48"])] == (2, {0x10000200, 0x10000300, 0x10000400})
    assert got[frozenset(["needle"])] == (2, {0x10000600, 0x10000700})


def test_overfull_group_is_deleted_and_bounded_groups_stay():
    wrapper = ["__cxa_atexit", "lcong48", "srand48"]
    functions = {
        # three names, one table site: the pattern also matched three other
        # call targets a longer rule took first, so it stands for nothing
        0x100: _entry(wrapper),
        # one static helper built into three objects, three sites
        0x200: _entry(["read_int"], 164),
        0x300: _entry(["read_int"], 164),
        0x400: _entry(["read_int"], 164),
        # a group the generator's caps left unbounded
        0x500: _entry(["strtol", "strtoul"]),
        0x600: _entry(["strtol", "strtoul"]),
        # a group no rule reported (merged names): kept
        0x700: _entry(["a", "b"]),
    }
    sites = {
        frozenset(wrapper): (3, {0x100, 0x110, 0x120, 0x130}),
        frozenset(["read_int"]): (3, {0x200, 0x300}),
        frozenset(["strtol", "strtoul"]): (None, {0x500, 0x600, 0x800}),
    }
    out = drop_overfull_groups(functions, sites)
    assert sorted(out) == [0x200, 0x300, 0x400, 0x500, 0x600, 0x700]
