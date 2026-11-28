"""Drop candidate groups that claim more sites than a static link can hold.

A static link pulls an archive member in at most once, so a rule names at
most one function per alias or per defining object (``rule_members``).
Position-independent MIPS code masks a whole instruction at each GOT
reference, which leaves a short call wrapper with no identity of its own:
its rule is the ``gp`` prologue and wildcards, and every function of the
binary matches it. Such a group names no function, and the direct call
targets its pattern matches count it out even where a longer rule took the
site first. The price is a real function among the sites losing its name; a
name that is missing is a gap, a name that is wrong is a false lead.

:func:`drop_overfull_groups` always runs, before the heuristics that pick
one member per site assume the sites are members at all.
:func:`drop_multi_site_groups` is the stricter opt-in per signature
(``unique_site_only`` in the cfg JSON): a group firing at more than one
address is reset to the unmatched shape `merge_nomatch_functions` gives a
bare call target.
"""

from collections import Counter


def _group(info):
    return frozenset(n for n in info.get('names') or [] if n)


def drop_overfull_groups(functions, rule_sites):
    """Delete every entry of a group whose sites outnumber its members.

    ``rule_sites`` is :func:`stelftools.match.yara.rule_sites`: per group,
    the member count (``None``: unbounded) and the call targets the
    pattern matched; the table's own entries for the group count as sites
    too, since a function need not be called directly.
    """
    sites = {}
    for addr, info in functions.items():
        group = _group(info)
        if group:
            sites.setdefault(group, set()).add(addr)
    for group, addrs in sites.items():
        members, matched = rule_sites.get(group, (None, ()))
        if members is not None and len(addrs | set(matched)) > members:
            for addr in addrs:
                del functions[addr]
    return functions


def drop_multi_site_groups(functions):
    sites = Counter(_group(info) for info in functions.values() if _group(info))
    for info in functions.values():
        group = _group(info)
        if group and sites[group] > 1:
            info.update({'names': [''], 'size': 0, 'detected': True, 'category': 'unmatch'})
    return functions
