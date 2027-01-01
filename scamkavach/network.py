"""Find groups of cases that are connected, directly or through other cases.

If case A shares an account with B, and B shares a phone number with C, then A and C
belong to one network although they have nothing in common with each other.

Only exact shared details count (phone, UPI ID, link, email, bank account, UTR).
Similar wording does not: unrelated scammers copy the same scripts.
A shared detail is a lead to verify, not proof that the same people are behind both cases.
"""
from collections import defaultdict
from typing import Dict, Iterable, List, Tuple


def find_networks(rows: Iterable[Tuple[str, str, str, str]]) -> List[dict]:
    """rows: (case_id, indicator_type, match_key, preview). Returns the largest network first.

    Each network: {"cases": [ids], "shared": [{"type", "key", "preview", "cases"}]}.
    """
    users: Dict[tuple, set] = defaultdict(set)
    previews = {}
    for case_id, kind, key, preview in rows:
        users[(kind, key)].add(case_id)
        previews[(kind, key)] = preview

    parent: Dict[str, str] = {}

    def root(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    shared = {k: sorted(v) for k, v in users.items() if len(v) > 1}
    for cases in shared.values():
        for other in cases[1:]:
            parent[root(other)] = root(cases[0])

    groups: Dict[str, dict] = {}
    for (kind, key), cases in shared.items():
        g = groups.setdefault(root(cases[0]), {"cases": set(), "shared": []})
        g["cases"].update(cases)
        g["shared"].append({"type": kind, "key": key, "preview": previews[(kind, key)], "cases": cases})
    for g in groups.values():
        g["cases"] = sorted(g["cases"])
        g["shared"].sort(key=lambda s: (-len(s["cases"]), s["type"], s["preview"]))
    return sorted(groups.values(), key=lambda g: (-len(g["cases"]), g["cases"]))


SAME_UTR = "same payment reference (UTR)"
SAME_MESSAGE = "same message or screenshot"
MAX_DRAWN = 40          # more boxes than this cannot be read


def possible_repeats(network: dict, evidence: Dict[str, List[str]]) -> Tuple[List[dict], int]:
    """Cases that may be one complaint saved more than once, and the case count if each is counted once.

    evidence: case_id -> hashes of its message and screenshot. Returns ([{"why", "cases"}], count).
    Only a hint: scammers also send one message to many people.
    """
    groups = [{"why": SAME_UTR, "cases": s["cases"]} for s in network["shared"] if s["type"] == "UTRs"]
    by_hash = defaultdict(set)
    for case_id in network["cases"]:
        for h in evidence.get(case_id, []):
            by_hash[h].add(case_id)
    for cases in sorted({tuple(sorted(c)) for c in by_hash.values() if len(c) > 1}):
        groups.append({"why": SAME_MESSAGE, "cases": list(cases)})
    joined = find_networks((c, "repeat", str(n), "") for n, g in enumerate(groups) for c in g["cases"])
    return groups, len(network["cases"]) - sum(len(j["cases"]) - 1 for j in joined)


def part_to_draw(network: dict, limit: int = MAX_DRAWN) -> dict:
    """The network, or its best connected cases when there are too many to draw."""
    if len(network["cases"]) <= limit:
        return network
    links = defaultdict(int)
    for s in network["shared"]:
        for c in s["cases"]:
            links[c] += 1
    keep = set(sorted(network["cases"], key=lambda c: (-links[c], c))[:limit])
    shared = [{**s, "cases": [c for c in s["cases"] if c in keep]} for s in network["shared"]]
    return {"cases": sorted(keep), "shared": [s for s in shared if s["cases"]]}


_ONE = {"Links": "Link", "Phone numbers": "Phone", "UPI IDs": "UPI ID", "Emails": "Email",
        "Bank accounts": "Account", "UTRs": "UTR"}


def _quote(text) -> str:
    return '"' + str(text).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def network_dot(network: dict, labels: Dict[str, str] = None) -> str:
    """Graphviz drawing: boxes are cases, ovals are the details they share."""
    labels = labels or {}
    lines = ["graph {", 'layout=neato; overlap=false; splines=true; bgcolor="transparent";',
             'node [fontname="Arial", fontsize=11, style=filled, color="#8A94A0"]; edge [color="#8A94A0"];']
    for c in network["cases"]:
        lines.append(f'{_quote("case " + c)} [shape=box, fillcolor="#FFFFFF", fontcolor="#262B33", label={_quote(labels.get(c, c))}];')
    for n, s in enumerate(network["shared"]):
        lines.append(f'{_quote(f"detail {n}")} [shape=ellipse, fillcolor="#A47A36", fontcolor="#FFFFFF", '
                     f'label={_quote(_ONE.get(s["type"], s["type"]) + ": " + s["preview"])}];')
        lines += [f'{_quote("case " + c)} -- {_quote(f"detail {n}")};' for c in s["cases"]]
    return "\n".join(lines + ["}"])
