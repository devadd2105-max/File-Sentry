"""Score File-Sentry on practice machines. Each day starts from a fresh machine, takes a baseline, applies a day of
normal work (and on attack days one attack), then checks. Seeds 1-57 were used while writing the rules (3 per attack);
seeds 1001-1190 (10 per attack) and normal days 5001-5200 are held out."""
import json
import random
import sys
import tempfile
from collections import Counter, defaultdict

from . import compare, simulate, snapshot

NAMES = sorted(simulate.ATTACKS)


def one_day(seed, attack=None):
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory() as root:
        simulate.build(root, seed)
        base = snapshot.take(root)
        did = simulate.normal_day(root, rng)
        if attack:
            simulate.attack(root, attack, rng)
        now = snapshot.take(root)
        findings, stats = compare.compare(base, now, root)
    return findings, did


def attack_days(seeds):
    caught, total, missed = Counter(), Counter(), defaultdict(list)
    for s in seeds:
        name = NAMES[s % len(NAMES)]
        fs, did = one_day(s, name)
        want = simulate.ATTACKS[name]
        ok = any(f.technique == want and f.severity in ("high", "medium") for f in fs)
        total[name] += 1
        caught[name] += ok
        if not ok:
            missed[name].append({"seed": s, "same day": did})
    return {"days": sum(total.values()), "caught": f"{sum(caught.values())}/{sum(total.values())}",
            "by_attack": {n: f"{caught[n]}/{total[n]}" for n in NAMES}, "missed": dict(missed)}


def normal_days(seeds):
    sev, kinds, days_high, days_med = Counter(), Counter(), 0, 0
    for s in seeds:
        fs, _ = one_day(s)
        sev.update(f.severity for f in fs)
        kinds.update(f"{f.severity}:{f.kind}" for f in fs if f.severity != "low")
        days_high += any(f.severity == "high" for f in fs)
        days_med += any(f.severity == "medium" for f in fs)
    return {"days": len(seeds), "days_with_high": days_high, "days_with_medium": days_med, "findings": dict(sev), "kinds": dict(kinds)}


SPLITS = {"dev": (range(1, 58), range(1, 41)), "heldout": (range(1001, 1191), range(5001, 5201))}

if __name__ == "__main__":
    a, n = SPLITS[(sys.argv[1:] or ["dev"])[0]]
    print(json.dumps({"attack_days": attack_days(a), "normal_days": normal_days(n)}, indent=1))
