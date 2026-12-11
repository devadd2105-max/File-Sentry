"""file-sentry: notice the file changes attackers make to stay on a Linux machine.

  python3 -m filesentry baseline ROOT -o baseline.json.gz     # record how things are now
  python3 -m filesentry check ROOT baseline.json.gz [--format text|md|json|html|alerts]
  python3 -m filesentry audit ROOT                            # one look, no baseline needed
  python3 -m filesentry simulate FOLDER [--attack NAME]       # practice machine, with one attack after the baseline
  python3 -m filesentry evaluate dev|heldout
  python3 -m filesentry hard
"""
import argparse
import json
import os
import random
import socket
import sys

from . import compare, evaluate, hard_cases, report, simulate, snapshot

LEVEL = {"high": 0, "medium": 1, "low": 2}


def emit(fs, stats, fmt):
    if fmt == "alerts":
        sys.stdout.write(report.as_alerts(fs, host=socket.gethostname()))
    else:
        sys.stdout.write(report.FORMATS[fmt](fs, stats))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="file-sentry", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline")
    b.add_argument("root")
    b.add_argument("-o", "--out", default="baseline.json.gz")
    c = sub.add_parser("check")
    c.add_argument("root")
    c.add_argument("baseline")
    c.add_argument("--format", default="text", choices=list(report.FORMATS) + ["alerts"])
    c.add_argument("--fail-on", default="high", choices=["high", "medium", "low", "none"])
    a = sub.add_parser("audit")
    a.add_argument("root")
    a.add_argument("--format", default="text", choices=list(report.FORMATS) + ["alerts"])
    s = sub.add_parser("simulate")
    s.add_argument("folder")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--attack", choices=sorted(simulate.ATTACKS))
    e = sub.add_parser("evaluate")
    e.add_argument("split", choices=list(evaluate.SPLITS))
    sub.add_parser("hard")
    x = ap.parse_args(argv)

    if x.cmd == "baseline":
        snap = snapshot.take(x.root)
        snapshot.save(snap, x.out)
        print(f"baseline of {len(snap['files']):,} files written to {x.out}. Keep a copy somewhere the machine cannot change.")
    elif x.cmd == "check":
        fs, stats = compare.compare(snapshot.load(x.baseline), snapshot.take(x.root), x.root)
        emit(fs, stats, x.format)
        if x.fail_on != "none" and any(LEVEL[f.severity] <= LEVEL[x.fail_on] for f in fs):
            return 1
    elif x.cmd == "audit":
        emit(compare.audit(snapshot.take(x.root), x.root), {}, x.format)
    elif x.cmd == "simulate":
        rng = random.Random(x.seed)
        simulate.build(x.folder, x.seed)
        snapshot.save(snapshot.take(x.folder), os.path.join(x.folder + ".baseline.json.gz"))
        did = simulate.normal_day(x.folder, rng)
        if x.attack:
            simulate.attack(x.folder, x.attack, rng)
        print(f"practice machine in {x.folder}, baseline in {x.folder}.baseline.json.gz; "
              f"then a normal day ({', '.join(did) or 'documents and logs'})" + (f" and the '{x.attack}' attack" if x.attack else ""))
    elif x.cmd == "evaluate":
        atk, norm = evaluate.SPLITS[x.split]
        print(json.dumps({"attack_days": evaluate.attack_days(atk), "normal_days": evaluate.normal_days(norm)}, indent=1))
    elif x.cmd == "hard":
        print(hard_cases.render())
    return 0


if __name__ == "__main__":
    sys.exit(main())
