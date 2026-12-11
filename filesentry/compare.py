"""Compare two snapshots and decide which changes matter."""
import os
import re
import stat
from dataclasses import dataclass, field

from .watchlist import NORMAL_SETUID, SYSTEM_BIN, TEMP, WEB_CODE, in_any, persistence

SUSPICIOUS = [
    (re.compile(r"(curl|wget)[^|;\n]*\|\s*(ba|z|da)?sh\b"), "downloads a script and runs it"),
    (re.compile(r"base64\s+(-d|--decode)"), "decodes hidden base64 content"),
    (re.compile(r"/dev/(tcp|udp)/"), "opens a raw network connection (reverse shell pattern)"),
    (re.compile(r"\b(nc|ncat|netcat)\b[^\n]*\s-[a-z]*e\s"), "netcat running a program for a remote user"),
    (re.compile(r"\bbash\s+-i\b"), "interactive shell, often wired to a remote connection"),
    (re.compile(r"python[0-9.]*\s+-c\s+['\"][^\n]*socket"), "Python one-liner opening a socket"),
    (re.compile(r"(?m)(?:^\s*|^(?:\S+\s+){5}(?:\w+\s+)?|^@\w+\s+(?:\w+\s+)?|ExecStart=|ExecStartPre=|Exec=|RUN\+=\"?|\b(?:sh|bash|nohup|exec|source)\s+(?:-c\s+)?['\"]?|[;&|]\s*)(?:/bin/sh -c )?['\"]?(?:/tmp|/dev/shm|/var/tmp)/[\w.$-]"),
     "runs something from a temp folder"),
    (re.compile(r"\bchattr\s+\+i\b"), "makes a file impossible to delete"),
]
WEBSHELL = re.compile(r"(?i)\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*[^)\n]{0,200}?\$_(GET|POST|REQUEST|COOKIE|SERVER)"
                      r"|base64_decode\s*\(\s*\$_|Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter")
COMPRESSED_MAGIC = ("1f8b", "fd377a585a00", "28b52ffd", "425a68", "504b0304", "377abcaf271c", "89504e47", "ffd8ff", "25504446")
RANSOM_NOTE = re.compile(r"(?i)(decrypt|restore|recover|ransom|how[_ -]?to).*(files?|data)?.*\.(txt|html?|hta)$|^readme[^/]*\.(txt|html?)$")
SYSTEM_DIRS = ("bin/", "sbin/", "usr/", "lib/", "lib64/", "etc/", "boot/", "opt/", "var/lib/")


@dataclass
class Finding:
    severity: str
    kind: str
    path: str
    title: str
    technique: str = ""
    technique_name: str = ""
    evidence: str = ""
    next_step: str = ""
    examples: list = field(default_factory=list)


def read_text(root, rel, limit=200_000):
    try:
        with open(os.path.join(root, rel), "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def suspicious(text):
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    return [why for rx, why in SUSPICIOUS if rx.search(text)]


def passwd_accounts(text):
    acc = {}
    for line in text.splitlines():
        p = line.split(":")
        if len(p) >= 7 and not line.startswith("#"):
            acc[p[0]] = {"uid": p[2], "shell": p[6]}
    return acc


def is_exec(rec):
    return bool(rec.get("mode", 0) & 0o111)


def high_entropy_unknown(rec):
    return rec.get("entropy", 0) >= 7.2 and not str(rec.get("magic", "")).startswith(COMPRESSED_MAGIC)


def compare(old, new, root, prev_text=None):
    """old/new: snapshots from snapshot.take; root: the live folder new was taken from (to read changed files).
    prev_text: optional dict rel->old content for persistence files (kept in the baseline) to show what was added."""
    prev_text = prev_text or old.get("text", {})
    of, nf = old["files"], new["files"]
    added = sorted(set(nf) - set(of))
    removed = sorted(set(of) - set(nf))
    changed = sorted(p for p in set(of) & set(nf) if of[p].get("sha256") != nf[p].get("sha256") or of[p].get("link") != nf[p].get("link"))
    perm = sorted(p for p in set(of) & set(nf) if (of[p].get("mode"), of[p].get("uid")) != (nf[p].get("mode"), nf[p].get("uid")))
    out = []
    pkg_update = any(p.startswith(("var/lib/dpkg/", "var/lib/rpm/", "var/lib/pacman/", "var/lib/apk/")) for p in changed + added)

    def new_lines(rel):
        now = read_text(root, rel)
        before = set(prev_text.get(rel, "").splitlines())
        return [l for l in now.splitlines() if l.strip() and l not in before], now

    # 1. persistence places
    for rel in added + changed:
        hit = persistence(rel)
        if not hit:
            continue
        tid, tname, why = hit
        lines, now = new_lines(rel)
        sus = suspicious("\n".join(lines) if rel in changed else now)
        is_new = rel in added
        sev = "high" if (is_new or sus) else "medium"
        evidence = f"{'New file' if is_new else 'Changed'}: {why}."
        if rel.startswith("var/www"):
            if WEBSHELL.search(now):
                sev, evidence = "high", "Web page code that runs commands sent in a web request (web shell pattern)."
            elif not is_new:
                sev = "low"
                evidence = "A web page's code changed. Normal after a site update; check if nobody deployed today."
            else:
                sev = "medium"
                evidence = "New code file in the web folder. Normal after a deploy; check if nobody deployed today."
        if rel == "etc/passwd":
            before = passwd_accounts(prev_text.get(rel, ""))
            after = passwd_accounts(now)
            newacc = [a for a in after if a not in before]
            root_like = [a for a, v in after.items() if v["uid"] == "0" and a != "root"]
            if root_like:
                sev, evidence = "high", f"Account(s) with root's user id 0: {', '.join(root_like)}."
            elif newacc:
                sev = "medium"
                evidence = f"New account(s): {', '.join(newacc)}."
                tid, tname = "T1136.001", "Create Account: Local Account"
            else:
                sev, evidence = "low", "Account details changed (for example a shell or a name)."
        if rel.startswith("etc/sudoers") and re.search(r"NOPASSWD:\s*ALL", "\n".join(lines) if not is_new else now):
            sev, evidence = "high", "Someone can now act as root with no password (NOPASSWD: ALL)."
        if rel == "etc/ld.so.preload":
            sev = "high"
        if rel.endswith("authorized_keys"):
            n = len([l for l in lines if not l.startswith("#")])
            evidence = f"{n} new key(s) allowed to sign in." if n else "Keys removed or reordered."
            sev = "high" if n else "low"
        if pkg_update and rel.startswith(("lib/", "usr/lib/")) and not sus:
            sev, evidence = "low", evidence + " It came with a package update, which is where packages put their services."
        if sus:
            evidence += " New content " + "; ".join(sus) + "."
        out.append(Finding(sev, "persistence", rel, f"{tname.split(': ')[-1]}: {'new file' if is_new else 'changed'} {rel}", tid, tname, evidence,
                           "Check who made this change and when. If nobody on your side did, treat the machine as compromised."))

    # 2. setuid and permissions
    for rel in added + perm:
        rec = nf[rel]
        oldrec = of.get(rel, {})
        if rec.get("mode", 0) & stat.S_ISUID and not oldrec.get("mode", 0) & stat.S_ISUID:
            name = os.path.basename(rel)
            sev = "medium" if name in NORMAL_SETUID else "high"
            out.append(Finding(sev, "setuid", rel, f"Program now runs as its owner{' (root)' if rec.get('uid') == 0 else ''} for anyone: {rel}", "T1548.001",
                               "Abuse Elevation Control Mechanism: Setuid and Setgid",
                               "The setuid bit was " + ("set on a new file." if rel in added else "added to an existing file."),
                               "Remove the bit with chmod u-s unless a package you trust installed it."))
        elif rec.get("mode", 0) & 0o002 and rel.startswith(SYSTEM_DIRS) and not oldrec.get("mode", 0) & 0o002 and "link" not in rec:
            out.append(Finding("medium", "permissions", rel, f"System file anyone can now change: {rel}", "T1222.002",
                               "File and Directory Permissions Modification: Linux and Mac", "World-writable bit added.",
                               "Remove it with chmod o-w."))

    # 3. system programs
    bins = [p for p in changed if in_any(p, SYSTEM_BIN)]
    if bins:
        if pkg_update:
            out.append(Finding("low", "system-programs", bins[0], f"{len(bins)} system program(s) changed with a package update",
                               evidence="The package database changed at the same time, which is what an update looks like.",
                               next_step="Nothing to do if you updated packages.", examples=bins[:10]))
        else:
            for p in bins:
                out.append(Finding("high", "system-programs", p, f"System program changed outside a package update: {p}", "T1554",
                                   "Compromise Host Software Binary", "The file's hash changed but the package database did not.",
                                   "Compare with the package's own copy (for example `debsums` or `rpm -V`).", []))

    # 4. programs dropped in temp folders
    for p in added:
        if in_any(p, TEMP) and (is_exec(nf[p]) or str(nf[p].get("magic", "")).startswith("7f454c46")):
            hidden = os.path.basename(p).startswith(".")
            out.append(Finding("high" if hidden else "medium", "temp-program", p, f"Program dropped in a temp folder: {p}", "T1105",
                               "Ingress Tool Transfer", ("Hidden, " if hidden else "") + "executable file in a folder anyone can write to.",
                               "Find which process wrote it and whether it is running."))

    # 5. logs cleared
    for p in changed + removed:
        if not p.startswith("var/log/") or p.endswith((".gz", ".xz", ".zst")) or re.search(r"\.\d+$", p):
            continue
        rotated = any(q.startswith(p + ".") for q in added + changed)
        shrank = p in removed or nf.get(p, {}).get("size", 0) < of[p].get("size", 0)
        if shrank and not rotated:
            out.append(Finding("medium", "logs", p, f"Log emptied or deleted without being rotated: {p}", "T1070.002",
                               "Indicator Removal: Clear Linux or Mac System Logs",
                               f"Was {of[p].get('size', 0):,} bytes, now " + ("gone" if p in removed else f"{nf[p]['size']:,} bytes") + ".",
                               "Check your central log copy, if you have one, for what was removed."))

    # 6. ransomware-style burst: many user files turned into random-looking data
    stems_removed = {}
    for p in removed:
        stems_removed.setdefault(os.path.dirname(p), set()).add(os.path.basename(p))
    encrypted = []
    for p in changed:
        if p.startswith(SYSTEM_DIRS) or p.startswith("var/log/"):
            continue
        if high_entropy_unknown(nf[p]) and of[p].get("entropy", 8) < 6.5:
            encrypted.append(p)
    for p in added:
        d, b = os.path.dirname(p), os.path.basename(p)
        if high_entropy_unknown(nf[p]) and any(b.startswith(r + ".") for r in stems_removed.get(d, ())):
            encrypted.append(p)
    notes = [p for p in added if RANSOM_NOTE.search(os.path.basename(p))]
    if len(encrypted) >= 10:
        exts = {}
        for p in encrypted:
            e = os.path.splitext(p)[1]
            exts[e] = exts.get(e, 0) + 1
        top = max(exts, key=exts.get)
        out.append(Finding("high", "ransomware", os.path.commonpath(encrypted) or "/", f"{len(encrypted)} files turned into random-looking data",
                           "T1486", "Data Encrypted for Impact",
                           f"Readable files became unreadable, high-randomness data with no known file header. Most common ending: {top or '(unchanged)'}."
                           + (f" {len(notes)} possible ransom note(s) appeared." if notes else ""),
                           "Disconnect the machine from the network now, do not pay, and restore from an offline backup.",
                           (encrypted[:5] + notes[:3])))
    return out, {"added": len(added), "removed": len(removed), "changed": len(changed), "permissions": len(perm),
                 "files_before": len(of), "files_after": len(nf)}


def audit(snap, root):
    """One look at the machine as it is now, with no baseline: odd setuid programs, system files anyone can change,
    and persistence places whose content looks like an attacker's."""
    out = []
    for rel, rec in sorted(snap["files"].items()):
        if "link" in rec:
            continue
        mode = rec.get("mode", 0)
        if mode & stat.S_ISUID and os.path.basename(rel) not in NORMAL_SETUID:
            out.append(Finding("medium", "setuid", rel, f"Uncommon setuid program: {rel}", "T1548.001",
                               "Abuse Elevation Control Mechanism: Setuid and Setgid",
                               "Runs as its owner for anyone, and is not on the list of usual setuid programs.",
                               "Check which package installed it (dpkg -S or rpm -qf)."))
        if mode & 0o002 and rel.startswith(SYSTEM_DIRS) and not (mode & 0o1000):
            out.append(Finding("medium", "permissions", rel, f"System file anyone can change: {rel}", "T1222.002",
                               "File and Directory Permissions Modification: Linux and Mac", "World-writable.", "chmod o-w"))
        if in_any(rel, TEMP) and (mode & 0o111 or str(rec.get("magic", "")).startswith("7f454c46")):
            out.append(Finding("medium", "temp-program", rel, f"Program in a temp folder: {rel}", "T1105", "Ingress Tool Transfer",
                               "Executable file in a folder anyone can write to.", "Check what it is and who put it there."))
    for rel, text in sorted(snap.get("text", {}).items()):
        hit = persistence(rel)
        sus = suspicious(text)
        if rel.startswith("var/www") and WEBSHELL.search(text):
            sus = ["runs commands sent in a web request"]
        if hit and sus:
            out.append(Finding("high", "persistence", rel, f"Suspicious content in {rel}", hit[0], hit[1], "; ".join(sus) + ".",
                               "Read the file. If nobody on your side wrote this, treat the machine as compromised."))
        if rel == "etc/passwd":
            extra = [a for a, v in passwd_accounts(text).items() if v["uid"] == "0" and a != "root"]
            if extra:
                out.append(Finding("high", "persistence", rel, "Extra account with root's user id", "T1136.001",
                                   "Create Account: Local Account", ", ".join(extra), "Find out who created it."))
        if rel.startswith("etc/sudoers") and re.search(r"(?m)^[^#]*NOPASSWD:\s*ALL", text):
            out.append(Finding("medium", "persistence", rel, f"Passwordless root rule in {rel}", "T1548.003",
                               "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "NOPASSWD: ALL", "Check it is intended."))
    return out
