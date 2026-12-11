<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="File-Sentry: what changed since the baseline, and why it matters" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/File-Sentry/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/File-Sentry/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# File-Sentry

File-Sentry notices the file changes attackers make to stay on a Linux machine. Once in, an attacker usually leaves something behind so they can come back: a cron job, a new service, an SSH key, a line in `.bashrc`, a web shell, a setuid copy of a shell. Ransomware leaves its own mark: hundreds of readable files turning into random-looking data at once. File-Sentry records a baseline of every file (hash, size, permissions, owner, and the text of the 40 or so places attackers use), then compares the machine with it and reports what changed, each finding mapped to MITRE ATT&CK. Python 3.10+ with no other packages.

It is the **endpoint** layer of a defence-in-depth set: each tool covers one layer on its own and writes the same alert format (`defence-alert/1`), so a hub can join them.

## What it looks for

| Change | ATT&CK |
|---|---|
| New or changed cron job, at job or systemd timer | T1053.003, T1053.002, T1053.006 |
| New or changed systemd service | T1543.002 |
| New key in `authorized_keys` | T1098.004 |
| Lines added to `.bashrc`, `.profile`, `/etc/profile.d` | T1546.004 |
| `/etc/ld.so.preload` created | T1574.006 |
| New account, or a second account with root's user id 0 | T1136.001 |
| Passwordless sudo rule | T1548.003 |
| Web page code that runs commands from a request | T1505.003 |
| New setuid program | T1548.001 |
| Program dropped in `/tmp`, `/var/tmp` or `/dev/shm` | T1105 |
| Log emptied without being rotated | T1070.002 |
| System program changed outside a package update | T1554 |
| PAM sign-in module changed | T1556.003 |
| Udev rule, XDG autostart entry, `rc.local` | T1546.017, T1547.013, T1037.004 |
| Many readable files turned into random-looking data, ransom notes | T1486 |

Changed persistence files are read line by line, so the report says what was added and whether it downloads and runs a script, opens a raw network connection, runs something from a temp folder or decodes hidden base64. Normal changes are kept quiet: log rotation, package updates (when the package database changes too), gzip and zip backups, site updates and edited documents.

## Try it

```bash
python -m filesentry simulate machine --attack ransomware        # a practice machine, its baseline, then a day with an attack
python -m filesentry check machine machine.baseline.json.gz
python -m filesentry check machine machine.baseline.json.gz --format alerts    # one defence-alert/1 JSON line per finding

sudo python -m filesentry baseline / -o /media/usb/baseline.json.gz   # a real machine; keep the baseline off the machine
sudo python -m filesentry check / /media/usb/baseline.json.gz
sudo python -m filesentry audit /                                     # one look, no baseline

python -m filesentry evaluate heldout
python -m filesentry hard
python -m unittest discover -s tests
```

## Results

`simulate.py` builds a practice Linux machine as a folder (accounts, services, cron, SSH keys, 30+ programs, a PHP site, logs, two users with 120 to 240 documents and photos). Each test day starts from a fresh machine, takes a baseline, then applies a day of normal work chosen at random (log rotation, package updates that change 3 to 15 programs and sometimes add a service, backups, a site update, new documents and photos, a program downloaded to a home folder, one file encrypted by its owner) and, on attack days, one of 19 attacks. Seeds used while writing the rules were kept apart from the held-out seeds, which were run at the end.

| Held-out test | Result |
|---|---|
| Attack days, 19 attacks × 10 | **181 of 190 caught**, with the right ATT&CK technique |
| Normal days | **0 of 200** with a high or medium alert (122 low notes, all package updates) |

All 9 misses were attacks done on the same day as a package update: 7 of 10 PAM-module swaps and 2 of 10 swapped system programs were reported as low, part of the update. That is the main way to slip past it. After the held-out run, a real machine showed that the "runs from a temp folder" rule fired on comments and variable names, so I narrowed it and ran the held-out days again: the result was the same.

**On a real machine.** On this project's own cloud computer (161,667 files), the audit found two things. One was the sandbox's own passwordless sudo rule, which is real and worth knowing. The other was a startup script that only mentioned `/tmp` in a comment, a false alarm that led to the fix above. About 20 minutes of real work later (311 files added and 9 changed), a check found nothing except my own practice machine, which I had left in `/tmp`: it correctly flagged its 40 practice programs as "dropped in a temp folder" and its 4 practice setuid programs as new setuid files.

5,000 damaged inputs to the content checks ran with 0 errors. A very long line of `eval(` once took 4 seconds, so the web-shell pattern now has a length limit (0.1 seconds). Sample reports are in [reports/](reports/).

## Honest limits

`python -m filesentry hard`:

| Case | Attack? | File-Sentry said | Right? |
|---|---|---|---|
| Program swapped, old timestamp put back | yes | high | yes |
| Attacker also edits the baseline file | yes | none | no |
| New service slipped in during a package update | yes | low | no |
| Persistence in a place not on the watch list (fish shell) | yes | none | no |
| Slow ransomware, 5 files a day | yes | none | no |
| Ransomware that skips each file's first 4 KB | yes | none | no |
| Malware that lives only in memory | yes | none | no |
| Admin adds a nightly backup job (harmless) | no | high | no |
| User adds an alias to .bashrc (harmless) | no | medium | no |
| Owner encrypts 20 of their own files with GPG (harmless) | no | high | no |

- **Keep the baseline where the machine cannot change it** (a USB stick, another machine, read-only storage). An attacker who can edit it can hide anything.
- It only sees files. Malware that lives only in memory, or changes made and undone between two checks, are invisible to it.
- The watch list covers the common Linux places, not every one: other shells, Git hooks, Python start-up files and browser extensions are not on it.
- Anything under the ransomware threshold (10 files) or that leaves each file's first 4 KB readable is missed.
- Every change to a persistence place is reported, including your own. A new cron job needs a look whoever wrote it.

**A finding is a lead to check, not proof. A clean report does not mean the machine is clean.**

## Safety

File-Sentry only reads files and never changes anything. It keeps the text of persistence files in the baseline so it can show what was added, but never the text of `/etc/shadow`. The practice attacks are harmless: "programs" are random bytes with an ELF header, the commands are text pointing at `.example` addresses that cannot exist, and the "ransomware" is a XOR with random bytes done by the simulator on its own made-up documents.
