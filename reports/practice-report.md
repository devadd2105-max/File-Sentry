# File-Sentry report

305 files; since the baseline 128 added, 22 changed, 114 removed, 0 with new permissions.

**4 high**, 1 medium, 1 low.

| Severity | What | ATT&CK | Evidence |
|---|---|---|---|
| high | Cron: new file etc/cron.d/apt-compat | T1053.003 | New file: runs commands on a schedule. New content downloads a script and runs it. |
| high | SSH Authorized Keys: changed home/alice/.ssh/authorized_keys | T1098.004 | 1 new key(s) allowed to sign in. |
| high | Web Shell: new file var/www/html/uploads/x.php | T1505.003 | Web page code that runs commands sent in a web request (web shell pattern). |
| high | 114 files turned into random-looking data | T1486 | Readable files became unreadable, high-randomness data with no known file header. Most common ending: .locked. 2 possible ransom note(s) appeared. |
| medium | Log emptied or deleted without being rotated: var/log/auth.log | T1070.002 | Was 17,652 bytes, now 0 bytes. |
| low | 14 system program(s) changed with a package update |  | The package database changed at the same time, which is what an update looks like. |
