"""Places attackers change to stay on a Linux machine, with the MITRE ATT&CK technique each one maps to.
Patterns are matched against the path relative to the root that was scanned (so a test tree works the same as /)."""
import fnmatch

# (glob, technique id, technique name, why it matters)
PERSISTENCE = [
    ("etc/crontab", "T1053.003", "Scheduled Task/Job: Cron", "runs commands on a schedule as root"),
    ("etc/cron.*/*", "T1053.003", "Scheduled Task/Job: Cron", "runs commands on a schedule"),
    ("var/spool/cron/*", "T1053.003", "Scheduled Task/Job: Cron", "a user's scheduled commands"),
    ("var/spool/cron/crontabs/*", "T1053.003", "Scheduled Task/Job: Cron", "a user's scheduled commands"),
    ("var/spool/at/*", "T1053.002", "Scheduled Task/Job: At", "a one-off scheduled command"),
    ("etc/systemd/system/*.timer", "T1053.006", "Scheduled Task/Job: Systemd Timers", "runs a service on a schedule"),
    ("home/*/.config/systemd/user/*.timer", "T1053.006", "Scheduled Task/Job: Systemd Timers", "runs a user service on a schedule"),
    ("etc/systemd/system/*", "T1543.002", "Create or Modify System Process: Systemd Service", "a service that starts at boot"),
    ("etc/systemd/system/*/*", "T1543.002", "Create or Modify System Process: Systemd Service", "a service that starts at boot"),
    ("lib/systemd/system/*", "T1543.002", "Create or Modify System Process: Systemd Service", "a service that starts at boot"),
    ("usr/lib/systemd/system/*", "T1543.002", "Create or Modify System Process: Systemd Service", "a service that starts at boot"),
    ("home/*/.config/systemd/user/*", "T1543.002", "Create or Modify System Process: Systemd Service", "a user service that starts at login"),
    ("root/.ssh/authorized_keys", "T1098.004", "Account Manipulation: SSH Authorized Keys", "lets a key sign in as root"),
    ("home/*/.ssh/authorized_keys", "T1098.004", "Account Manipulation: SSH Authorized Keys", "lets a key sign in as this user"),
    ("root/.bashrc", "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "runs at every root shell"),
    ("home/*/.bashrc", "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "runs at every shell"),
    ("home/*/.profile", "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "runs at every login"),
    ("home/*/.bash_profile", "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "runs at every login"),
    ("home/*/.zshrc", "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "runs at every shell"),
    ("etc/profile", "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "runs at every login"),
    ("etc/profile.d/*", "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "runs at every login"),
    ("etc/bash.bashrc", "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "runs at every shell"),
    ("etc/ld.so.preload", "T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking", "loads code into every program"),
    ("etc/rc.local", "T1037.004", "Boot or Logon Initialization Scripts: RC Scripts", "runs at boot"),
    ("etc/init.d/*", "T1037.004", "Boot or Logon Initialization Scripts: RC Scripts", "runs at boot"),
    ("etc/udev/rules.d/*", "T1546.017", "Event Triggered Execution: Udev Rules", "runs when a device appears"),
    ("home/*/.config/autostart/*", "T1547.013", "Boot or Logon Autostart Execution: XDG Autostart Entries", "runs at desktop login"),
    ("etc/xdg/autostart/*", "T1547.013", "Boot or Logon Autostart Execution: XDG Autostart Entries", "runs at desktop login"),
    ("etc/pam.d/*", "T1556.003", "Modify Authentication Process: Pluggable Authentication Modules", "controls how sign-in works"),
    ("lib/*/security/*.so", "T1556.003", "Modify Authentication Process: Pluggable Authentication Modules", "a sign-in module"),
    ("usr/lib/*/security/*.so", "T1556.003", "Modify Authentication Process: Pluggable Authentication Modules", "a sign-in module"),
    ("etc/modules-load.d/*", "T1547.006", "Boot or Logon Autostart Execution: Kernel Modules and Extensions", "loads a kernel module at boot"),
    ("etc/passwd", "T1136.001", "Create Account: Local Account", "the list of accounts"),
    ("etc/shadow", "T1098", "Account Manipulation", "account passwords"),
    ("etc/group", "T1098", "Account Manipulation", "group membership, including admin groups"),
    ("etc/sudoers", "T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "who may act as root"),
    ("etc/sudoers.d/*", "T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "who may act as root"),
    ("etc/ssh/sshd_config", "T1556", "Modify Authentication Process", "SSH server sign-in settings"),
    ("etc/hosts", "T1565.001", "Data Manipulation: Stored Data Manipulation", "can send names to the wrong address"),
    ("var/www/*", "T1505.003", "Server Software Component: Web Shell", "a file the web server may run"),
    ("var/www/*/*", "T1505.003", "Server Software Component: Web Shell", "a file the web server may run"),
    ("var/www/*/*/*", "T1505.003", "Server Software Component: Web Shell", "a file the web server may run"),
]

WEB_CODE = (".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".pl", ".py")
SYSTEM_BIN = ["bin/*", "sbin/*", "usr/bin/*", "usr/sbin/*", "usr/local/bin/*", "usr/local/sbin/*"]
TEMP = ["tmp/*", "tmp/*/*", "var/tmp/*", "dev/shm/*"]

# setuid root programs that are normal on Debian/Ubuntu/Fedora; anything else with setuid is worth a look
NORMAL_SETUID = {"su", "sudo", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount", "ping", "ping6",
                 "pkexec", "fusermount", "fusermount3", "ssh-keysign", "dbus-daemon-launch-helper", "polkit-agent-helper-1",
                 "Xorg.wrap", "unix_chkpwd", "pam_timestamp_check", "newuidmap", "newgidmap", "crontab", "at", "staprun",
                 "chage", "expiry", "ssh-agent", "write", "wall", "mount.nfs", "mount.cifs", "snap-confine", "vmware-user-suid-wrapper"}


def persistence(rel):
    for pat, tid, tname, why in PERSISTENCE:
        if fnmatch.fnmatchcase(rel, pat):
            if pat.startswith("var/www") and not rel.lower().endswith(WEB_CODE):
                continue
            return tid, tname, why
    return None


def in_any(rel, pats):
    return any(fnmatch.fnmatchcase(rel, p) for p in pats)
