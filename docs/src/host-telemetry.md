# Host telemetry

A scan says what the network exposes. `host inventory` says what *this* machine is: the sockets it listens on, the accounts it has, the things that start at logon, and the scheduled work that runs without anyone watching.

```sh
network-scope host inventory
network-scope host inventory --format json
```

## Read-only, and it says what it could not read

Nothing is started, stopped, disabled or changed, and nothing is escalated. Every source that cannot be read becomes an explicit **unknown** line — because "I could not look" and "there is nothing there" are different facts. The report ends with the sentence that it changed nothing.

## Each item carries both readings

That pairing is the point: the same `Run` key is a persistence mechanism to a red teamer and an integrity control to a blue one.

| Kind | Read from | Attack reading | Defence reading |
| --- | --- | --- | --- |
| `listening-socket` | `ss -tulpn` / `netstat -ano` | a every-interface port is reachable from the network | compare with the firewall and the service inventory |
| `account` | `/etc/passwd`, sudo rules | a second uid-0 account is a full-privilege identity that is not `root` | there should be exactly one uid-0 account |
| `autorun` | registry `Run` keys | starts a binary at logon with no service configuration | every value should name a path the operator can explain |
| `scheduled-task` | `crontab -l`, `/etc/cron.d`, systemd units | runs with its owner's privilege, often with a writable script | who can edit the command, and is its output watched |
| `service` | `systemctl list-unit-files --state=enabled` | persistence that survives a reboot | should be in the inventory with an owner and a reason |

## What it does not do

It does not scan the network, read other users' files, check binary signatures, or evaluate whether a permission is *exploitable*. Binary signing and ACL analysis are their own increments; the report says which sources were read so a reader knows what the list covers.

## Service binaries and scheduled tasks

Two sources are read one level deeper than a name list, because the name is rarely the interesting
part.

**Enabled systemd units.** For the first 64 enabled units the collector reads the unit file and takes
its `ExecStart` program (dropping arguments and systemd's `-@+!` prefixes), then checks the permission
bits of that binary and of its directory. A binary that is **world- or group-writable** turns the
service item into a privilege path: whoever can write the file gets the unit's privilege on the next
start. A binary under `/tmp`, `/var/tmp`, `/dev/shm`, `/home` or a Windows user profile is reported
as a suspicious location even when the bits look fine. When a unit file cannot be read the item says
so — `the unit file was not readable, so its binary is unknown` — rather than implying a clean bill.

**Windows scheduled tasks.** `schtasks /query /fo LIST /v` is parsed in full: task name, schedule
type, the account it runs as, and what it runs. The finding worth reading is the combination — a task
running as `SYSTEM` from a user-writable path is a local privilege escalation, because writing that
file means running as `SYSTEM`. Every task is reported with an attack and a defence reading, like the
rest of the inventory.

Both checks are permission-bit checks, not ACL analysis: on Windows the collector does not evaluate
ACLs, and on Unix a file can still be replaced through a writable *parent* that the check only sees
when the directory is world- or group-writable. That limit is in the report rather than hidden.
