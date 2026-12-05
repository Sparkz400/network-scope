// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
use crate::{
    passive::Observation,
    scan::{Host, Settings},
};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    path::{Path, PathBuf},
};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub targets: String,
    pub complete: bool,
    pub settings: Settings,
    pub hosts: Vec<Host>,
    pub observations: Vec<Observation>,
    #[serde(default)]
    pub notes: BTreeMap<std::net::IpAddr, String>,
    /// The packets the scan sent, by kind and detail (`Running::sent`); empty for passive
    /// captures, imports and scans saved before this field existed.
    #[serde(default)]
    pub sent: Vec<crate::sendlog::SentEntry>,
}
#[derive(Clone, Serialize)]
pub struct Entry {
    pub id: i64,
    pub timestamp: i64,
    pub targets: String,
    pub complete: bool,
    pub hosts: usize,
}
pub fn default_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("NetworkScope/inventory.sqlite")
}
/// The base schema version (the tables below). Everything after it is a numbered migration in
/// [`MIGRATIONS`]; the version stamped into `PRAGMA user_version` is the number of the last
/// migration that ran.
const BASE_VERSION: i64 = 2;
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL, targets TEXT NOT NULL, complete INTEGER NOT NULL, hosts INTEGER NOT NULL, snapshot TEXT NOT NULL); CREATE TABLE IF NOT EXISTS known_devices(key TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, scan_id INTEGER NOT NULL, severity TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, message TEXT NOT NULL); CREATE INDEX IF NOT EXISTS alerts_by_time ON alerts(timestamp);";

/// Schema changes after [`BASE_VERSION`], in order. Append new ones at the end with the next
/// number; never edit a migration that has shipped. Each runs once, inside the transaction that
/// opens an older database, and must be idempotent (`IF NOT EXISTS`, `INSERT OR IGNORE`).
const MIGRATIONS: &[Migration] = &[
    (3, migrate_device_identifiers),
    (4, migrate_baseline),
    (5, crate::research::migrate),
    (6, migrate_scan_hosts),
    (7, migrate_alert_outbox),
    (8, migrate_scans_autoincrement),
];
type Migration = (i64, fn(&Connection) -> rusqlite::Result<()>);
/// Schema version of a database this program has fully upgraded.
const SCHEMA_VERSION: i64 = MIGRATIONS[MIGRATIONS.len() - 1].0;

/// Migration 3 (C24, stable device identity): the identifiers a device was seen with, keyed by
/// its stable device key (`known_devices.key`). Existing keys (a MAC address or `ip:ADDRESS`)
/// stay valid and are seeded as identifiers, so an upgraded database recognises every known
/// device as before.
fn migrate_device_identifiers(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_identifiers(device_key TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY(device_key,kind,value)); CREATE INDEX IF NOT EXISTS device_identifiers_by_value ON device_identifiers(kind,value);",
    )?;
    let legacy: Vec<(String, i64)> = c
        .prepare("SELECT key,last_seen FROM known_devices")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (key, last_seen) in legacy {
        if let Some(id) = crate::identity::identifier_of_legacy_key(&key) {
            c.execute(
                "INSERT OR IGNORE INTO device_identifiers(device_key,kind,value,last_seen) VALUES(?1,?2,?3,?4)",
                params![key, id.kind.name(), id.value, last_seen],
            )?;
        }
    }
    Ok(())
}

/// Migration 4 (E32, approved baseline): per-device attributes and the expected-devices list.
/// `baseline_meta` holds the explicit marker that a baseline exists (`approved_at`), so an empty
/// list is not mistaken for "no baseline".
fn migrate_baseline(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS baseline_devices(device_key TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', criticality TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '', expected INTEGER NOT NULL DEFAULT 1, source TEXT NOT NULL DEFAULT '', approved_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS baseline_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )
}

/// Migration 5 (B15, scale): the hosts of a scan written in batches by
/// [`crate::store_stream::ScanWriter`], one row per host in arrival order. A scan saved the usual
/// way has no rows here; its hosts are in the `snapshot` text.
fn migrate_scan_hosts(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS scan_hosts(scan_id INTEGER NOT NULL, seq INTEGER NOT NULL, host TEXT NOT NULL, PRIMARY KEY(scan_id,seq)) WITHOUT ROWID;",
    )
}

/// Migration 7: the alerts a monitor has not delivered yet (`notify::Outbox`), so that a restart
/// does not lose them. A row belongs to a monitor (`scope`, its targets text) and one of its
/// sinks (`sink`, a hash: a webhook URL can carry a token), not to a scan. [`prune`] and
/// [`delete`] therefore leave the table alone; the monitor removes a row when the alert is
/// delivered or its sink is no longer configured.
fn migrate_alert_outbox(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS alert_outbox(id INTEGER PRIMARY KEY, scope TEXT NOT NULL, sink TEXT NOT NULL, alert TEXT NOT NULL);",
    )
}

/// Migration 8: rebuild `scans` with `AUTOINCREMENT` so a scan id is never reused. Without it a
/// deleted top id was handed to the next insert; a streamed scan ([`crate::store_stream`]) holds
/// its id across the whole scan, so a reused id could attach its hosts to a different scan.
/// Existing ids are kept; a database already carrying `AUTOINCREMENT` (new, or re-run) is a no-op.
fn migrate_scans_autoincrement(c: &Connection) -> rusqlite::Result<()> {
    let sql: String = c.query_row(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'",
        [],
        |r| r.get(0),
    )?;
    if sql.contains("AUTOINCREMENT") {
        return Ok(());
    }
    c.execute_batch(
        "DROP TABLE IF EXISTS scans_new; \
         CREATE TABLE scans_new(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL, targets TEXT NOT NULL, complete INTEGER NOT NULL, hosts INTEGER NOT NULL, snapshot TEXT NOT NULL); \
         INSERT INTO scans_new(id,timestamp,targets,complete,hosts,snapshot) SELECT id,timestamp,targets,complete,hosts,snapshot FROM scans; \
         DROP TABLE scans; \
         ALTER TABLE scans_new RENAME TO scans;",
    )
}

/// Parses a stored snapshot and puts back the hosts a [`crate::store_stream::ScanWriter`] wrote
/// to `scan_hosts` (none for a scan saved the usual way).
fn snapshot_of(c: &Connection, id: i64, data: &str) -> Result<Snapshot, String> {
    #[cfg(test)]
    crate::monitor::SNAPSHOTS_READ.with(|n| n.set(n.get() + 1));
    let mut snapshot: Snapshot = serde_json::from_str(data).map_err(|e| e.to_string())?;
    let mut s = c
        .prepare_cached("SELECT host FROM scan_hosts WHERE scan_id=?1 ORDER BY seq")
        .map_err(|e| e.to_string())?;
    let rows = s
        .query_map([id], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    for row in rows {
        let host = row.map_err(|e| e.to_string())?;
        snapshot
            .hosts
            .push(serde_json::from_str(&host).map_err(|e| e.to_string())?);
    }
    Ok(snapshot)
}

/// How long a statement waits for another program's write transaction (the desktop app, a
/// `monitor`, `research rebuild` on the same inventory). Saving a large scan or rebuilding the
/// research tables holds the lock for longer than a few seconds, and a writer that gives up
/// fails its whole operation.
pub(crate) const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) fn open(path: &Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let c = Connection::open(path).map_err(|e| e.to_string())?;
    c.busy_timeout(BUSY_TIMEOUT).map_err(|e| e.to_string())?;
    // The DDL and the (persistent) WAL switch only need to run once per database file; later
    // opens just read the stamped schema version. Newer versions are left untouched.
    let version: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    if version < SCHEMA_VERSION {
        // Switching to WAL needs the database to itself and does not wait on the busy timeout,
        // so another program opening the new file at the same moment makes it fail at once:
        // retry for up to the busy timeout.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match c.execute_batch("PRAGMA journal_mode=WAL;") {
                Ok(()) => break,
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if matches!(
                        e.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        migrate(&c, version).map_err(|e| e.to_string())?;
    }
    Ok(c)
}

/// Opens the inventory for reading only: the read paths the MCP query tools share with the CLI and
/// GUI ([`list`], [`load`], [`device_history`], [`latest_complete_per_scope`],
/// [`latest_complete_before_time`]) and the ones only the MCP tools use ([`alerts_read`],
/// [`device_registry_read`]). No directory is created, the journal mode is left alone and
/// nothing is migrated, so reading never changes the file, and a read-only file can be read.
/// An inventory saved by an older version is read as it is: a table a later version added stands
/// in empty in the connection's TEMP schema, which is what it holds right after the upgrade. A
/// missing file reads as an empty inventory.
pub(crate) fn open_read(path: &Path) -> Result<Connection, String> {
    let c = if path.exists() {
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    } else {
        Connection::open_in_memory()
    }
    .map_err(|e| e.to_string())?;
    c.busy_timeout(BUSY_TIMEOUT).map_err(|e| e.to_string())?;
    for (table, columns) in [
        (
            "scans",
            "id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, targets TEXT NOT NULL, complete INTEGER NOT NULL, hosts INTEGER NOT NULL, snapshot TEXT NOT NULL",
        ),
        (
            "scan_hosts",
            "scan_id INTEGER NOT NULL, seq INTEGER NOT NULL, host TEXT NOT NULL, PRIMARY KEY(scan_id,seq)",
        ),
        // What `alerts_read`, `device_registry_read` and `baseline::load_read` select from.
        (
            "alerts",
            "id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, scan_id INTEGER NOT NULL, severity TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, message TEXT NOT NULL",
        ),
        (
            "known_devices",
            "key TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL",
        ),
        (
            "device_identifiers",
            "device_key TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, last_seen INTEGER NOT NULL",
        ),
        (
            "baseline_devices",
            "device_key TEXT PRIMARY KEY, label TEXT NOT NULL, owner TEXT NOT NULL, criticality TEXT NOT NULL, tags TEXT NOT NULL, expected INTEGER NOT NULL, source TEXT NOT NULL, approved_at INTEGER NOT NULL, updated_at INTEGER NOT NULL",
        ),
        ("baseline_meta", "key TEXT PRIMARY KEY, value TEXT NOT NULL"),
        // What `load_outbox` selects from.
        (
            "alert_outbox",
            "id INTEGER PRIMARY KEY, scope TEXT NOT NULL, sink TEXT NOT NULL, alert TEXT NOT NULL",
        ),
    ] {
        let present: bool = c
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE type='table' AND name=?1)",
                [table],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !present {
            c.execute_batch(&format!("CREATE TEMP TABLE {table}({columns})"))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(c)
}

/// Brings a database at `from` up to [`SCHEMA_VERSION`] in one transaction; a failure rolls
/// everything back and leaves the version unchanged.
fn migrate(c: &Connection, from: i64) -> rusqlite::Result<()> {
    c.execute_batch("BEGIN IMMEDIATE")?;
    // Another process may have migrated while this one waited for the write lock: start from
    // the version that is now stamped, so no step runs twice.
    let from = match c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)) {
        Ok(now) => now.max(from),
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            return Err(e);
        }
    };
    if from >= SCHEMA_VERSION {
        return c.execute_batch("COMMIT");
    }
    let result = (|| {
        if from < BASE_VERSION {
            c.execute_batch(SCHEMA)?;
        }
        for (_, step) in MIGRATIONS.iter().filter(|(v, _)| *v > from) {
            step(c)?;
        }
        c.execute_batch(&format!("PRAGMA user_version={SCHEMA_VERSION}"))
    })();
    match result {
        Ok(()) => c.execute_batch("COMMIT"),
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}
/// The current time as the store records it (Unix seconds).
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
pub fn save(path: &Path, snapshot: &Snapshot) -> Result<i64, String> {
    save_at(path, snapshot, now())
}
/// [`save`] with the scan time given (Unix seconds): for imports that know when the data was
/// taken, and for tests of anything that depends on the age of a scan.
pub fn save_at(path: &Path, snapshot: &Snapshot, timestamp: i64) -> Result<i64, String> {
    // The research rows (L67) are derived before the transaction opens: the analysis may read
    // feed caches, which must not happen while the write lock is held.
    let findings = crate::risk::analyze_snapshot(snapshot);
    save_analysed(path, snapshot, &findings, timestamp)
}
/// [`save_at`] for a caller that analysed the snapshot already: `findings` are those of
/// `risk::analyze_snapshot`.
pub(crate) fn save_analysed(
    path: &Path,
    snapshot: &Snapshot,
    findings: &[crate::risk::Finding],
    timestamp: i64,
) -> Result<i64, String> {
    let mut c = open(path)?;
    let tx = c
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    let data = serde_json::to_string(snapshot).map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO scans(timestamp,targets,complete,hosts,snapshot) VALUES(?1,?2,?3,?4,?5)",
        params![
            timestamp,
            snapshot.targets,
            snapshot.complete,
            i64::try_from(snapshot.hosts.len()).unwrap_or(i64::MAX),
            data
        ],
    )
    .map_err(|e| e.to_string())?;
    let id = tx.last_insert_rowid();
    // Same transaction as the snapshot, so the tables and the scans never disagree; a failure
    // of the research rows alone never loses the scan (`research rebuild` repairs them).
    crate::research::insert_scan_guarded(&tx, id, timestamp, snapshot, findings);
    tx.commit().map_err(|e| e.to_string())?;
    Ok(id)
}
const ENTRY_COLUMNS: &str = "id,timestamp,targets,complete,hosts";
fn entry_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry {
        id: r.get(0)?,
        timestamp: r.get(1)?,
        targets: r.get(2)?,
        complete: r.get(3)?,
        hosts: usize::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
    })
}
/// The newest 500 scans, newest first. Anything that must find a particular scan asks the
/// database for it ([`newest_complete`], [`earlier_complete`]): a monitor saves 500 scans in
/// under two days.
pub fn list(path: &Path) -> Result<Vec<Entry>, String> {
    let c = open_read(path)?;
    let mut statement = c
        .prepare(&format!(
            "SELECT {ENTRY_COLUMNS} FROM scans ORDER BY id DESC LIMIT 500"
        ))
        .map_err(|e| e.to_string())?;
    let rows = statement
        .query_map([], entry_from_row)
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}
/// The newest completed scan.
pub fn newest_complete(path: &Path) -> Result<Option<Entry>, String> {
    open_read(path)?
        .query_row(
            &format!("SELECT {ENTRY_COLUMNS} FROM scans WHERE complete=1 ORDER BY id DESC LIMIT 1"),
            [],
            entry_from_row,
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })
        .map_err(|e| e.to_string())
}
/// Which of the completed scans before a scan [`earlier_complete`] returns.
#[derive(Clone, Copy)]
pub enum Earlier {
    /// All of them, newest first.
    Any,
    /// Those saved at or before this time (Unix seconds), newest first.
    AtOrBefore(i64),
    /// Those saved after this time, oldest first.
    After(i64),
}
/// At most `limit` completed scans of `targets` with an id below `before`.
pub fn earlier_complete(
    path: &Path,
    targets: &str,
    before: i64,
    which: Earlier,
    limit: usize,
) -> Result<Vec<Entry>, String> {
    let (time, order) = match which {
        Earlier::Any => ("", "DESC"),
        Earlier::AtOrBefore(_) => ("AND timestamp<=?3", "DESC"),
        Earlier::After(_) => ("AND timestamp>?3", "ASC"),
    };
    let cutoff = match which {
        Earlier::Any => None,
        Earlier::AtOrBefore(t) | Earlier::After(t) => Some(t),
    };
    let c = open_read(path)?;
    let mut statement = c
        .prepare(&format!(
            "SELECT {ENTRY_COLUMNS} FROM scans WHERE complete=1 AND targets=?1 AND id<?2 {time} ORDER BY id {order} LIMIT ?4"
        ))
        .map_err(|e| e.to_string())?;
    let rows = statement
        .query_map(
            params![
                targets,
                before,
                cutoff,
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            entry_from_row,
        )
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}
/// Which saved scans [`prune`] deletes. A scan goes when either rule says so; the newest
/// completed scan of every scope always stays (it is what the next scan is compared with).
#[derive(Clone, Copy, Default)]
pub struct Prune<'a> {
    /// Only scans of these targets (a monitor prunes its own scans); `None`: every scope.
    pub scope: Option<&'a str>,
    /// Keep the newest this many scans of each scope.
    pub keep: Option<usize>,
    /// Delete scans saved before this time (Unix seconds).
    pub before: Option<i64>,
    /// Only count what would be deleted.
    pub dry_run: bool,
}
/// What [`prune`] did (or, for a dry run, would do).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Pruned {
    pub deleted: usize,
    pub kept: usize,
}
/// Scans deleted per transaction: the write lock is given up in between, so a first prune of a
/// large backlog does not lock other programs out for its whole length.
const PRUNE_BATCH: usize = 200;

/// Deletes saved scans (see [`Prune`]) with everything stored per scan: the hosts of batched
/// scans, the research rows and the alerts raised for them. Devices, their identifiers and the
/// baseline are kept. The file does not shrink; SQLite reuses the freed pages.
pub fn prune(path: &Path, rule: &Prune) -> Result<Pruned, String> {
    let mut c = open(path)?;
    let (ids, total): (Vec<i64>, usize) = {
        let all: i64 = c
            .query_row("SELECT count(*) FROM scans", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let mut s = c
            .prepare(
                "SELECT id FROM (SELECT id, timestamp, row_number() OVER (PARTITION BY targets ORDER BY id DESC) AS n FROM scans WHERE (?1 IS NULL OR targets=?1)) \
                 WHERE ((?2 IS NOT NULL AND n>?2) OR (?3 IS NOT NULL AND timestamp<?3)) \
                 AND id NOT IN (SELECT MAX(id) FROM scans WHERE complete=1 GROUP BY targets) ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let ids = s
            .query_map(
                params![
                    rule.scope,
                    rule.keep.map(|n| i64::try_from(n).unwrap_or(i64::MAX)),
                    rule.before
                ],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        (ids, usize::try_from(all).unwrap_or(0))
    };
    if rule.dry_run {
        return Ok(Pruned {
            deleted: ids.len(),
            kept: total.saturating_sub(ids.len()),
        });
    }
    let deleted = delete_scans(&mut c, &ids, true)?;
    Ok(Pruned {
        deleted,
        kept: total.saturating_sub(deleted),
    })
}
/// Deletes one saved scan with everything stored for it, as [`prune`] does. Any scan the user
/// picks, also the newest one.
pub fn delete(path: &Path, id: i64) -> Result<(), String> {
    delete_scans(&mut open(path)?, &[id], false).map(drop)
}
/// Deletes `ids`; with `keep_newest`, never the newest complete scan of a scope, checked again
/// in each batch: a batch-written scan listed as incomplete may have finished since. Returns the
/// number of scans deleted.
fn delete_scans(c: &mut Connection, ids: &[i64], keep_newest: bool) -> Result<usize, String> {
    let guard = if keep_newest {
        " AND {column} NOT IN (SELECT MAX(id) FROM scans WHERE complete=1 GROUP BY targets)"
    } else {
        ""
    };
    let mut deleted = 0;
    for batch in ids.chunks(PRUNE_BATCH) {
        // Ids from the database, so the list is safe to put into the statement.
        let list = batch
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let tx = c
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let per_scan = crate::research::TABLES
            .iter()
            .map(|t| (t.name, "scan_id"))
            .chain([
                ("scan_hosts", "scan_id"),
                ("alerts", "scan_id"),
                ("scans", "id"),
            ]);
        // `scans` goes last, so the guard sees the same newest scans for every table.
        for (table, column) in per_scan {
            let guard = guard.replace("{column}", column);
            let n = tx
                .execute(
                    &format!("DELETE FROM {table} WHERE {column} IN ({list}){guard}"),
                    [],
                )
                .map_err(|e| e.to_string())?;
            if table == "scans" {
                deleted += n;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
    }
    Ok(deleted)
}
pub fn load(path: &Path, id: i64) -> Result<Snapshot, String> {
    load_on(&open_read(path)?, id)
}
/// Whether an error of [`load`] says that the scan does not exist, and not that the inventory
/// is locked or damaged. The callers word it; the error itself stays SQLite's text.
pub fn is_missing_scan(error: &str) -> bool {
    error == rusqlite::Error::QueryReturnedNoRows.to_string()
}
/// [`load`] on an open connection, for callers that read many scans.
pub(crate) fn load_on(c: &Connection, id: i64) -> Result<Snapshot, String> {
    one_read(c, || {
        let data: String = c
            .query_row("SELECT snapshot FROM scans WHERE id=?1", [id], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        snapshot_of(c, id, &data)
    })
}
/// Runs `read` in one read snapshot (a savepoint: works inside a caller's transaction too), so a
/// scan row and its batch-written hosts come from the same moment: a delete by another program
/// in between would otherwise give the scan with 0 hosts.
fn one_read<T>(c: &Connection, read: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    c.execute_batch("SAVEPOINT one_read")
        .map_err(|e| e.to_string())?;
    let result = read();
    c.execute_batch("RELEASE one_read")
        .map_err(|e| e.to_string())?;
    result
}
/// The newest completed scan of every scope: (targets, id, timestamp), newest first.
pub fn latest_complete_per_scope(path: &Path) -> Result<Vec<(String, i64, i64)>, String> {
    let c = open_read(path)?;
    let mut s = c
        .prepare("SELECT targets,id,timestamp FROM scans WHERE id IN (SELECT MAX(id) FROM scans WHERE complete=1 GROUP BY targets) ORDER BY id DESC")
        .map_err(|e| e.to_string())?;
    let rows = s
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}
/// Id of the newest completed scan of `targets` saved before `timestamp` (Unix seconds).
pub fn latest_complete_before_time(
    path: &Path,
    targets: &str,
    timestamp: i64,
) -> Result<Option<i64>, String> {
    open_read(path)?
        .query_row(
            "SELECT id FROM scans WHERE complete=1 AND targets=?1 AND timestamp<?2 ORDER BY id DESC LIMIT 1",
            params![targets, timestamp],
            |r| r.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })
        .map_err(|e| e.to_string())
}
pub fn timestamp(path: &Path, id: i64) -> Result<i64, String> {
    open(path)?
        .query_row("SELECT timestamp FROM scans WHERE id=?1", [id], |r| {
            r.get(0)
        })
        .map_err(|e| e.to_string())
}
/// Newest completed scan of the same scope older than `before` (id, timestamp, snapshot).
pub fn latest_complete(
    path: &Path,
    targets: &str,
    before: i64,
) -> Result<Option<(i64, i64, Snapshot)>, String> {
    let c = open(path)?;
    one_read(&c, || {
        let row = c
            .query_row(
                "SELECT id,timestamp,snapshot FROM scans WHERE complete=1 AND targets=?1 AND id<?2 ORDER BY id DESC LIMIT 1",
                params![targets, before],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                e => Err(e),
            })
            .map_err(|e| e.to_string())?;
        row.map(|(id, ts, data)| Ok((id, ts, snapshot_of(&c, id, &data)?)))
            .transpose()
    })
}
/// Id of the newest completed scan, if there is one.
pub fn latest_complete_id(path: &Path) -> Result<Option<i64>, String> {
    open(path)?
        .query_row(
            "SELECT id FROM scans WHERE complete=1 ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })
        .map_err(|e| e.to_string())
}
/// device key -> (first seen, last seen)
pub fn known_devices(path: &Path) -> Result<std::collections::HashMap<String, (i64, i64)>, String> {
    let c = open(path)?;
    let mut s = c
        .prepare("SELECT key,first_seen,last_seen FROM known_devices")
        .map_err(|e| e.to_string())?;
    let rows = s
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get::<_, i64>(1)?, r.get::<_, i64>(2)?),
            ))
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
}
pub fn touch_devices(path: &Path, keys: &[String], now: i64) -> Result<(), String> {
    let mut c = open(path)?;
    let tx = c
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    for k in keys {
        tx.execute(
            "INSERT INTO known_devices(key,first_seen,last_seen) VALUES(?1,?2,?2) ON CONFLICT(key) DO UPDATE SET last_seen=?2",
            params![k, now],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())
}
/// Most identifier values kept per device and kind in the database; the oldest go first.
const KEEP_IDENTIFIERS: i64 = crate::identity::MAX_VALUES_PER_KIND as i64;

/// Every recorded device with the identifiers it was seen with (see [`crate::identity`]).
pub fn device_registry(path: &Path) -> Result<crate::identity::Registry, String> {
    registry_of(&open(path)?)
}
/// [`device_registry`] for a caller that must not write: the inventory is neither created nor
/// upgraded (see [`open_read`]).
pub fn device_registry_read(path: &Path) -> Result<crate::identity::Registry, String> {
    registry_of(&open_read(path)?)
}

pub(crate) fn registry_of(c: &Connection) -> Result<crate::identity::Registry, String> {
    let mut registry = crate::identity::Registry::new();
    let mut keys = c
        .prepare("SELECT key FROM known_devices")
        .map_err(|e| e.to_string())?;
    let rows = keys
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    for key in rows {
        // A device without identifiers is still known by its key.
        registry.add_key(&key.map_err(|e| e.to_string())?);
    }
    let mut s = c
        .prepare("SELECT device_key,kind,value FROM device_identifiers")
        .map_err(|e| e.to_string())?;
    let rows = s
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    for row in rows {
        let (key, kind, value) = row.map_err(|e| e.to_string())?;
        if let Some(kind) = crate::identity::Kind::parse(&kind) {
            registry.add(&key, crate::identity::Identifier { kind, value });
        }
    }
    Ok(registry)
}

/// Matches devices against the inventory without recording anything: the stable key of each
/// device, in order. A device that is not in the inventory gets its own id as a new key.
pub fn resolve_devices(
    path: &Path,
    devices: &[crate::devices::Device],
) -> Result<Vec<crate::identity::Match>, String> {
    Ok(crate::identity::resolve(&device_registry(path)?, devices))
}

/// Records the devices of a completed scan: matches them against the inventory, then stores each
/// one's stable key (first seen on the first sighting, last seen now) and identifiers. Returns
/// the matches (one per device, in order). Call it after comparing the scan with what was known.
pub fn record_devices(
    path: &Path,
    devices: &[crate::devices::Device],
    now: i64,
) -> Result<Vec<crate::identity::Match>, String> {
    let mut c = open(path)?;
    let tx = c
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    let matches = crate::identity::resolve(&registry_of(&tx)?, devices);
    record_matches(&tx, devices, &matches, now)?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(matches)
}

pub(crate) fn record_matches(
    c: &Connection,
    devices: &[crate::devices::Device],
    matches: &[crate::identity::Match],
    now: i64,
) -> Result<(), String> {
    for (d, m) in devices.iter().zip(matches) {
        c.execute(
            "INSERT INTO known_devices(key,first_seen,last_seen) VALUES(?1,?2,?2) ON CONFLICT(key) DO UPDATE SET last_seen=?2",
            params![m.key, now],
        )
        .map_err(|e| e.to_string())?;
        for i in &d.identifiers {
            c.execute(
                "INSERT INTO device_identifiers(device_key,kind,value,last_seen) VALUES(?1,?2,?3,?4) ON CONFLICT(device_key,kind,value) DO UPDATE SET last_seen=?4",
                params![m.key, i.kind.name(), i.value, now],
            )
            .map_err(|e| e.to_string())?;
        }
        // A device that rotates its MAC or changes address would otherwise collect values forever.
        c.execute(
            "DELETE FROM device_identifiers WHERE device_key=?1 AND rowid NOT IN (SELECT rowid FROM (SELECT rowid, row_number() OVER (PARTITION BY kind ORDER BY last_seen DESC, rowid DESC) AS n FROM device_identifiers WHERE device_key=?1) WHERE n<=?2)",
            params![m.key, KEEP_IDENTIFIERS],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn save_alerts(
    path: &Path,
    scan_id: i64,
    alerts: &[crate::monitor::Alert],
) -> Result<(), String> {
    let mut c = open(path)?;
    let tx = c
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    for a in alerts {
        tx.execute(
            "INSERT INTO alerts(timestamp,scan_id,severity,kind,subject,message) VALUES(?1,?2,?3,?4,?5,?6)",
            params![a.timestamp, scan_id, a.severity.name(), a.kind, a.subject, a.message],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())
}
fn alert_from_row(r: &rusqlite::Row) -> rusqlite::Result<crate::monitor::Alert> {
    Ok(crate::monitor::Alert {
        timestamp: r.get(0)?,
        severity: crate::risk::Severity::parse(&r.get::<_, String>(1)?)
            .unwrap_or(crate::risk::Severity::Info),
        kind: r.get(2)?,
        subject: r.get(3)?,
        message: r.get(4)?,
    })
}
/// The newest `limit` stored alerts, newest first. Reading never creates or upgrades the
/// inventory (see [`open_read`]).
pub fn list_alerts(path: &Path, limit: usize) -> Result<Vec<crate::monitor::Alert>, String> {
    let c = open_read(path)?;
    let mut s = c
        .prepare(
            "SELECT timestamp,severity,kind,subject,message FROM alerts ORDER BY id DESC LIMIT ?1",
        )
        .map_err(|e| e.to_string())?;
    let rows = s
        .query_map([limit as i64], alert_from_row)
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
}
/// The stored alerts raised at or after `since` (Unix seconds), newest first: at most `limit` of
/// them, and how many there are in all. For a caller that must not write (the MCP server): the
/// inventory is neither created nor upgraded (see [`open_read`]).
pub fn alerts_read(
    path: &Path,
    since: i64,
    limit: usize,
) -> Result<(Vec<crate::monitor::Alert>, usize), String> {
    let c = open_read(path)?;
    let total: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM alerts WHERE timestamp>=?1",
            [since],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let mut s = c
        .prepare(
            "SELECT timestamp,severity,kind,subject,message FROM alerts WHERE timestamp>=?1 ORDER BY id DESC LIMIT ?2",
        )
        .map_err(|e| e.to_string())?;
    let rows = s
        .query_map(params![since, limit as i64], alert_from_row)
        .map_err(|e| e.to_string())?;
    let alerts = rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?;
    Ok((alerts, total as usize))
}
/// Every alert raised at or after `since` (Unix seconds), oldest first and without a row limit.
/// With `scope` (a monitor's targets text) only alerts of scans of those targets are returned,
/// so several monitors sharing one database do not see each other's alerts; alerts whose scan
/// is not in the database are then left out. This is what a restarted monitor restores its
/// de-duplication state from.
pub fn list_alerts_since(
    path: &Path,
    since: i64,
    scope: Option<&str>,
) -> Result<Vec<crate::monitor::Alert>, String> {
    let c = open(path)?;
    let mut s = c
        .prepare(
            "SELECT a.timestamp,a.severity,a.kind,a.subject,a.message FROM alerts a              WHERE a.timestamp >= ?1              AND (?2 IS NULL OR a.scan_id IN (SELECT id FROM scans WHERE targets = ?2))              ORDER BY a.id",
        )
        .map_err(|e| e.to_string())?;
    let rows = s
        .query_map(params![since, scope], alert_from_row)
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
}
/// The alerts the monitor of `scope` (its targets text) has not delivered yet, oldest first,
/// each with the key of its sink. Read without writing (see [`open_read`]). An entry that
/// cannot be read as an alert is left out.
pub(crate) fn load_outbox(
    path: &Path,
    scope: &str,
) -> Result<Vec<(String, crate::monitor::Alert)>, String> {
    let c = open_read(path)?;
    let mut s = c
        .prepare("SELECT sink,alert FROM alert_outbox WHERE scope=?1 ORDER BY id")
        .map_err(|e| e.to_string())?;
    let rows = s
        .query_map([scope], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|e| e.to_string())?;
    let mut entries = vec![];
    for row in rows {
        let (sink, alert) = row.map_err(|e| e.to_string())?;
        if let Ok(alert) = serde_json::from_str(&alert) {
            entries.push((sink, alert));
        }
    }
    Ok(entries)
}
/// Replaces what [`load_outbox`] returns for `scope` with `queues`: per sink key, its alerts
/// in order.
pub(crate) fn save_outbox(
    path: &Path,
    scope: &str,
    queues: &[(String, &[crate::monitor::Alert])],
) -> Result<(), String> {
    let mut c = open(path)?;
    let tx = c
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM alert_outbox WHERE scope=?1", [scope])
        .map_err(|e| e.to_string())?;
    for (sink, alerts) in queues {
        for alert in *alerts {
            tx.execute(
                "INSERT INTO alert_outbox(scope,sink,alert) VALUES(?1,?2,?3)",
                params![
                    scope,
                    sink,
                    serde_json::to_string(alert).map_err(|e| e.to_string())?
                ],
            )
            .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}
/// Identity keys whose values change on every scan without anything changing on the device
/// (matched by suffix). Certificate expiry is still reported through `tls.<port>.expired`, which
/// only changes when the certificate actually crosses its expiry date. The SMB clock offset
/// (`smb.<port>.clock_skew`) drifts with the server clock and the SMB server start date
/// (`smb.<port>.boot_time`) changes on every reboot; neither is a change of the device. The
/// reasons and scores behind the OS guess and the device type (`os.evidence`, `os.confidence`,
/// `device.evidence`, `device.confidence`) vary with how much a scan could observe; a change of
/// the conclusion itself (`os.guess`, `device.type`) is still reported.
pub const VOLATILE_IDENTITY_SUFFIXES: &[&str] = &[
    ".days_left",
    ".clock_skew",
    ".boot_time",
    ".confidence",
    ".evidence",
];

/// Identity keys a diff skips: the built-in volatile suffixes plus user patterns.
///
/// A user pattern matches an identity key when it is equal to it, or as a glob where `*` stands
/// for any run of characters (`http.*.title`, `ssh.*`). A pattern that starts with `.` is a suffix
/// (`.days_left` = `*.days_left`), like the built-in list. Empty patterns are ignored.
#[derive(Clone, Debug, Default)]
pub struct IgnoreList {
    patterns: Vec<String>,
}

impl IgnoreList {
    /// Built-in volatile keys plus `extra` user patterns.
    pub fn new(extra: &[String]) -> Self {
        let mut patterns: Vec<String> = VOLATILE_IDENTITY_SUFFIXES
            .iter()
            .map(|s| format!("*{s}"))
            .collect();
        for p in extra.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
            let p = if p.starts_with('.') {
                format!("*{p}")
            } else {
                p.to_string()
            };
            if !patterns.contains(&p) {
                patterns.push(p);
            }
        }
        Self { patterns }
    }
    /// Comma-separated user list (the `--ignore` option), on top of the built-in keys.
    pub fn parse(list: &str) -> Self {
        Self::new(&list.split(',').map(str::to_string).collect::<Vec<_>>())
    }
    pub fn matches(&self, key: &str) -> bool {
        self.patterns.iter().any(|p| glob(p, key))
    }
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }
}

/// `*` matches any run of characters (including none); everything else matches literally.
fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !text.starts_with(first) || !text.ends_with(last) || text.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    true
}

/// Port number of a per-port identity key (`svc.22`, `tls.443.subject`, `udp.161`, ...).
fn key_port(key: &str) -> Option<(&str, u16)> {
    let mut parts = key.split('.');
    let family = parts.next()?;
    let port = parts.next()?.parse().ok()?;
    Some((family, port))
}

/// Detection settings that decide which ports and identity keys a scan can report. Scans that
/// differ in any of them cannot be compared without flooding the diff with spurious changes.
pub(crate) fn incompatible_settings(a: &Settings, b: &Settings) -> Vec<&'static str> {
    let ports = |s: &Settings| crate::scan::parse_ports(&s.ports).map_err(|_| s.ports.clone());
    let mut out = vec![];
    if ports(a) != ports(b) {
        out.push("TCP ports");
    }
    for (name, x, y) in [
        ("OT protocols", a.ot, b.ot),
        ("service detection", a.services, b.services),
        ("UDP probes", a.udp, b.udp),
        ("OS detection", a.os_detect, b.os_detect),
    ] {
        if x != y {
            out.push(name);
        }
    }
    out
}

/// UDP ports probed in both scans (empty unless both had UDP probing enabled).
pub(crate) fn udp_probed_in_both(a: &Settings, b: &Settings) -> std::collections::BTreeSet<u16> {
    if !a.udp || !b.udp {
        return Default::default();
    }
    let parse = |s: &Settings| crate::scan::parse_ports(&s.udp_ports).unwrap_or_default();
    let other = parse(b);
    parse(a).into_iter().filter(|p| other.contains(p)).collect()
}

/// One change between two scans, in the order the text diff lists them.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    /// Responding now, absent or silent before.
    HostAdded { ip: IpAddr },
    /// Listed in the new scan but did not respond (not proof of offline).
    HostSilent { ip: IpAddr },
    /// Responding before, not listed in the new scan at all.
    HostRemoved { ip: IpAddr },
    /// `protocol` is `tcp` or `udp`; UDP means "newly answering".
    PortOpened {
        ip: IpAddr,
        protocol: &'static str,
        port: u16,
    },
    /// TCP: no longer observed open. UDP: no longer answering (not proof of closure).
    PortClosed {
        ip: IpAddr,
        protocol: &'static str,
        port: u16,
    },
    IdentityAdded {
        ip: IpAddr,
        key: String,
        value: String,
    },
    IdentityChanged {
        ip: IpAddr,
        key: String,
        old: String,
        new: String,
    },
    IdentityRemoved {
        ip: IpAddr,
        key: String,
        old: String,
    },
    /// `attribute` is `hostname` or `MAC`.
    AttributeChanged {
        ip: IpAddr,
        attribute: &'static str,
        old: String,
        new: String,
    },
    ObservationNew {
        mac: String,
        ip: Option<IpAddr>,
        protocol: String,
    },
    ObservationChanged {
        mac: String,
        ip: Option<IpAddr>,
        protocol: String,
    },
}

impl Change {
    /// The human-readable line (unchanged from the original text diff).
    pub fn line(&self) -> String {
        let subject = |mac: &str, ip: &Option<IpAddr>| match ip {
            Some(ip) => format!("{mac} ({ip})"),
            None => mac.to_string(),
        };
        match self {
            Self::HostAdded { ip } => format!("{ip}: new device observed"),
            Self::HostSilent { ip } => {
                format!("{ip}: no response in this scan (not proof of offline)")
            }
            Self::HostRemoved { ip } => format!("{ip}: not observed in new scan"),
            Self::PortOpened {
                ip,
                protocol: "udp",
                port,
            } => format!("{ip}: UDP port {port} newly answering"),
            Self::PortOpened { ip, port, .. } => format!("{ip}: port {port} newly open"),
            Self::PortClosed {
                ip,
                protocol: "udp",
                port,
            } => format!("{ip}: UDP port {port} no longer answering (not proof of closure)"),
            Self::PortClosed { ip, port, .. } => {
                format!("{ip}: port {port} no longer observed open")
            }
            Self::IdentityAdded { ip, key, value } => format!("{ip}: {key} identified: {value}"),
            Self::IdentityChanged { ip, key, old, new } => {
                format!("{ip}: {key} changed: {old} → {new}")
            }
            Self::IdentityRemoved { ip, key, old } => {
                format!("{ip}: {key} no longer reported (was: {old})")
            }
            Self::AttributeChanged {
                ip,
                attribute,
                old,
                new,
            } => format!("{ip}: {attribute} changed: {old} → {new}"),
            Self::ObservationNew { mac, ip, protocol } => {
                format!("{}: new {protocol} observation", subject(mac, ip))
            }
            Self::ObservationChanged { mac, ip, protocol } => {
                format!("{} {protocol}: observed identity changed", subject(mac, ip))
            }
        }
    }
}

/// Counts per change category, for CI gates and monitors.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct DiffSummary {
    pub hosts_added: usize,
    pub hosts_removed: usize,
    pub hosts_silent: usize,
    pub tcp_opened: usize,
    pub tcp_closed: usize,
    pub udp_opened: usize,
    pub udp_closed: usize,
    pub identity_added: usize,
    pub identity_changed: usize,
    pub identity_removed: usize,
    pub attributes_changed: usize,
    pub observations_new: usize,
    pub observations_changed: usize,
    pub new_findings: usize,
    pub resolved_findings: usize,
    /// Highest severity among the new findings (absent when there are none).
    pub highest_new_severity: Option<crate::risk::Severity>,
}

/// Structured comparison of two completed scans of the same scope and settings.
#[derive(Clone, Debug, Serialize)]
pub struct DiffReport {
    pub summary: DiffSummary,
    /// Every change, in text-diff order; `kind` names the category.
    pub changes: Vec<Change>,
    /// Findings (matched by `risk::Finding::key`) present only in the new scan.
    pub new_findings: Vec<crate::risk::Finding>,
    /// Findings present only in the old scan whose evidence the new scan checked again.
    pub resolved_findings: Vec<crate::risk::Finding>,
    /// Findings present only in the old scan that the new scan did not re-check (host silent,
    /// port not checked or UDP port not probed): it cannot tell whether they were fixed.
    pub unconfirmed_findings: Vec<crate::risk::Finding>,
    /// Identity key patterns that were skipped (built-in volatile keys plus the user list).
    pub ignored_keys: Vec<String>,
}

impl DiffReport {
    /// The change lines of the original text diff (findings are not part of them).
    pub fn lines(&self) -> Vec<String> {
        self.changes.iter().map(Change::line).collect()
    }
    /// Plain-text rendering: the change lines followed by new, resolved and unconfirmed findings.
    pub fn text(&self) -> String {
        let mut out: Vec<String> = self.lines();
        let finding = |f: &crate::risk::Finding| {
            format!(
                "{} {}{} {} ({})",
                f.severity.name().to_ascii_uppercase(),
                f.ip,
                f.port.map_or(String::new(), |p| format!(":{p}")),
                f.title,
                f.id
            )
        };
        for (label, list) in [
            ("new finding", &self.new_findings),
            ("resolved finding", &self.resolved_findings),
            ("finding not re-checked", &self.unconfirmed_findings),
        ] {
            out.extend(list.iter().map(|f| format!("{label}: {}", finding(f))));
        }
        if out.is_empty() {
            "No changes.".into()
        } else {
            out.join("\n")
        }
    }
}

/// Compares and renders in one step (see [`render_diff`]); the CLI computes the report itself
/// so that it can also derive the exit status from it.
#[cfg(test)]
pub fn diff_output(
    a: &Snapshot,
    b: &Snapshot,
    format: &str,
    ignore: &IgnoreList,
) -> Result<String, String> {
    render_diff(&diff_report(a, b, ignore)?, format)
}

/// Renders a diff for the CLI: `json` (the `DiffReport`), `text` (lines plus findings) or
/// `lines` (the original JSON array of change lines, the default output of `diff`).
pub fn render_diff(report: &DiffReport, format: &str) -> Result<String, String> {
    match format {
        "json" => crate::schema::object("diff", report),
        "text" => Ok(report.text()),
        "lines" => crate::schema::list("diff-lines", "lines", &report.lines()),
        _ => Err("Choose json, text or lines".into()),
    }
}

pub fn diff(a: &Snapshot, b: &Snapshot) -> Result<Vec<String>, String> {
    diff_report(a, b, &IgnoreList::new(&[])).map(|r| r.lines())
}

pub fn diff_report(a: &Snapshot, b: &Snapshot, ignore: &IgnoreList) -> Result<DiffReport, String> {
    if !a.complete || !b.complete {
        return Err("Compare two completed scans; partial scans do not establish changes.".into());
    }
    // Older imports stored the whole nmap command line as targets; compare the target part only.
    let (ta, tb) = (
        crate::nmap::scope_targets(&a.targets),
        crate::nmap::scope_targets(&b.targets),
    );
    let same_hosts =
        crate::scan::parse_targets(&ta, a.settings.skip_edges, crate::scan::MAX_STREAM)
            .ok()
            .zip(
                crate::scan::parse_targets(&tb, b.settings.skip_edges, crate::scan::MAX_STREAM)
                    .ok(),
            )
            .map(|(a, b)| a == b)
            .unwrap_or(ta == tb);
    if !same_hosts {
        return Err("Select scans with the same targets (the address ranges differ).".into());
    }
    let differing = incompatible_settings(&a.settings, &b.settings);
    if !differing.is_empty() {
        return Err(format!(
            "Select scans with the same scan settings (differs: {}).",
            differing.join(", ")
        ));
    }
    let udp_probed = udp_probed_in_both(&a.settings, &b.settings);
    // Identity keys about a UDP port only compare when that port was probed in both scans.
    let comparable = |key: &str| match key_port(key) {
        Some(("udp", p)) => udp_probed.contains(&p),
        _ => true,
    } && !ignore.matches(key)
        && !crate::incremental::is_marker(key);
    let old: BTreeMap<_, _> = a.hosts.iter().map(|h| (h.ip, h)).collect();
    let new: BTreeMap<_, _> = b.hosts.iter().map(|h| (h.ip, h)).collect();
    let mut changes = vec![];
    for h in &b.hosts {
        let ip = h.ip;
        let Some(previous) = old.get(&ip).filter(|p| p.responding) else {
            if h.responding {
                changes.push(Change::HostAdded { ip });
            }
            continue;
        };
        if !h.responding {
            changes.push(Change::HostSilent { ip });
            continue;
        }
        // Ports reported gone below; their per-port identity keys vanish with them and are not
        // listed again one by one.
        let mut gone_tcp = std::collections::BTreeSet::new();
        let mut gone_udp = std::collections::BTreeSet::new();
        // Only ports both scans looked at are compared: every port for a fully checked host, the
        // probed ports for one that an incremental scan sampled (`incremental::checked`).
        {
            use crate::incremental::checked;
            for &port in &h.open {
                if !previous.open.contains(&port) && checked(h, port) && checked(previous, port) {
                    changes.push(Change::PortOpened {
                        ip,
                        protocol: "tcp",
                        port,
                    });
                }
            }
            for &port in &previous.open {
                if !h.open.contains(&port) && checked(h, port) && checked(previous, port) {
                    changes.push(Change::PortClosed {
                        ip,
                        protocol: "tcp",
                        port,
                    });
                    gone_tcp.insert(port);
                }
            }
        }
        // UDP silence means open|filtered, so only ports probed in both scans are compared and a
        // port that stops answering is not called closed. A host the new scan did not finish
        // (paused by the back-off, `ports_checked` false) was not probed for UDP either.
        for &port in udp_probed.iter().filter(|_| h.ports_checked) {
            match (
                previous.udp_open.contains(&port),
                h.udp_open.contains(&port),
            ) {
                (false, true) => changes.push(Change::PortOpened {
                    ip,
                    protocol: "udp",
                    port,
                }),
                (true, false) => {
                    changes.push(Change::PortClosed {
                        ip,
                        protocol: "udp",
                        port,
                    });
                    gone_udp.insert(port);
                }
                _ => {}
            }
        }
        for (key, value) in h.identity.iter().filter(|(k, _)| comparable(k)) {
            if let Some(old) = previous.identity.get(key) {
                if old != value {
                    changes.push(Change::IdentityChanged {
                        ip,
                        key: key.clone(),
                        old: old.clone(),
                        new: value.clone(),
                    });
                }
            } else {
                changes.push(Change::IdentityAdded {
                    ip,
                    key: key.clone(),
                    value: value.clone(),
                });
            }
        }
        for (key, old) in previous.identity.iter().filter(|(k, _)| comparable(k)) {
            if h.identity.contains_key(key) {
                continue;
            }
            let port = key_port(key);
            let covered = match port {
                Some(("udp", p)) => gone_udp.contains(&p),
                Some((_, p)) => gone_tcp.contains(&p),
                None => false,
            };
            // A TCP port's detail is removed only if the new scan actually rechecked that port
            // (an incremental scan rechecks a subset, so the whole-host flag would hide every
            // removal). UDP is carried over per host, not re-probed per port, and a non-port key
            // needs the whole host checked. An unprobed port's detail is missing, not removed.
            let checked = match port {
                Some(("udp", _)) | None => h.ports_checked,
                Some((_, p)) => crate::incremental::checked(h, p),
            };
            if !covered && checked {
                changes.push(Change::IdentityRemoved {
                    ip,
                    key: key.clone(),
                    old: old.clone(),
                });
            }
        }
        for (attribute, old, new) in [
            ("hostname", &previous.hostname, &h.hostname),
            ("MAC", &previous.mac, &h.mac),
        ] {
            if !old.is_empty() && !new.is_empty() && old != new {
                changes.push(Change::AttributeChanged {
                    ip,
                    attribute,
                    old: old.clone(),
                    new: new.clone(),
                });
            }
        }
    }
    for h in &a.hosts {
        if h.responding && !new.contains_key(&h.ip) {
            changes.push(Change::HostRemoved { ip: h.ip });
        }
    }
    // Observations are a multiset per (mac, ip, protocol): identical records cancel out, leftover
    // new records pair with leftover old ones as "changed", and the rest are new.
    type ObsKey<'a> = (&'a str, Option<IpAddr>, &'a str);
    let mut previous: HashMap<ObsKey, Vec<&BTreeMap<String, String>>> = HashMap::new();
    for o in &a.observations {
        previous
            .entry((o.mac.as_str(), o.ip, o.protocol.as_str()))
            .or_default()
            .push(&o.fields);
    }
    let mut unmatched = vec![];
    for o in &b.observations {
        let key = (o.mac.as_str(), o.ip, o.protocol.as_str());
        let olds = previous.entry(key).or_default();
        if let Some(i) = olds.iter().position(|f| **f == o.fields) {
            olds.swap_remove(i);
        } else {
            unmatched.push((key, o));
        }
    }
    for (key, o) in unmatched {
        let olds = previous.entry(key).or_default();
        let (mac, ip, protocol) = (o.mac.clone(), o.ip, o.protocol.clone());
        if olds.pop().is_some() {
            changes.push(Change::ObservationChanged { mac, ip, protocol });
        } else {
            changes.push(Change::ObservationNew { mac, ip, protocol });
        }
    }
    let (new_findings, resolved_findings, unconfirmed_findings) = finding_changes(a, b);
    let mut summary = DiffSummary::default();
    for c in &changes {
        let n = match c {
            Change::HostAdded { .. } => &mut summary.hosts_added,
            Change::HostSilent { .. } => &mut summary.hosts_silent,
            Change::HostRemoved { .. } => &mut summary.hosts_removed,
            Change::PortOpened {
                protocol: "udp", ..
            } => &mut summary.udp_opened,
            Change::PortOpened { .. } => &mut summary.tcp_opened,
            Change::PortClosed {
                protocol: "udp", ..
            } => &mut summary.udp_closed,
            Change::PortClosed { .. } => &mut summary.tcp_closed,
            Change::IdentityAdded { .. } => &mut summary.identity_added,
            Change::IdentityChanged { .. } => &mut summary.identity_changed,
            Change::IdentityRemoved { .. } => &mut summary.identity_removed,
            Change::AttributeChanged { .. } => &mut summary.attributes_changed,
            Change::ObservationNew { .. } => &mut summary.observations_new,
            Change::ObservationChanged { .. } => &mut summary.observations_changed,
        };
        *n += 1;
    }
    summary.new_findings = new_findings.len();
    summary.resolved_findings = resolved_findings.len();
    summary.highest_new_severity = new_findings.iter().map(|f| f.severity).max();
    Ok(DiffReport {
        summary,
        changes,
        new_findings,
        resolved_findings,
        unconfirmed_findings,
        ignored_keys: ignore.patterns().to_vec(),
    })
}

type Findings = Vec<crate::risk::Finding>;

/// New, resolved and unconfirmed findings by `Finding::key`. A finding that disappeared counts as
/// resolved only when the new scan looked at its evidence again: the host answered and the port
/// was checked again (TCP ports checked; UDP port probed in both scans), or, for findings from
/// passive traffic of a silent host, traffic was captured at all. Otherwise it is unconfirmed.
/// A finding a vendor statement (VEX) cleared in the old scan and no longer clears is new.
fn finding_changes(a: &Snapshot, b: &Snapshot) -> (Findings, Findings, Findings) {
    finding_changes_of(
        a,
        b,
        crate::risk::analyze_snapshot(a),
        crate::risk::analyze_snapshot(b),
    )
}
fn finding_changes_of(
    a: &Snapshot,
    b: &Snapshot,
    fa: Findings,
    fb: Findings,
) -> (Findings, Findings, Findings) {
    let keys = |list: &[crate::risk::Finding], cleared: bool| {
        list.iter()
            .filter(|f| cleared || !f.cleared_by_vex())
            .map(crate::risk::Finding::key)
            .collect::<std::collections::HashSet<_>>()
    };
    let (ka, ka_live, kb) = (keys(&fa, true), keys(&fa, false), keys(&fb, true));
    let old: HashMap<IpAddr, &crate::scan::Host> = a.hosts.iter().map(|h| (h.ip, h)).collect();
    let answered: HashMap<IpAddr, &crate::scan::Host> = b
        .hosts
        .iter()
        .filter(|h| h.responding)
        .map(|h| (h.ip, h))
        .collect();
    let udp_probed = udp_probed_in_both(&a.settings, &b.settings);
    // The new scan looked again at the evidence: the host answered, and a per-port finding's port
    // was checked again (TCP: ports checked; UDP: probed in both scans).
    let rechecked = |f: &crate::risk::Finding| {
        let Some(now) = answered.get(&f.ip) else {
            return f.port.is_none() && !b.observations.is_empty();
        };
        let Some(port) = f.port else { return true };
        let was_udp = old.get(&f.ip).is_some_and(|h| h.udp_open.contains(&port));
        let was_tcp = old.get(&f.ip).is_some_and(|h| h.open.contains(&port));
        (!was_udp || (udp_probed.contains(&port) && now.ports_checked))
            && (!was_tcp || crate::incremental::checked(now, port))
    };
    let new = fb
        .into_iter()
        .filter(|f| {
            let before = if f.cleared_by_vex() { &ka } else { &ka_live };
            !before.contains(&f.key())
        })
        .collect();
    let (mut resolved, mut unconfirmed) = (vec![], vec![]);
    for f in fa.into_iter().filter(|f| !kb.contains(&f.key())) {
        let checked = rechecked(&f);
        if checked {
            resolved.push(f);
        } else {
            unconfirmed.push(f);
        }
    }
    (new, resolved, unconfirmed)
}

/// Timeline of one device (MAC or IP address) across every saved scan and capture, oldest first:
/// first/last seen, address, MAC and hostname changes, and port changes between comparable
/// completed scans. For the GUI and `devices --history`.
pub fn device_history(path: &Path, query: &str) -> Result<crate::devices::DeviceHistory, String> {
    let key = crate::devices::HistoryKey::parse(query)?;
    // Cheap pre-filter: a snapshot that never spells the address cannot contain the device.
    let spelled = regex::bytes::Regex::new(&format!(
        "(?i){}",
        key.needles()
            .iter()
            .map(|n| regex::escape(n))
            .collect::<Vec<_>>()
            .join("|")
    ))
    .map_err(|e| e.to_string())?;
    let c = open_read(path)?;
    let mut s = c
        .prepare(
            "SELECT id,timestamp,snapshot,EXISTS(SELECT 1 FROM scan_hosts WHERE scan_id=scans.id) \
             FROM scans ORDER BY id ASC",
        )
        .map_err(|e| e.to_string())?;
    let mut rows = s.query([]).map_err(|e| e.to_string())?;
    let mut history = crate::devices::HistoryBuilder::new(key, query);
    while let Some(r) = rows.next().map_err(|e| e.to_string())? {
        let (id, ts, streamed): (i64, i64, bool) = (
            r.get(0).map_err(|e| e.to_string())?,
            r.get(1).map_err(|e| e.to_string())?,
            r.get(3).map_err(|e| e.to_string())?,
        );
        let Ok(data) = r.get_ref(2).and_then(|v| Ok(v.as_str()?)) else {
            history.unreadable();
            continue;
        };
        // The hosts of a batch-written scan are not in the text, so those are never skipped.
        if !streamed && !spelled.is_match(data.as_bytes()) {
            history.skip();
            continue;
        }
        match snapshot_of(&c, id, data) {
            Ok(snapshot) => history.add(id, ts, &snapshot),
            Err(_) => history.unreadable(),
        }
    }
    Ok(history.finish())
}

/// Export in `json`, `csv`, `html`, `nmap`/`xml`, `md`/`markdown` or `jsonl`, stamping the
/// formats that carry a scan time (html, nmap, md, jsonl) with `timestamp` (Unix seconds; 0 =
/// not recorded).
pub fn export_at(snapshot: &Snapshot, format: &str, timestamp: i64) -> Result<String, String> {
    match format {
        "json" => crate::schema::object("scan", snapshot),
        "csv" => {
            let mut out = String::from(
                "IP,MAC,Responding,Hostname,Open ports,Identity,Observation protocol,Note\r\n",
            );
            let mut row = |fields: Vec<String>| {
                out.push_str(
                    &fields
                        .iter()
                        .map(|s| crate::scan::csv_cell(s))
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push_str("\r\n");
            };
            for h in &snapshot.hosts {
                row(vec![
                    h.ip.to_string(),
                    h.mac.clone(),
                    h.responding.to_string(),
                    h.hostname.clone(),
                    h.open
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(" "),
                    serde_json::to_string(&h.identity).unwrap_or_default(),
                    String::new(),
                    snapshot.notes.get(&h.ip).cloned().unwrap_or_default(),
                ]);
            }
            for o in &snapshot.observations {
                row(vec![
                    o.ip.map(|v| v.to_string()).unwrap_or_default(),
                    o.mac.clone(),
                    "observed".into(),
                    String::new(),
                    String::new(),
                    serde_json::to_string(&o.fields).unwrap_or_default(),
                    o.protocol.clone(),
                    String::new(),
                ]);
            }
            Ok(out)
        }
        "html" => Ok(crate::report::html(snapshot, None, timestamp)),
        "nmap" | "xml" => Ok(crate::nmap::export(snapshot, timestamp)),
        "md" | "markdown" => Ok(crate::report::markdown(snapshot, None, timestamp)),
        "jsonl" => crate::report::jsonl(snapshot, timestamp),
        "cyclonedx" | "cdx" => Ok(crate::cyclonedx::export(snapshot, timestamp)),
        other => match crate::compliance::Standard::from_format(other) {
            Some((standard, csv)) => Ok(crate::compliance::export(snapshot, standard, csv, timestamp)),
            None => Err("Choose json, csv, html, nmap, md, jsonl or cyclonedx, or compliance-iec62443, compliance-nis2 or compliance-cis (add -csv for CSV)".into()),
        },
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_that_was_not_fully_checked_does_not_lose_udp_ports_or_identity() {
        let mut a = snapshot();
        a.settings.udp = true;
        a.settings.udp_ports = "161".into();
        let h = &mut a.hosts[0];
        h.responding = true;
        h.ports_checked = true;
        h.udp_open = vec![161];
        h.identity.insert("svc.80".into(), "http".into());
        // The new scan paused the host: nothing after the TCP phase was probed.
        let mut b = a.clone();
        let h = &mut b.hosts[0];
        h.ports_checked = false;
        h.udp_open.clear();
        h.identity.clear();
        let changes = diff(&a, &b).unwrap().join("\n");
        assert!(!changes.contains("161"), "{changes}");
        assert!(!changes.contains("svc.80"), "{changes}");
        // The same data from a fully checked host is a real change.
        b.hosts[0].ports_checked = true;
        let changes = diff(&a, &b).unwrap().join("\n");
        assert!(
            changes.contains("161") && changes.contains("svc.80"),
            "{changes}"
        );
    }

    #[test]
    fn an_incremental_scan_reports_a_detail_removed_on_a_rechecked_port() {
        let mut a = snapshot();
        let h = &mut a.hosts[0];
        h.responding = true;
        h.ports_checked = true;
        h.open = vec![22];
        h.identity.insert("ssh.22".into(), "weak cipher".into());
        // Incremental scan: port 22 was rechecked (still open) but no longer carries the detail.
        // ports_checked is false, so only the per-port recheck mark makes this a real removal.
        let mut b = a.clone();
        let h = &mut b.hosts[0];
        h.ports_checked = false;
        h.identity.remove("ssh.22");
        h.identity.insert("incr.rechecked".into(), "22".into());
        let changes = diff(&a, &b).unwrap().join("\n");
        assert!(changes.contains("ssh.22"), "{changes}");
    }

    #[test]
    fn the_sent_log_is_stored_and_old_snapshots_have_none() {
        let mut s = snapshot();
        s.sent = vec![crate::sendlog::SentEntry {
            kind: crate::sendlog::PacketKind::UdpProbe,
            detail: "dns/53".into(),
            count: 3,
        }];
        let text = serde_json::to_string(&s).unwrap();
        assert!(text.contains(r#""kind":"udp-probe""#), "{text}");
        let back: Snapshot = serde_json::from_str(&text).unwrap();
        assert_eq!(back.sent, s.sent);
        // A snapshot saved before the field existed loads with an empty log (no migration needed).
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value.as_object_mut().unwrap().remove("sent");
        let old: Snapshot = serde_json::from_value(value).unwrap();
        assert!(old.sent.is_empty());
    }
    fn snapshot() -> Snapshot {
        Snapshot {
            sent: vec![],
            targets: "127.0.0.1".into(),
            complete: true,
            settings: Settings::default(),
            hosts: vec![Host {
                ip: "127.0.0.1".parse().unwrap(),
                responding: true,
                ping: None,
                ttl: None,
                hostname: "<script>".into(),
                mac: String::new(),
                open: vec![502],
                closed: 0,
                unanswered: 0,
                errors: vec![],
                ports_checked: true,
                identity: BTreeMap::from([("Modbus.firmware".into(), "1.0".into())]),
                udp_open: vec![],
                trace: vec![],
            }],
            observations: vec![],
            notes: BTreeMap::new(),
        }
    }
    #[test]
    fn inventory_roundtrip_and_semantic_diff() {
        let path = std::env::temp_dir().join(format!(
            "netscope-test-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let a = snapshot();
        let id = save(&path, &a).unwrap();
        let mut b = load(&path, id).unwrap();
        assert_eq!(list(&path).unwrap()[0].id, id);
        b.hosts[0].open.push(4840);
        b.hosts[0]
            .identity
            .insert("Modbus.firmware".into(), "2.0".into());
        let changes = diff(&a, &b).unwrap();
        assert!(changes.iter().any(|s| s.contains("4840 newly open")));
        assert!(changes.iter().any(|s| s.contains("firmware changed")));
        b.complete = false;
        assert!(diff(&a, &b).is_err());
        std::fs::remove_file(path).unwrap();
    }
    fn temp_db(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "netscope-{tag}-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn remove_db(path: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_owned();
            p.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(p));
        }
    }

    #[test]
    fn volatile_identity_keys_are_not_reported() {
        let mut a = snapshot();
        a.hosts[0]
            .identity
            .insert("tls.443.days_left".into(), "40".into());
        a.hosts[0]
            .identity
            .insert("tls.443.expired".into(), "false".into());
        let mut b = a.clone();
        b.hosts[0]
            .identity
            .insert("tls.443.days_left".into(), "39".into());
        assert_eq!(diff(&a, &b).unwrap(), Vec::<String>::new());
        // Gaining or losing only the volatile key is not reported either.
        b.hosts[0].identity.remove("tls.443.days_left");
        assert_eq!(diff(&a, &b).unwrap(), Vec::<String>::new());
        // SMB clock offset and server start date drift without a device change.
        a.hosts[0]
            .identity
            .insert("smb.445.clock_skew".into(), "in sync (< 2 min)".into());
        b.hosts[0]
            .identity
            .insert("smb.445.clock_skew".into(), "+5 min".into());
        b.hosts[0]
            .identity
            .insert("smb.445.boot_time".into(), "2026-11-01".into());
        assert_eq!(diff(&a, &b).unwrap(), Vec::<String>::new());
        // The reasons and scores of a conclusion are not a change; the conclusion is.
        for (k, v) in [
            ("os.guess", "Linux"),
            ("os.confidence", "60%"),
            ("os.evidence", "initial TTL 64"),
            ("device.confidence", "40%"),
        ] {
            a.hosts[0].identity.insert(k.into(), v.into());
        }
        b = a.clone();
        b.hosts[0]
            .identity
            .insert("os.confidence".into(), "75%".into());
        b.hosts[0].identity.insert(
            "os.evidence".into(),
            "initial TTL 64; TCP options M,S,T,N,W".into(),
        );
        b.hosts[0]
            .identity
            .insert("device.confidence".into(), "55%".into());
        assert_eq!(diff(&a, &b).unwrap(), Vec::<String>::new());
        b.hosts[0]
            .identity
            .insert("os.guess".into(), "Windows".into());
        assert_eq!(diff(&a, &b).unwrap().len(), 1);
        b.hosts[0]
            .identity
            .insert("os.guess".into(), "Linux".into());
        // Expiry is reported once, when the expired flag flips.
        b.hosts[0]
            .identity
            .insert("tls.443.expired".into(), "true".into());
        let changes = diff(&a, &b).unwrap();
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert!(changes[0].contains("tls.443.expired changed: false → true"));
    }

    #[test]
    fn removed_identity_keys_are_reported() {
        let mut a = snapshot();
        a.hosts[0].open = vec![22, 502];
        for (k, v) in [
            ("ssh.22.weak", "diffie-hellman-group1-sha1"),
            ("svc.502", "modbus"),
            ("svc.502.product", "PLC"),
        ] {
            a.hosts[0].identity.insert(k.into(), v.into());
        }
        let mut b = a.clone();
        b.hosts[0].identity.remove("ssh.22.weak");
        let changes = diff(&a, &b).unwrap();
        assert_eq!(
            changes,
            ["127.0.0.1: ssh.22.weak no longer reported (was: diffie-hellman-group1-sha1)"]
        );
        // A port that closed is reported once, not once per identity key it carried.
        b.hosts[0].open = vec![22];
        b.hosts[0].identity.retain(|k, _| !k.starts_with("svc.502"));
        b.hosts[0].identity.remove("Modbus.firmware");
        let changes = diff(&a, &b).unwrap();
        assert!(
            changes
                .iter()
                .any(|c| c.contains("port 502 no longer observed open"))
        );
        assert!(
            changes
                .iter()
                .any(|c| c.contains("Modbus.firmware no longer reported"))
        );
        assert!(
            !changes.iter().any(|c| c.contains("svc.502")),
            "{changes:?}"
        );
    }

    #[test]
    fn udp_ports_diff_only_when_probed_in_both() {
        let mut a = snapshot();
        a.settings.udp = true;
        a.settings.udp_ports = "161,1900".into();
        let mut b = a.clone();
        b.settings.udp_ports = "53,161".into();
        b.hosts[0].udp_open = vec![53, 161];
        b.hosts[0]
            .identity
            .insert("udp.53".into(), "DNS answer".into());
        b.hosts[0]
            .identity
            .insert("udp.161".into(), "SNMP sysDescr: x".into());
        let changes = diff(&a, &b).unwrap();
        assert_eq!(
            changes,
            [
                "127.0.0.1: UDP port 161 newly answering",
                "127.0.0.1: udp.161 identified: SNMP sysDescr: x"
            ],
            "port 53 was not probed in the old scan"
        );
        let changes = diff(&b, &a).unwrap();
        assert_eq!(
            changes,
            ["127.0.0.1: UDP port 161 no longer answering (not proof of closure)"]
        );
        // Without UDP probing in both scans nothing UDP is compared (and the scans are refused).
        let mut c = b.clone();
        c.settings.udp = false;
        assert!(diff(&a, &c).unwrap_err().contains("UDP probes"));
    }

    #[test]
    fn detection_settings_must_match_and_are_named() {
        let a = snapshot();
        let mut b = a.clone();
        b.settings.services = true;
        b.settings.os_detect = true;
        let e = diff(&a, &b).unwrap_err();
        assert!(
            e.contains("service detection") && e.contains("OS detection"),
            "{e}"
        );
        let mut b = a.clone();
        b.settings.ports = "8080, 443,80".into();
        assert!(diff(&a, &b).is_ok(), "same port set written differently");
        b.settings.ports = "1-1000".into();
        assert!(diff(&a, &b).unwrap_err().contains("TCP ports"));
    }

    #[test]
    fn observation_diff_is_a_multiset_per_mac_ip_protocol() {
        let obs = |ip: &str, name: &str| Observation {
            protocol: "DHCP".into(),
            mac: "AA:BB:CC:00:11:22".into(),
            ip: Some(ip.parse().unwrap()),
            fields: BTreeMap::from([("hostname".into(), name.into())]),
        };
        let mut a = snapshot();
        a.observations = vec![
            obs("10.0.0.1", "x"),
            obs("10.0.0.2", "y"),
            obs("10.0.0.2", "y"),
        ];
        let mut b = a.clone();
        b.observations.reverse();
        assert_eq!(diff(&a, &b).unwrap(), Vec::<String>::new());
        b.observations[0]
            .fields
            .insert("hostname".into(), "z".into());
        assert_eq!(
            diff(&a, &b).unwrap(),
            ["AA:BB:CC:00:11:22 (10.0.0.2) DHCP: observed identity changed"]
        );
        b.observations.push(obs("10.0.0.2", "w"));
        let changes = diff(&a, &b).unwrap();
        assert_eq!(
            changes,
            [
                "AA:BB:CC:00:11:22 (10.0.0.2) DHCP: observed identity changed",
                "AA:BB:CC:00:11:22 (10.0.0.2): new DHCP observation"
            ]
        );
    }

    #[test]
    fn old_imports_with_full_nmap_args_compare_by_target() {
        let mut a = snapshot();
        a.targets = "nmap -sV -oX a.xml 127.0.0.1".into();
        let mut b = a.clone();
        b.targets = "nmap -sV -oX b.xml 127.0.0.1".into();
        assert!(diff(&a, &b).is_ok());
        b.targets = "nmap -sV -oX b.xml 127.0.0.2".into();
        assert!(diff(&a, &b).unwrap_err().contains("targets"));
    }

    #[test]
    fn concurrent_writers_wait_for_each_other_instead_of_failing() {
        // The desktop, `monitor` and the CLI may use one inventory at the same time, also while
        // it is created: every save must wait for the lock (busy timeout) and the schema must
        // be migrated exactly once.
        let path = temp_db("concurrent");
        let threads: Vec<_> = (0..6)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for _ in 0..5 {
                        save(&path, &snapshot()).unwrap();
                        list(&path).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(list(&path).unwrap().len(), 30);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_initialises_once_and_upgrades_legacy_databases() {
        let path = temp_db("schema");
        {
            // A database written by an older version: tables exist, user_version is 0.
            let c = Connection::open(&path).unwrap();
            c.execute_batch(SCHEMA).unwrap();
            c.execute(
                "INSERT INTO scans(timestamp,targets,complete,hosts,snapshot) VALUES(1,'x',1,0,?1)",
                [serde_json::to_string(&snapshot()).unwrap()],
            )
            .unwrap();
        }
        let version = |c: &Connection| -> i64 {
            c.query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap()
        };
        let c = open(&path).unwrap();
        assert_eq!(version(&c), SCHEMA_VERSION);
        let mode: String = c
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        drop(c);
        assert_eq!(list(&path).unwrap().len(), 1, "existing rows survive");
        assert_eq!(load(&path, 1).unwrap().targets, "127.0.0.1");
        // Later opens skip the DDL and keep working; a newer schema is never downgraded.
        open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version=99")
            .unwrap();
        assert_eq!(version(&open(&path).unwrap()), 99);
        save(&path, &snapshot()).unwrap();
        assert_eq!(list(&path).unwrap().len(), 2);
        remove_db(&path);
        // A fresh file gets the schema.
        let fresh = temp_db("fresh");
        assert_eq!(version(&open(&fresh).unwrap()), SCHEMA_VERSION);
        assert!(list(&fresh).unwrap().is_empty());
        remove_db(&fresh);
    }

    fn mac_host(ip: &str, mac: &str, name: &str, identity: &[(&str, &str)]) -> Host {
        Host {
            mac: mac.into(),
            hostname: name.into(),
            ..host(ip, &[22, 443], identity)
        }
    }

    #[test]
    fn a_version_2_database_upgrades_and_keeps_its_devices_known() {
        let path = temp_db("schema-v2");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(SCHEMA).unwrap();
            c.execute_batch(
                "INSERT INTO known_devices VALUES('00:00:0C:00:00:01',10,20); INSERT INTO known_devices VALUES('06:11:22:33:44:55',10,30); INSERT INTO known_devices VALUES('ip:10.0.0.9',10,40); INSERT INTO known_devices VALUES('odd key',10,50); PRAGMA user_version=2;",
            )
            .unwrap();
        }
        let c = open(&path).unwrap();
        let version: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let mut seeded: Vec<(String, String)> = c
            .prepare("SELECT device_key,kind FROM device_identifiers")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        seeded.sort();
        let seeded: Vec<(&str, &str)> = seeded
            .iter()
            .map(|r| (r.0.as_str(), r.1.as_str()))
            .collect();
        assert_eq!(
            seeded,
            [
                ("00:00:0C:00:00:01", "mac"),
                ("06:11:22:33:44:55", "random_mac"),
                ("ip:10.0.0.9", "ip")
            ],
            "a key that is not a MAC or an IP stays known but has no identifier"
        );
        // Opening again changes nothing.
        drop(c);
        let c = open(&path).unwrap();
        let count = |table: &str| -> i64 {
            c.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count("device_identifiers"), 3);
        assert_eq!(count("baseline_devices"), 0);
        drop(c);
        // The same devices in the next monitoring cycle raise no new-device alert.
        let snapshot = Snapshot {
            hosts: vec![
                mac_host("10.0.0.5", "00:00:0C:00:00:01", "", &[]),
                mac_host("10.0.0.6", "06:11:22:33:44:55", "", &[]),
                mac_host("10.0.0.9", "", "", &[]),
            ],
            ..snapshot()
        };
        let devices = crate::devices::merge(&snapshot.hosts, &snapshot.observations);
        let matches = resolve_devices(&path, &devices).unwrap();
        assert!(matches.iter().all(|m| !m.new), "{matches:?}");
        let ctx = crate::monitor::Context {
            keys: crate::identity::key_map(&devices, &matches),
            ..Default::default()
        };
        let alerts = crate::monitor::evaluate_with(
            None,
            &snapshot,
            &known_devices(&path).unwrap(),
            &crate::monitor::Policy::default(),
            &ctx,
            100,
        );
        assert!(alerts.is_empty(), "{alerts:?}");
        remove_db(&path);
    }

    #[test]
    fn recording_devices_follows_a_device_across_address_and_mac_changes() {
        let path = temp_db("record-devices");
        let identity = [
            ("ssh.22.hostkey_sha256", "AAAA"),
            ("tls.443.spki_sha256", "BBBB"),
        ];
        let first = crate::devices::merge(
            &[mac_host(
                "10.0.0.5",
                "02:00:00:00:00:01",
                "tablet",
                &identity,
            )],
            &[],
        );
        let m = record_devices(&path, &first, 100).unwrap();
        assert!(m[0].new);
        assert_eq!(m[0].key, "02:00:00:00:00:01");
        // A week later: new address, new random MAC.
        let later = crate::devices::merge(
            &[mac_host(
                "10.0.0.77",
                "06:11:22:33:44:55",
                "tablet",
                &identity,
            )],
            &[],
        );
        assert!(!resolve_devices(&path, &later).unwrap()[0].new);
        let m = record_devices(&path, &later, 200).unwrap();
        assert_eq!((m[0].new, m[0].key.as_str()), (false, "02:00:00:00:00:01"));
        let known = known_devices(&path).unwrap();
        assert_eq!(known.len(), 1, "one device, not two: {known:?}");
        assert_eq!(known["02:00:00:00:00:01"], (100, 200));
        // A different device that only shares weak identifiers is a second one.
        let other = crate::devices::merge(
            &[mac_host(
                "10.0.0.9",
                "06:aa:aa:aa:aa:aa",
                "tablet",
                &[("tls.443.spki_sha256", "BBBB")],
            )],
            &[],
        );
        let m = record_devices(&path, &other, 300).unwrap();
        assert!(m[0].new, "{m:?}");
        assert_eq!(known_devices(&path).unwrap().len(), 2);
        remove_db(&path);
    }

    #[test]
    fn a_device_keeps_a_bounded_number_of_identifier_values() {
        let path = temp_db("identifier-cap");
        let identity = [
            ("ssh.22.hostkey_sha256", "AAAA"),
            ("tls.443.spki_sha256", "BBBB"),
        ];
        for n in 0..20u8 {
            let d = crate::devices::merge(
                &[mac_host(
                    &format!("10.0.0.{}", n + 10),
                    &format!("06:00:00:00:00:{n:02x}"),
                    "tablet",
                    &identity,
                )],
                &[],
            );
            let m = record_devices(&path, &d, 100 + i64::from(n)).unwrap();
            assert_eq!(m[0].key, "06:00:00:00:00:00", "round {n}");
        }
        let c = open(&path).unwrap();
        let count = |kind: &str| -> usize {
            c.query_row(
                "SELECT count(*) FROM device_identifiers WHERE kind=?1",
                [kind],
                |r| r.get::<_, i64>(0),
            )
            .unwrap() as usize
        };
        assert_eq!(count("random_mac"), crate::identity::MAX_VALUES_PER_KIND);
        assert_eq!(count("ip"), crate::identity::MAX_VALUES_PER_KIND);
        assert_eq!(count("ssh_host_key"), 1);
        remove_db(&path);
    }

    #[test]
    fn list_alerts_since_filters_by_time_and_scope_without_a_limit() {
        use crate::monitor::Alert;
        let path = temp_db("alerts-since");
        let alert = |t: i64, subject: &str| Alert {
            timestamp: t,
            severity: crate::risk::Severity::High,
            kind: "new-device".into(),
            subject: subject.into(),
            message: format!("New device {subject}"),
        };
        let mut a = snapshot();
        a.targets = "10.0.0.0/24".into();
        let mut b = snapshot();
        b.targets = "10.0.1.0/24".into();
        let scan_a = save(&path, &a).unwrap();
        let scan_b = save(&path, &b).unwrap();
        let many: Vec<Alert> = (0..3000).map(|i| alert(10 + i, "10.0.0.1")).collect();
        save_alerts(&path, scan_a, &many).unwrap();
        save_alerts(&path, scan_b, &[alert(5000, "10.0.1.1")]).unwrap();
        // no row limit, oldest first
        let all = list_alerts_since(&path, 0, None).unwrap();
        assert_eq!(all.len(), 3001);
        assert_eq!(all[0].timestamp, 10);
        assert_eq!(all[3000].subject, "10.0.1.1");
        // time bound is inclusive
        assert_eq!(list_alerts_since(&path, 3009, None).unwrap().len(), 2);
        assert_eq!(list_alerts_since(&path, 5001, None).unwrap().len(), 0);
        // scope: only alerts of scans of those targets
        let only_b = list_alerts_since(&path, 0, Some("10.0.1.0/24")).unwrap();
        assert_eq!(only_b, vec![alert(5000, "10.0.1.1")]);
        assert_eq!(
            list_alerts_since(&path, 0, Some("10.0.0.0/24"))
                .unwrap()
                .len(),
            3000
        );
        assert!(
            list_alerts_since(&path, 0, Some("other"))
                .unwrap()
                .is_empty()
        );
        // the newest-first view with a limit is unchanged
        assert_eq!(list_alerts(&path, 1).unwrap()[0].timestamp, 5000);
        remove_db(&path);
    }

    #[test]
    fn a_database_from_before_the_alert_index_still_opens_and_upgrades() {
        let path = temp_db("schema-v1");
        {
            // Schema version 1: the tables without the alerts time index.
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE scans(id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, targets TEXT NOT NULL, complete INTEGER NOT NULL, hosts INTEGER NOT NULL, snapshot TEXT NOT NULL); CREATE TABLE known_devices(key TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL); CREATE TABLE alerts(id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, scan_id INTEGER NOT NULL, severity TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, message TEXT NOT NULL); \
                 INSERT INTO scans(timestamp,targets,complete,hosts,snapshot) VALUES(1,'t',1,0,'{}'); \
                 INSERT INTO alerts(timestamp,scan_id,severity,kind,subject,message) VALUES(7,1,'high','new-device','a','m'); \
                 PRAGMA user_version=1;",
            )
            .unwrap();
        }
        let old = list_alerts_since(&path, 0, Some("t")).unwrap();
        assert_eq!(old.len(), 1, "old alerts are readable without new data");
        assert_eq!(old[0].timestamp, 7);
        let c = open(&path).unwrap();
        let version: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let indexes: i64 = c
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='alerts_by_time'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(indexes, 1);
        drop(c);
        remove_db(&path);
    }

    #[test]
    fn report_escapes_device_content() {
        let mut s = snapshot();
        s.hosts[0]
            .identity
            .insert("name".into(), "<script>alert(1)</script>".into());
        let html = export_at(&s, "html", 0).unwrap();
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    fn host(ip: &str, open: &[u16], identity: &[(&str, &str)]) -> Host {
        Host {
            ip: ip.parse().unwrap(),
            responding: true,
            ping: None,
            ttl: None,
            hostname: String::new(),
            mac: String::new(),
            open: open.to_vec(),
            closed: 0,
            unanswered: 0,
            errors: vec![],
            ports_checked: true,
            identity: identity
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            udp_open: vec![],
            trace: vec![],
        }
    }

    #[test]
    fn diff_report_is_structured_and_text_is_derived_from_it() {
        let mut a = snapshot();
        a.targets = "10.0.0.1-3".into();
        a.hosts = vec![
            host("10.0.0.1", &[22], &[("svc.22", "ssh OpenSSH 9.6p1")]),
            host("10.0.0.2", &[80], &[]),
        ];
        let mut b = a.clone();
        b.hosts[0].open.push(443);
        b.hosts[0]
            .identity
            .insert("svc.22".into(), "ssh OpenSSH 9.7p1".into());
        b.hosts[0].hostname = "new".into();
        b.hosts.remove(1);
        b.hosts.push(host("10.0.0.3", &[], &[]));
        let report = diff_report(&a, &b, &IgnoreList::new(&[])).unwrap();
        assert_eq!(report.lines(), diff(&a, &b).unwrap());
        assert_eq!(
            report.changes[0],
            Change::PortOpened {
                ip: "10.0.0.1".parse().unwrap(),
                protocol: "tcp",
                port: 443
            }
        );
        let s = &report.summary;
        assert_eq!(
            (
                s.tcp_opened,
                s.identity_changed,
                s.hosts_added,
                s.hosts_removed
            ),
            (1, 1, 1, 1)
        );
        let json: serde_json::Value =
            serde_json::from_str(&diff_output(&a, &b, "json", &IgnoreList::new(&[])).unwrap())
                .unwrap();
        assert_eq!(json["changes"][0]["kind"], "port_opened");
        assert_eq!(json["changes"][0]["protocol"], "tcp");
        assert_eq!(json["changes"][1]["kind"], "identity_changed");
        assert_eq!(json["changes"][1]["old"], "ssh OpenSSH 9.6p1");
        assert_eq!(json["summary"]["hosts_removed"], 1);
        assert_eq!(json["ignored_keys"][0], "*.days_left");
        assert_eq!(json["schema"], "network-scope/diff/v1");
        let wrapped: serde_json::Value =
            serde_json::from_str(&diff_output(&a, &b, "lines", &IgnoreList::new(&[])).unwrap())
                .unwrap();
        assert_eq!(wrapped["schema"], "network-scope/diff-lines/v1");
        let lines: Vec<String> = serde_json::from_value(wrapped["lines"].clone()).unwrap();
        assert_eq!(lines, diff(&a, &b).unwrap());
        assert!(diff_output(&a, &b, "xml", &IgnoreList::new(&[])).is_err());
        // UDP changes are categorised separately.
        a.settings.udp = true;
        a.settings.udp_ports = "161".into();
        let mut c = a.clone();
        c.hosts[0].udp_open = vec![161];
        let r = diff_report(&a, &c, &IgnoreList::new(&[])).unwrap();
        assert_eq!((r.summary.udp_opened, r.summary.tcp_opened), (1, 0));
    }

    #[test]
    fn prune_deletes_old_scans_with_their_rows_and_keeps_the_newest_complete_one() {
        let path = temp_db("prune");
        let alert = |t: i64, subject: &str| crate::monitor::Alert {
            timestamp: t,
            severity: crate::risk::Severity::High,
            kind: "new-device".into(),
            subject: subject.into(),
            message: format!("New device {subject}"),
        };
        let (mut a, mut b) = (snapshot(), snapshot());
        a.targets = "10.0.0.0/24".into();
        b.targets = "10.1.0.0/24".into();
        for t in 1..=4 {
            save_at(&path, &a, t * 100).unwrap(); // #1 to #4
        }
        save_at(&path, &b, 150).unwrap(); // #5
        let mut partial = a.clone();
        partial.complete = false;
        save_at(&path, &partial, 500).unwrap(); // #6
        save_alerts(&path, 1, &[alert(100, "10.0.0.1")]).unwrap();
        save_alerts(&path, 4, &[alert(400, "10.0.0.1")]).unwrap();
        let ids = || -> Vec<i64> { list(&path).unwrap().iter().map(|e| e.id).collect() };
        let count = |sql: &str| -> i64 {
            open(&path)
                .unwrap()
                .query_row(sql, [], |r| r.get(0))
                .unwrap()
        };
        assert!(count("SELECT count(*) FROM hosts WHERE scan_id=1") > 0);
        // The newest scan of the first scope is partial: the newest complete one stays too.
        let rule = Prune {
            scope: Some("10.0.0.0/24"),
            keep: Some(1),
            dry_run: true,
            ..Default::default()
        };
        let would = Pruned {
            deleted: 3,
            kept: 3,
        };
        assert_eq!(prune(&path, &rule).unwrap(), would);
        assert_eq!(ids().len(), 6, "a dry run deletes nothing");
        let rule = Prune {
            dry_run: false,
            ..rule
        };
        assert_eq!(prune(&path, &rule).unwrap(), would);
        assert_eq!(ids(), [6, 5, 4]);
        assert_eq!(
            count("SELECT count(*) FROM hosts WHERE scan_id IN (1,2,3)"),
            0
        );
        assert_eq!(
            count("SELECT count(*) FROM alerts"),
            1,
            "the alert of scan #4"
        );
        assert!(count("SELECT count(*) FROM hosts WHERE scan_id=4") > 0);
        // By age, every scope: only the partial scan is neither new enough nor the newest
        // complete scan of its scope.
        let by_age = Prune {
            before: Some(1000),
            ..Default::default()
        };
        assert_eq!(
            prune(&path, &by_age).unwrap(),
            Pruned {
                deleted: 1,
                kept: 2
            }
        );
        assert_eq!(ids(), [5, 4]);
        assert_eq!(prune(&path, &by_age).unwrap().deleted, 0);
        // A scan listed while incomplete that finished before the delete ran is now the newest
        // complete one of its scope: the delete leaves it.
        save_at(&path, &partial, 600).unwrap(); // #7
        let mut c = open(&path).unwrap();
        c.execute("UPDATE scans SET complete=1 WHERE id=7", [])
            .unwrap();
        assert_eq!(delete_scans(&mut c, &[7], true).unwrap(), 0);
        assert_eq!(ids(), [7, 5, 4]);
        assert_eq!(delete_scans(&mut c, &[7], false).unwrap(), 1);
        drop(c);
        // One scan by its id, also the newest of its scope.
        delete(&path, 5).unwrap();
        assert_eq!(ids(), [4]);
        assert_eq!(count("SELECT count(*) FROM hosts WHERE scan_id=5"), 0);
        remove_db(&path);
    }

    #[test]
    fn a_finding_that_is_no_longer_cleared_by_vex_is_new() {
        let mut a = snapshot();
        a.hosts = vec![host("10.0.0.1", &[23], &[("svc.23", "telnet")])];
        let live = crate::risk::analyze_snapshot(&a);
        assert!(!live.is_empty());
        let mut cleared = live.clone();
        for f in &mut cleared {
            f.vex = Some(crate::vex::Applied {
                state: crate::vex::State::NotAffected,
                justification: String::new(),
                detail: String::new(),
                source: "VEX-1".into(),
            });
        }
        let new = |fa: &Findings, fb: &Findings| {
            finding_changes_of(&a, &a, fa.clone(), fb.clone()).0.len()
        };
        assert_eq!(new(&cleared, &live), live.len(), "cleared before, live now");
        assert_eq!(new(&cleared, &cleared), 0, "cleared in both scans");
        assert_eq!(new(&live, &live), 0);
        assert_eq!(
            new(&live, &cleared),
            0,
            "newly cleared is not a new finding"
        );
    }

    #[test]
    fn diff_reports_new_resolved_and_unconfirmed_findings() {
        let mut a = snapshot();
        a.targets = "10.0.0.1-2".into();
        a.hosts = vec![
            host("10.0.0.1", &[23], &[("svc.23", "telnet")]),
            host("10.0.0.2", &[21], &[("svc.21", "ftp")]),
        ];
        let mut b = a.clone();
        // Telnet closed and FTP opened on .1; .2 stopped answering.
        b.hosts[0] = host("10.0.0.1", &[21], &[("svc.21", "ftp")]);
        b.hosts[1].responding = false;
        let r = diff_report(&a, &b, &IgnoreList::new(&[])).unwrap();
        let ids =
            |l: &[crate::risk::Finding]| -> Vec<String> { l.iter().map(|f| f.key()).collect() };
        assert_eq!(ids(&r.new_findings), ["10.0.0.1|21|ftp-cleartext"]);
        assert_eq!(ids(&r.resolved_findings), ["10.0.0.1|23|telnet-open"]);
        assert_eq!(ids(&r.unconfirmed_findings), ["10.0.0.2|21|ftp-cleartext"]);
        assert_eq!(r.summary.new_findings, 1);
        assert_eq!(
            r.summary.highest_new_severity,
            Some(crate::risk::Severity::Medium)
        );
        let text = r.text();
        assert!(text.contains("new finding: MEDIUM 10.0.0.1:21"), "{text}");
        assert!(
            text.contains("resolved finding: HIGH 10.0.0.1:23"),
            "{text}"
        );
        assert!(text.contains("not re-checked"), "{text}");
        // Findings never leak into the legacy change lines.
        assert!(!diff(&a, &b).unwrap().iter().any(|l| l.contains("finding")));
        let same = diff_report(&a, &a, &IgnoreList::new(&[])).unwrap();
        assert_eq!(same.text(), "No changes.");
        // A UDP finding whose port the new scan did not probe is not "resolved".
        let mut a = snapshot();
        a.settings.udp = true;
        a.settings.udp_ports = "161".into();
        a.hosts[0].udp_open = vec![161];
        a.hosts[0]
            .identity
            .insert("udp.161".into(), "SNMP sysDescr: x".into());
        let mut b = a.clone();
        b.settings.udp_ports = "53".into();
        b.hosts[0].udp_open.clear();
        b.hosts[0].identity.remove("udp.161");
        let r = diff_report(&a, &b, &IgnoreList::new(&[])).unwrap();
        assert!(r.resolved_findings.is_empty(), "{r:?}");
        assert_eq!(ids(&r.unconfirmed_findings), ["127.0.0.1|161|snmp-public"]);
        // Probed in both and silent now: resolved.
        b.settings.udp_ports = "161".into();
        let r = diff_report(&a, &b, &IgnoreList::new(&[])).unwrap();
        assert_eq!(ids(&r.resolved_findings), ["127.0.0.1|161|snmp-public"]);
    }

    #[test]
    fn ignore_list_combines_builtin_and_user_patterns() {
        let list = IgnoreList::parse("http.*.title, .server ,snmp.uptime,,");
        assert!(list.matches("tls.443.days_left"), "built-in stays");
        assert!(list.matches("http.80.title"));
        assert!(!list.matches("http.80.titles"));
        assert!(list.matches("http.8080.server"));
        assert!(list.matches("snmp.uptime"));
        assert!(!list.matches("snmp.uptime2"));
        assert!(!list.matches("svc.80"));
        assert!(glob("a*b*c", "aXbYc") && !glob("a*b*c", "aXcYb"));
        assert!(glob("*", "") && !glob("ab*ba", "aba"));
        assert!(!glob("é*é", "é"), "no slicing inside a character");
        let mut a = snapshot();
        a.hosts[0]
            .identity
            .insert("http.80.title".into(), "a".into());
        let mut b = a.clone();
        b.hosts[0]
            .identity
            .insert("http.80.title".into(), "b".into());
        assert_eq!(diff(&a, &b).unwrap().len(), 1);
        let r = diff_report(&a, &b, &list).unwrap();
        assert!(r.changes.is_empty());
        assert!(r.ignored_keys.contains(&"*.server".to_string()));
    }

    #[test]
    fn export_at_stamps_the_scan_time_in_every_timed_format() {
        let s = snapshot();
        let ts = 1_700_000_000;
        assert!(
            export_at(&s, "html", ts)
                .unwrap()
                .contains("2023-11-14 22:13 UTC")
        );
        assert!(
            export_at(&s, "nmap", ts)
                .unwrap()
                .contains("start=\"1700000000\"")
        );
        assert!(
            export_at(&s, "md", ts)
                .unwrap()
                .contains("2023-11-14 22:13 UTC")
        );
        let line = export_at(&s, "jsonl", ts).unwrap();
        let v: serde_json::Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
        assert_eq!(v["timestamp"], ts);
        // Without a known time the exports say so instead of inventing 1970.
        assert!(
            export_at(&s, "html", 0)
                .unwrap()
                .contains("time not recorded")
        );
        assert!(
            export_at(&s, "markdown", 0)
                .unwrap()
                .contains("time not recorded")
        );
        let bom: serde_json::Value =
            serde_json::from_str(&export_at(&s, "cyclonedx", ts).unwrap()).unwrap();
        assert_eq!(bom["metadata"]["timestamp"], "2023-11-14T22:13:20Z");
        let bom: serde_json::Value =
            serde_json::from_str(&export_at(&s, "cyclonedx", 0).unwrap()).unwrap();
        assert!(
            bom["metadata"].get("timestamp").is_none(),
            "no invented 1970"
        );
        assert!(
            export_at(&s, "pdf", 0)
                .unwrap_err()
                .contains("jsonl or cyclonedx")
        );
    }

    #[test]
    fn device_history_lists_findings_appearing_and_resolved() {
        let path = temp_db("history-findings");
        let mac = "aa:bb:cc:00:11:22";
        let telnet = [("svc.23", "telnet")];
        let scan = |ip: &str, open: &[u16], identity: &[(&str, &str)]| {
            let mut s = snapshot();
            s.targets = "10.0.0.0/24".into();
            s.settings.ports = "22,23,80".into();
            s.hosts = vec![host(ip, open, identity)];
            s.hosts[0].mac = mac.into();
            s
        };
        let s1 = scan("10.0.0.5", &[22], &[]);
        // Telnet opens (and the device moves) ...
        let s2 = scan("10.0.0.6", &[22, 23], &telnet);
        // ... is closed again ...
        let s3 = scan("10.0.0.6", &[22], &[]);
        // ... and a scan of other ports says nothing about it.
        let mut s4 = scan("10.0.0.6", &[22, 23], &telnet);
        s4.settings.ports = "22,23".into();
        // A partial scan is ignored altogether.
        let mut s5 = scan("10.0.0.6", &[22], &[]);
        s5.complete = false;
        for s in [&s1, &s2, &s3, &s4, &s5] {
            save(&path, s).unwrap();
        }
        let h = device_history(&path, mac).unwrap();
        let findings: Vec<(&str, i64)> = h
            .events
            .iter()
            .filter(|e| e.kind.starts_with("finding"))
            .map(|e| (e.kind, e.scan_id))
            .collect();
        assert_eq!(
            findings,
            [("finding-appeared", 2), ("finding-resolved", 3)],
            "{:?}",
            h.events
        );
        let appeared = h
            .events
            .iter()
            .find(|e| e.kind == "finding-appeared")
            .unwrap();
        assert!(
            appeared.detail.contains("telnet-open") && appeared.detail.contains("10.0.0.6:23"),
            "{}",
            appeared.detail
        );
        let text = crate::devices::history_output(&h, "text").unwrap();
        assert!(text.contains("finding-resolved"), "{text}");
        remove_db(&path);
    }

    #[test]
    fn device_history_follows_a_mac_across_scans() {
        let path = temp_db("history");
        let mac = "aa-bb-cc-00-11-22";
        let mut s1 = snapshot();
        s1.targets = "10.0.0.0/24".into();
        s1.hosts = vec![host("10.0.0.5", &[22], &[])];
        s1.hosts[0].mac = mac.into();
        s1.hosts[0].hostname = "plc".into();
        let mut s2 = s1.clone();
        s2.hosts[0].ip = "10.0.0.6".parse().unwrap();
        s2.hosts[0].open = vec![22, 80];
        // A partial scan that lost port 22 says nothing about it.
        let mut partial = s2.clone();
        partial.complete = false;
        partial.hosts[0].open = vec![80];
        let mut other = s1.clone();
        other.hosts[0].mac = "11:22:33:44:55:66".into();
        for s in [&s1, &other, &s2, &partial] {
            save(&path, s).unwrap();
        }
        let h = device_history(&path, "AA:BB:CC:00:11:22").unwrap();
        assert_eq!(h.key, "mac");
        assert_eq!((h.sightings, h.scans), (3, 4));
        assert_eq!((h.first_scan, h.last_scan), (Some(1), Some(4)));
        assert_eq!(h.ips.len(), 2);
        assert_eq!(h.macs, ["AA:BB:CC:00:11:22"]);
        assert_eq!(h.open_tcp, [22, 80]);
        let kinds: Vec<_> = h.events.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, ["first-seen", "ip-changed", "port-opened"], "{h:?}");
        assert!(h.events[1].detail.contains("10.0.0.5 → 10.0.0.6"));
        // Keyed by IP: the device that held 10.0.0.5, including the MAC change.
        let by_ip = device_history(&path, "10.0.0.5").unwrap();
        assert_eq!((by_ip.key, by_ip.sightings), ("ip", 2));
        assert!(by_ip.events.iter().any(|e| e.kind == "mac-changed"));
        let text = crate::devices::history_output(&by_ip, "text").unwrap();
        assert!(text.contains("Seen in 2 of 4 saved scans"), "{text}");
        assert!(device_history(&path, "not-a-device").is_err());
        let none = device_history(&path, "10.9.9.9").unwrap();
        assert_eq!((none.sightings, none.scans, none.unreadable), (0, 4, 0));
        remove_db(&path);
    }

    #[test]
    fn device_history_counts_unreadable_scans() {
        let path = temp_db("history-unreadable");
        let mut s = snapshot();
        s.hosts = vec![host("10.0.0.5", &[22], &[])];
        for _ in 0..3 {
            save(&path, &s).unwrap();
        }
        open(&path)
            .unwrap()
            .execute(
                "UPDATE scans SET snapshot='{\"10.0.0.5\": damaged' WHERE id=2",
                [],
            )
            .unwrap();
        let h = device_history(&path, "10.0.0.5").unwrap();
        assert_eq!((h.sightings, h.scans, h.unreadable), (2, 3, 1));
        let text = crate::devices::history_text(&h);
        assert!(
            text.contains("1 of the saved scans could not be read"),
            "{text}"
        );
        // A damaged scan that never spells the address is skipped by the pre-filter, unread.
        let none = device_history(&path, "10.9.9.9").unwrap();
        assert_eq!((none.sightings, none.unreadable), (0, 0));
        remove_db(&path);
    }

    #[test]
    fn csv_export_has_a_row_per_host_and_observation_and_defuses_formulas() {
        let mut s = snapshot();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        s.hosts[0].hostname = "=HYPERLINK(\"x\")".into();
        s.hosts[0].mac = "00:11:22:33:44:55".into();
        s.hosts[0].open = vec![22, 502];
        s.notes.insert(ip, "rack 4, \"left\"".into());
        s.observations = vec![
            Observation {
                protocol: "lldp".into(),
                mac: "00:aa:bb:cc:dd:ee".into(),
                ip: Some("10.0.0.9".parse().unwrap()),
                fields: BTreeMap::from([("system".into(), "switch".into())]),
            },
            Observation {
                protocol: "cdp".into(),
                mac: "00:aa:bb:cc:dd:ff".into(),
                ip: None,
                fields: BTreeMap::new(),
            },
        ];
        let csv = export_at(&s, "csv", 0).unwrap();
        let rows: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(
            rows.len(),
            5,
            "header, host, 2 observations, final newline: {csv}"
        );
        assert!(rows[0].starts_with("IP,MAC,Responding,Hostname,Open ports"));
        assert_eq!(
            rows[1],
            r#""127.0.0.1","00:11:22:33:44:55","true","'=HYPERLINK(""x"")","22 502","{""Modbus.firmware"":""1.0""}","","rack 4, ""left""""#
        );
        assert_eq!(
            rows[2],
            r#""10.0.0.9","00:aa:bb:cc:dd:ee","observed","","","{""system"":""switch""}","lldp","""#
        );
        assert!(rows[3].starts_with(r#""","00:aa:bb:cc:dd:ff","observed","","","{}","cdp""#));
        assert_eq!(rows[4], "");
        // The other formats are reached through the same name; an unknown one lists them.
        assert!(export_at(&s, "cdx", 0).unwrap().contains("CycloneDX"));
        assert_eq!(export_at(&s, "cdx", 0), export_at(&s, "cyclonedx", 0));
        let e = export_at(&s, "pdf", 0).unwrap_err();
        assert!(
            e.contains("json, csv, html") && e.contains("compliance-"),
            "{e}"
        );
    }

    #[test]
    fn touched_devices_keep_their_first_sighting() {
        let path = temp_db("touch");
        assert!(known_devices(&path).unwrap().is_empty());
        touch_devices(&path, &["mac:a".into(), "mac:b".into()], 100).unwrap();
        touch_devices(&path, &["mac:b".into(), "mac:c".into()], 250).unwrap();
        touch_devices(&path, &[], 999).unwrap();
        let known = known_devices(&path).unwrap();
        assert_eq!(known.len(), 3);
        assert_eq!(known["mac:a"], (100, 100));
        assert_eq!(known["mac:b"], (100, 250));
        assert_eq!(known["mac:c"], (250, 250));
        // Known by key alone: the registry has them even without identifiers.
        for registry in [
            device_registry_read(&path).unwrap(),
            device_registry(&path).unwrap(),
        ] {
            assert_eq!(registry.len(), 3);
            assert!(
                ["mac:a", "mac:b", "mac:c"]
                    .iter()
                    .all(|k| registry.contains_key(k))
            );
        }
        remove_db(&path);
    }

    #[test]
    fn hostname_and_mac_changes_are_reported_but_not_their_appearance() {
        let mut a = snapshot();
        a.hosts[0].hostname = "plc-1".into();
        a.hosts[0].mac = String::new();
        let mut b = a.clone();
        // A MAC that was not known before is not a change; a renamed host is.
        b.hosts[0].hostname = "plc-2".into();
        b.hosts[0].mac = "00:11:22:33:44:55".into();
        let r = diff_report(&a, &b, &IgnoreList::new(&[])).unwrap();
        assert_eq!(r.summary.attributes_changed, 1, "{:?}", r.changes);
        assert_eq!(
            r.lines(),
            vec!["127.0.0.1: hostname changed: plc-1 → plc-2"]
        );
        let mut c = b.clone();
        c.hosts[0].mac = "00:11:22:33:44:66".into();
        c.hosts[0].hostname = String::new();
        let r = diff_report(&b, &c, &IgnoreList::new(&[])).unwrap();
        assert_eq!(
            r.lines(),
            vec!["127.0.0.1: MAC changed: 00:11:22:33:44:55 → 00:11:22:33:44:66"]
        );
        assert_eq!(
            render_diff(&r, "pdf").unwrap_err(),
            "Choose json, text or lines"
        );
        assert!(render_diff(&r, "lines").unwrap().contains("MAC changed"));
    }

    #[test]
    fn a_damaged_inventory_is_an_error_for_every_reader_and_writer() {
        let path = temp_db("damaged");
        {
            // Every table exists, at the current version, but none has the columns asked for.
            let c = Connection::open(&path).unwrap();
            for table in [
                "scans",
                "scan_hosts",
                "alerts",
                "known_devices",
                "device_identifiers",
                "alert_outbox",
            ] {
                c.execute_batch(&format!("CREATE TABLE {table}(x)"))
                    .unwrap();
            }
            c.execute_batch(&format!("PRAGMA user_version={SCHEMA_VERSION}"))
                .unwrap();
        }
        let p = path.as_path();
        let alert = crate::monitor::Alert {
            timestamp: 1,
            severity: crate::risk::Severity::Info,
            kind: "k".into(),
            subject: "s".into(),
            message: "m".into(),
        };
        let errors = [
            list(p).map(|_| ()),
            newest_complete(p).map(|_| ()),
            earlier_complete(p, "t", 9, Earlier::Any, 5).map(|_| ()),
            latest_complete_per_scope(p).map(|_| ()),
            latest_complete_before_time(p, "t", 9).map(|_| ()),
            latest_complete(p, "t", 9).map(|_| ()),
            latest_complete_id(p).map(|_| ()),
            timestamp(p, 1).map(|_| ()),
            load(p, 1).map(|_| ()),
            known_devices(p).map(|_| ()),
            device_registry(p).map(|_| ()),
            device_registry_read(p).map(|_| ()),
            list_alerts(p, 5).map(|_| ()),
            alerts_read(p, 0, 5).map(|_| ()),
            list_alerts_since(p, 0, None).map(|_| ()),
            load_outbox(p, "t").map(|_| ()),
            device_history(p, "10.0.0.5").map(|_| ()),
            touch_devices(p, &["mac:a".into()], 1),
            save_alerts(p, 1, std::slice::from_ref(&alert)),
            save_outbox(p, "t", &[("sink".into(), std::slice::from_ref(&alert))]),
            prune(p, &Prune::default()).map(|_| ()),
            save(p, &snapshot()).map(|_| ()),
        ];
        for (i, e) in errors.into_iter().enumerate() {
            let e = e.expect_err(&format!("call {i} must fail"));
            assert!(e.contains("column"), "call {i}: {e}");
        }
        // Reading never created what was missing; nothing was written.
        let c = Connection::open(&path).unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM scans", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        drop(c);
        remove_db(&path);
    }

    #[test]
    fn a_file_that_is_not_a_database_cannot_be_read() {
        let path = temp_db("not-a-database");
        std::fs::write(&path, b"this is not SQLite, just text that is long enough").unwrap();
        let e = list(&path).map(|_| ()).unwrap_err();
        assert!(e.contains("not a database"), "{e}");
        let e = save(&path, &snapshot()).unwrap_err();
        assert!(e.contains("not a database"), "{e}");
        remove_db(&path);
    }
}
