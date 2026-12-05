"""Transactional, normalized hourly command and username statistics."""
import hashlib


def statistics_hash(value):
    """Narrow lookups without indexing long labels; equality still compares values."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if value is None:
        raw = b'null'
    elif isinstance(value, bytes):
        raw = b'text:' + value
    elif isinstance(value, str):
        raw = b'text:' + value.encode('utf-8', errors='surrogatepass')
    else:
        raw = b'number:' + str(value).encode('ascii')
    return hashlib.sha256(raw).digest()


def label_lookup(alias):
    value = f"json_extract({alias}.data,CASE {alias}.kind WHEN 'command' THEN '$.command' ELSE '$.username' END)"
    # BLOB transport avoids decoding unpaired JSON surrogates in the UDF bridge.
    safe_value = f"CASE WHEN typeof({value})='text' THEN CAST({value} AS BLOB) ELSE {value} END"
    lookup = f"""SELECT id FROM statistic_labels WHERE kind={alias}.kind
        AND digest=sentinel_statistics_hash({safe_value}) AND value IS {value}"""
    return value, safe_value, lookup


def insert_sql():
    value, safe_value, lookup = label_lookup('new')
    return f"""
        INSERT INTO statistic_labels(kind,digest,value)
            SELECT new.kind,sentinel_statistics_hash({safe_value}),{value}
            WHERE NOT EXISTS ({lookup});
        INSERT INTO statistic_hours(kind,label_id,hour,n)
            SELECT new.kind,id,substr(new.ts,1,13),1 FROM statistic_labels
            WHERE id=({lookup})
            ON CONFLICT(kind,label_id,hour) DO UPDATE SET n=n+1;
    """


def delete_sql():
    _, _, lookup = label_lookup('old')
    return f"""
        UPDATE statistic_hours SET n=n-1 WHERE kind=old.kind
            AND label_id=({lookup}) AND hour=substr(old.ts,1,13);
        DELETE FROM statistic_hours WHERE kind=old.kind
            AND label_id=({lookup}) AND hour=substr(old.ts,1,13) AND n=0;
        DELETE FROM statistic_labels WHERE id=({lookup}) AND NOT EXISTS (
            SELECT 1 FROM statistic_hours WHERE kind=old.kind AND label_id=statistic_labels.id);
    """


def initialize_statistics(conn):
    if conn.execute('PRAGMA user_version').fetchone()[0] >= 1:
        return
    conn.execute('BEGIN IMMEDIATE')
    # Recheck after taking the writer lock if another process migrated first.
    if conn.execute('PRAGMA user_version').fetchone()[0] >= 1:
        return
    conn.execute('''CREATE TABLE statistic_labels (
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL, digest BLOB NOT NULL, value)''')
    conn.execute('CREATE INDEX statistic_label_lookup ON statistic_labels(kind,digest)')
    conn.execute('''CREATE TABLE statistic_hours (
        kind TEXT NOT NULL, label_id INTEGER NOT NULL, hour TEXT NOT NULL,
        n INTEGER NOT NULL CHECK(n>=0), PRIMARY KEY(kind,label_id,hour)) WITHOUT ROWID''')
    conn.execute("CREATE INDEX events_connection_stats ON events(ip,ts) WHERE kind='connection'")
    for name, operation, alias, body in [
        ('insert', 'INSERT', 'new', insert_sql()),
        ('delete', 'DELETE', 'old', delete_sql()),
        ('update_remove', 'UPDATE OF kind,ts,data', 'old', delete_sql()),
        ('update_add', 'UPDATE OF kind,ts,data', 'new', insert_sql()),
    ]:
        conn.execute(f'''CREATE TRIGGER statistic_{name} AFTER {operation} ON events
            WHEN {alias}.kind IN ('command','auth_attempt') BEGIN {body} END''')
    # Reuse the insertion logic without rewriting events or buffering the history.
    conn.execute('CREATE TEMP VIEW statistic_backfill(kind,ts,data) AS SELECT NULL,NULL,NULL WHERE 0')
    conn.execute(f'''CREATE TEMP TRIGGER statistic_backfill_insert INSTEAD OF INSERT
        ON statistic_backfill BEGIN {insert_sql()} END''')
    cursor = conn.execute("SELECT kind,ts,data FROM events WHERE kind IN ('command','auth_attempt')")
    while batch := cursor.fetchmany(64):
        conn.executemany('INSERT INTO statistic_backfill VALUES(?,?,?)', (tuple(row) for row in batch))
    cursor.close()
    conn.execute('DROP VIEW statistic_backfill')
    conn.execute('PRAGMA user_version=1')
