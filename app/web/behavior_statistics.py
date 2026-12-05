"""Compact command families and requested targets; never execute client input."""
import json
import re


MARKER = re.compile(rb'(?<![A-Za-z0-9_])check_[a-fA-F0-9]{32}(?![a-fA-F0-9])')
MAX_SEQUENCE_STEPS = 512


def command_family(value):
    return MARKER.sub(b'check_<id>', value) if isinstance(value, bytes) else value


def forwarding_target(data):
    fields = json.loads(data)
    host, port = fields.get('destination_host'), fields.get('destination_port')
    if not isinstance(host, str) or not host.strip() or type(port) is not int or not 1 <= port <= 65535:
        return None
    return json.dumps([host, port], ensure_ascii=True)


class SequenceKey:
    """An exact, bounded sequence of normalized integer IDs, not a fuzzy hash."""
    def __init__(self):
        self.steps = 0
        self.key = bytearray()

    def step(self, label_id):
        self.steps += 1
        if self.steps <= MAX_SEQUENCE_STEPS:
            self.key.extend(int(label_id).to_bytes(8, 'big'))

    def finalize(self):
        return bytes(self.key) if self.steps <= MAX_SEQUENCE_STEPS else None


def label_parts(alias):
    kind = f"CASE {alias}.kind WHEN 'command' THEN 'command_family' ELSE 'forward_target' END"
    value = f"""CASE {alias}.kind WHEN 'command' THEN
        sentinel_command_family(CAST(json_extract({alias}.data,'$.command') AS BLOB))
        ELSE sentinel_forwarding_target({alias}.data) END"""
    valid = f"({alias}.kind='forward_open' OR ({alias}.kind='command' AND json_type({alias}.data,'$.command')='text'))"
    lookup = f'''SELECT id FROM behavior_labels WHERE kind=({kind})
        AND digest=sentinel_statistics_hash({value}) AND value IS ({value})'''
    return kind, value, valid, lookup


def insertion():
    kind, value, valid, lookup = label_parts('new')
    return f'''
        INSERT INTO behavior_labels(kind,digest,value)
            SELECT ({kind}),sentinel_statistics_hash({value}),({value})
            WHERE {valid} AND NOT EXISTS ({lookup});
        INSERT INTO behavior_events(event_id,session_id,ip,ts,kind,label_id,event_order)
            SELECT new.id,new.session_id,new.ip,new.ts,new.kind,id,
                (SELECT rowid FROM events WHERE id=new.id) FROM behavior_labels
            WHERE {valid} AND id=({lookup});
    '''


def removal():
    _, _, valid, lookup = label_parts('old')
    return f'''
        DELETE FROM behavior_events WHERE event_id=old.id;
        DELETE FROM behavior_labels WHERE {valid} AND id=({lookup}) AND NOT EXISTS (
            SELECT 1 FROM behavior_events WHERE label_id=behavior_labels.id);
    '''


def initialize_behavior_statistics(conn):
    if conn.execute('PRAGMA user_version').fetchone()[0] >= 2:
        return
    if not conn.in_transaction:
        conn.execute('BEGIN IMMEDIATE')
    if conn.execute('PRAGMA user_version').fetchone()[0] >= 2:
        return
    conn.execute('CREATE TABLE behavior_labels(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,digest BLOB NOT NULL,value)')
    conn.execute('CREATE INDEX behavior_label_lookup ON behavior_labels(kind,digest)')
    conn.execute('''CREATE TABLE behavior_events(event_id TEXT PRIMARY KEY,session_id TEXT NOT NULL,
        ip TEXT NOT NULL,ts TEXT NOT NULL,kind TEXT NOT NULL,label_id INTEGER NOT NULL,event_order INTEGER NOT NULL)''')
    conn.execute('CREATE INDEX behavior_event_sessions ON behavior_events(kind,session_id,ts,event_order,event_id,ip,label_id)')
    conn.execute('CREATE INDEX behavior_event_sources ON behavior_events(kind,ip,session_id,ts,event_order,event_id,label_id)')
    conn.execute('CREATE INDEX behavior_event_labels ON behavior_events(label_id)')
    conn.execute(f'''CREATE TRIGGER behavior_insert AFTER INSERT ON events
        WHEN new.kind IN ('command','forward_open') BEGIN {insertion()} END''')
    conn.execute(f'''CREATE TRIGGER behavior_delete AFTER DELETE ON events
        WHEN old.kind IN ('command','forward_open') BEGIN {removal()} END''')
    conn.execute(f'''CREATE TRIGGER behavior_update AFTER UPDATE OF id,session_id,ip,ts,kind,data ON events
        BEGIN {removal()} {insertion()} END''')
    conn.execute('CREATE TEMP VIEW behavior_backfill(id,session_id,ip,ts,kind,data) AS SELECT NULL,NULL,NULL,NULL,NULL,NULL WHERE 0')
    conn.execute(f'''CREATE TEMP TRIGGER behavior_backfill_insert INSTEAD OF INSERT
        ON behavior_backfill BEGIN {insertion()} END''')
    cursor = conn.execute("SELECT id,session_id,ip,ts,kind,data FROM events WHERE kind IN ('command','forward_open')")
    while batch := cursor.fetchmany(64):
        conn.executemany('INSERT INTO behavior_backfill VALUES(?,?,?,?,?,?)', (tuple(row) for row in batch))
    cursor.close()
    conn.execute('DROP VIEW behavior_backfill')
    conn.execute('PRAGMA user_version=2')
