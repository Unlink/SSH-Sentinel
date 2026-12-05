"""Exact retained-history statistics and transactional normalization."""
import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from app.web.analytics import summary
from app.web.database import Database


def insert(conn, kind, value=None, *, stamp=None, identifier=None):
    data = {'command' if kind == 'command' else 'username': value}
    if kind == 'disconnect':
        data = {'authenticated': value}
    identifier = identifier or str(uuid4())
    conn.execute('INSERT INTO events VALUES(?,?,?,?,?,?)', (
        identifier, stamp or datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
        kind, str(uuid4()), '192.0.2.1', json.dumps(data)))
    return identifier


def assert_raw_totals(db, days):
    actual = summary(db, days)
    width = 13 if days == 1 else 10
    with db.connect() as conn:
        # Use the first displayed bucket, independently querying raw retained events.
        since = actual['activity'][0]['time'] + (':00:00.000+00:00' if width == 13 else 'T00:00:00.000+00:00')
        for key, kind in [('connections', 'connection'), ('attempts', 'auth_attempt'), ('shells', 'shell_start')]:
            assert actual[key] == conn.execute('SELECT count(*) FROM events WHERE ts>=? AND kind=?', (since, kind)).fetchone()[0]
        assert actual['unique_ips'] == conn.execute('SELECT count(DISTINCT ip) FROM events WHERE ts>=?', (since,)).fetchone()[0]
        for key, expression, kind in [('top_ips', 'ip', 'connection'),
                ('top_users', "json_extract(data,'$.username')", 'auth_attempt'),
                ('top_commands', "json_extract(data,'$.command')", 'command')]:
            expected = [dict(row) for row in conn.execute(
                f'SELECT {expression} label,count(*) count FROM events WHERE ts>=? AND kind=? GROUP BY label ORDER BY count DESC,label LIMIT 10', (since, kind))]
            assert actual[key] == expected
        for bucket in actual['activity']:
            for key, kind in [('connections', 'connection'), ('attempts', 'auth_attempt')]:
                assert bucket[key] == conn.execute('SELECT count(*) FROM events WHERE substr(ts,1,?)=? AND kind=?', (width, bucket['time'], kind)).fetchone()[0]


@pytest.mark.parametrize('days', [1, 7, 30])
def test_normalized_statistics_match_raw_events_after_changes(tmp_path, days):
    db = Database(tmp_path / 'events.sqlite')
    now = datetime.now(timezone.utc)
    with db.connect() as conn:
        for age in [0, 1, 3, 10, 40]:
            stamp = (now - timedelta(days=age)).isoformat(timespec='milliseconds')
            for value in [None, '', 'root', 'root', "echo 'a;b'", 'x' * 4096, 1, 1.0, True, 2.5]:
                insert(conn, 'command', value, stamp=stamp)
                insert(conn, 'auth_attempt', value, stamp=stamp)
            insert(conn, 'connection', stamp=stamp)
            insert(conn, 'shell_start', stamp=stamp)
        changed = insert(conn, 'command', 'before')
        conn.execute("UPDATE events SET data=?,ts=? WHERE id=?", (json.dumps({'command': 'after'}), (now - timedelta(days=2)).isoformat(), changed))
        conn.execute("DELETE FROM events WHERE json_extract(data,'$.command')='before'")
    assert_raw_totals(db, days)
    with db.connect() as conn:
        conn.execute('DELETE FROM events')
        assert conn.execute('SELECT count(*) FROM statistic_labels').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM statistic_hours').fetchone()[0] == 0
    assert summary(db, days)['top_commands'] == []


def test_legacy_migration_is_exact_idempotent_and_preserves_events(tmp_path):
    path = tmp_path / 'legacy.sqlite'
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute('CREATE TABLE events(id TEXT PRIMARY KEY,ts TEXT,kind TEXT,session_id TEXT,ip TEXT,data TEXT)')
        conn.execute('CREATE TABLE admin(singleton INTEGER PRIMARY KEY,username TEXT,password_hash TEXT)')
        conn.execute("INSERT INTO admin VALUES(1,'existing-admin','synthetic-hash')")
        for _ in range(130):
            insert(conn, 'command', 'echo repeated')
        insert(conn, 'auth_attempt', 'root')
    db = Database(path)
    assert_raw_totals(db, 7)
    with db.connect() as conn:
        assert tuple(conn.execute('SELECT username,password_hash FROM admin').fetchone()) == ('existing-admin', 'synthetic-hash')
        assert conn.execute('SELECT count(*) FROM statistic_labels').fetchone()[0] == 2
        assert conn.execute('SELECT sum(n) FROM statistic_hours').fetchone()[0] == 131
    db = Database(path)
    with db.connect() as conn:
        assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 131
        assert conn.execute('SELECT sum(n) FROM statistic_hours').fetchone()[0] == 131
        # Duplicate spool records must not count twice.
        row = conn.execute('SELECT * FROM events LIMIT 1').fetchone()
        conn.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)', tuple(row))
        assert conn.execute('SELECT sum(n) FROM statistic_hours').fetchone()[0] == 131


def test_dictionary_hash_collisions_keep_distinct_values(tmp_path, monkeypatch):
    monkeypatch.setattr('app.web.database.statistics_hash', lambda value: b'collision')
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        for value in ['first', 'second', 'second', None, '']:
            insert(conn, 'command', value)
    assert_raw_totals(db, 1)
    with db.connect() as conn:
        assert conn.execute('SELECT count(*) FROM statistic_labels').fetchone()[0] == 4
        conn.execute("DELETE FROM events WHERE json_extract(data,'$.command')='second'")
    assert_raw_totals(db, 1)


def test_failed_backfill_rolls_back_and_can_retry(tmp_path, monkeypatch):
    path = tmp_path / 'legacy.sqlite'
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute('CREATE TABLE events(id TEXT PRIMARY KEY,ts TEXT,kind TEXT,session_id TEXT,ip TEXT,data TEXT)')
        insert(conn, 'command', 'keep this event')
    from app.web.database import statistics_hash
    monkeypatch.setattr('app.web.database.statistics_hash', lambda value: 1 / 0)
    with pytest.raises(sqlite3.OperationalError):
        Database(path)
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute('PRAGMA user_version').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM sqlite_master WHERE name='statistic_labels'").fetchone()[0] == 0
    monkeypatch.setattr('app.web.database.statistics_hash', statistics_hash)
    assert_raw_totals(Database(path), 1)


def test_statistics_follow_kind_updates_and_transaction_rollback(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        identifier = insert(conn, 'command', 'shared')
    with pytest.raises(RuntimeError):
        with db.connect() as conn:
            conn.execute('DELETE FROM events')
            raise RuntimeError('abort')
    assert summary(db)['top_commands'] == [{'label': 'shared', 'count': 1}]
    with db.connect() as conn:
        conn.execute('UPDATE events SET kind=?,data=? WHERE id=?', ('auth_attempt', json.dumps({'username': 'root'}), identifier))
    assert_raw_totals(db, 1)
    with db.connect() as conn:
        conn.execute('UPDATE events SET kind=? WHERE id=?', ('connection', identifier))
        assert conn.execute('SELECT count(*) FROM statistic_labels').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM statistic_hours').fetchone()[0] == 0


def test_unpaired_unicode_surrogates_do_not_block_ingestion_or_migration(tmp_path):
    path = tmp_path / 'legacy.sqlite'
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute('CREATE TABLE events(id TEXT PRIMARY KEY,ts TEXT,kind TEXT,session_id TEXT,ip TEXT,data TEXT)')
        insert(conn, 'command', '\ud800')
    db = Database(path)
    with db.connect() as conn:
        insert(conn, 'command', '\udfff')
        insert(conn, 'auth_attempt', '\ud800')
    result = summary(db)
    assert len(result['top_commands']) == 2
    assert all(isinstance(row['label'], str) for row in result['top_commands'])
    assert {row['data']['command'] for row in db.events(kind='command')} == {'\ud800', '\udfff'}
    with db.connect() as conn:
        conn.execute('DELETE FROM events')
        assert conn.execute('SELECT count(*) FROM statistic_labels').fetchone()[0] == 0


def test_summary_uses_one_snapshot_during_concurrent_import(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        insert(conn, 'connection')
    original = db.connect
    calls = 0

    def trace(statement):
        nonlocal calls
        if statement.startswith('SELECT count(*) FROM events WHERE kind='):
            calls += 1
            if calls == 2:
                with original() as writer:
                    insert(writer, 'connection')

    @contextmanager
    def traced():
        with original() as conn:
            conn.set_trace_callback(trace)
            yield conn

    db.connect = traced
    result = summary(db)
    assert result['connections'] == result['unique_ips'] == 1
    assert result['top_ips'] == [{'label': '192.0.2.1', 'count': 1}]
    assert sum(row['connections'] for row in result['activity']) == 1
    with original() as conn:
        assert conn.execute("SELECT count(*) FROM events WHERE kind='connection'").fetchone()[0] == 2


def test_dashboard_does_not_sort_unbounded_raw_groups(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    statements = []
    original = db.connect

    @contextmanager
    def traced():
        with original() as conn:
            conn.set_trace_callback(statements.append)
            yield conn

    db.connect = traced
    summary(db, 30)
    with original() as conn:
        for statement in statements:
            if statement.lstrip().upper().startswith('SELECT'):
                plan = conn.execute('EXPLAIN QUERY PLAN ' + statement).fetchall()
                assert not any('TEMP B-TREE FOR GROUP BY' in row['detail'] or
                               'TEMP B-TREE FOR count(DISTINCT)' in row['detail'] for row in plan), statement
