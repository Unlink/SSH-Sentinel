"""Post-login classes, virtual destinations and ordered command families."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from uuid import uuid4
import pytest

from app.web.behavior_reports import behavior_report
from app.web.database import Database


NOW = datetime(2026, 12, 5, 12, 30, tzinfo=timezone.utc)
IP = '192.0.2.1'


def add_session(conn, *, ip=IP, commands=(), targets=(), accepted=True, age=0):
    sid = str(uuid4())
    rows = [('connection', {}), ('auth_attempt', {'accepted': accepted, 'username': 'root'})]
    rows += [('command', {'command': value}) for value in commands]
    rows += [('forward_open', {'destination_host': host, 'destination_port': port}) for host, port in targets]
    for index, (kind, data) in enumerate(rows):
        conn.execute('INSERT INTO events VALUES(?,?,?,?,?,?)', (
            str(uuid4()), (NOW - timedelta(days=age) + timedelta(milliseconds=index)).isoformat(timespec='milliseconds'),
            kind, sid, ip, json.dumps(data)))
    return sid


def test_behavior_categories_are_disjoint_and_targets_are_requests(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        add_session(conn)
        add_session(conn, commands=['whoami'])
        add_session(conn, targets=[('probe.invalid', 443), ('probe.invalid', 443)])
        add_session(conn, commands=['echo OK'], targets=[('mail.invalid', 25)])
        add_session(conn, accepted=False)
        add_session(conn, targets=[(None, None)])
        add_session(conn, age=40, commands=['not-in-range'])
    report = behavior_report(db, days=7, now=NOW)
    assert report['post_login'] == {'total': 5, 'idle': 1, 'commands_only': 1, 'forwarding_only': 2, 'both': 1, 'no_evidence': 1}
    assert report['targets']['requests'] == 4
    assert report['targets']['unknown'] == 1
    assert report['targets']['top'][0] == {'host': 'probe.invalid', 'port': 443, 'requests': 2}


def test_sequences_preserve_order_and_only_normalize_known_markers(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    first = 'check_' + 'a' * 32 + '_transport_done'
    second = 'check_' + 'b' * 32 + '_transport_done'
    with db.connect() as conn:
        one = add_session(conn, commands=['whoami', 'echo '+first])
        two = add_session(conn, ip='192.0.2.2', commands=['whoami', 'echo '+second])
        add_session(conn, commands=['echo '+first, 'whoami'])
        add_session(conn, commands=['whoami', 'echo different'])
    report = behavior_report(db, days=7, now=NOW)
    repeated = report['sequences']['top']
    assert len(repeated) == 1 and repeated[0]['sessions'] == repeated[0]['source_ips'] == 2
    assert repeated[0]['steps'] == 2 and repeated[0]['example_session'] in (one, two)
    assert repeated[0]['preview'] == ['whoami', 'echo check_<id>_transport_done']
    assert behavior_report(db, days=7, ip=IP, now=NOW)['sequences']['top'] == []


def test_sequences_are_bounded_and_do_not_group_long_prefixes(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        add_session(conn, commands=['echo same'] * 513)
        add_session(conn, commands=['echo same'] * 513)
        add_session(conn, commands=['one'])
    report = behavior_report(db, days=7, now=NOW)
    assert report['sequences']['top'] == []
    assert report['sequences']['too_long'] == 2 and report['sequences']['too_short'] == 1


def test_behavior_mappings_follow_updates_retention_and_duplicate_events(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        add_session(conn, commands=['echo first', 'echo second'], targets=[('old.invalid', 80)])
        row = conn.execute("SELECT * FROM events WHERE kind='command' LIMIT 1").fetchone()
        conn.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)', tuple(row))
        conn.execute("UPDATE events SET data=? WHERE kind='forward_open'", (json.dumps({'destination_host': 'new.invalid', 'destination_port': 443}),))
    assert behavior_report(db, days=7, now=NOW)['targets']['top'] == [{'host': 'new.invalid', 'port': 443, 'requests': 1}]
    with db.connect() as conn:
        assert conn.execute('SELECT count(*) FROM behavior_events').fetchone()[0] == 3
        conn.execute('DELETE FROM events')
        assert conn.execute('SELECT count(*) FROM behavior_events').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM behavior_labels').fetchone()[0] == 0


def test_behavior_report_filters_time_and_ip_without_exposing_credentials(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        add_session(conn, ip=IP, commands=['echo one', 'echo two'], age=2)
        add_session(conn, ip='192.0.2.2', targets=[('other.invalid', 25)])
    report = behavior_report(db, days=1, ip=IP, now=NOW)
    assert report['post_login']['total'] == 0 and report['targets']['requests'] == 0
    assert behavior_report(db, days=7, ip="' OR 1=1--", now=NOW)['post_login']['total'] == 0


def drop_behavior_schema(conn):
    for name in ('behavior_insert', 'behavior_delete', 'behavior_update'):
        conn.execute('DROP TRIGGER '+name)
    conn.execute('DROP TABLE behavior_events')
    conn.execute('DROP TABLE behavior_labels')
    conn.execute('PRAGMA user_version=1')


def test_version_one_upgrade_is_atomic_and_idempotent(tmp_path, monkeypatch):
    path = tmp_path / 'events.sqlite'
    db = Database(path)
    with db.connect() as conn:
        add_session(conn, commands=['one', 'two'], targets=[('upgrade.invalid', 443)])
        drop_behavior_schema(conn)
    from app.web.database import forwarding_target
    monkeypatch.setattr('app.web.database.forwarding_target', lambda value: 1/0)
    with pytest.raises(sqlite3.OperationalError):
        Database(path)
    with db.connect() as conn:
        assert conn.execute('PRAGMA user_version').fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM sqlite_master WHERE name='behavior_labels'").fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 5
    monkeypatch.setattr('app.web.database.forwarding_target', forwarding_target)
    for _ in range(2):
        db = Database(path)
        with db.connect() as conn:
            assert conn.execute('PRAGMA user_version').fetchone()[0] == 2
            assert conn.execute('SELECT count(*) FROM behavior_events').fetchone()[0] == 3


def test_behavior_dictionary_collisions_and_invalid_unicode_are_safe(tmp_path, monkeypatch):
    monkeypatch.setattr('app.web.database.statistics_hash', lambda value: b'collision')
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        add_session(conn, commands=['first', '\ud800'], targets=[('\udfff', 443)])
        add_session(conn, commands=['first', '\ud800'])
        add_session(conn, commands=['different', '\ud800'])
    report = behavior_report(db, days=7, now=NOW)
    assert len(report['sequences']['top']) == 1 and report['sequences']['top'][0]['sessions'] == 2
    assert report['targets']['top'][0]['host'].encode('utf-8')


def test_sequence_partial_retention_and_source_updates_change_reports(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    with db.connect() as conn:
        first = add_session(conn, commands=['one', 'two'])
        second = add_session(conn, commands=['one', 'two'])
    assert behavior_report(db, days=7, now=NOW)['sequences']['top'][0]['sessions'] == 2
    with db.connect() as conn:
        conn.execute('UPDATE events SET ip=? WHERE session_id=?', ('192.0.2.2', second))
    assert behavior_report(db, days=7, ip=IP, now=NOW)['sequences']['top'] == []
    with db.connect() as conn:
        conn.execute("DELETE FROM events WHERE session_id=? AND kind='command' AND json_extract(data,'$.command')='two'", (first,))
    report = behavior_report(db, days=7, now=NOW)
    assert report['sequences']['top'] == [] and report['sequences']['too_short'] == 1


def test_sequences_with_equal_timestamps_follow_import_order_not_uuid_order(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    stamp = NOW.isoformat(timespec='milliseconds')
    sessions = []
    with db.connect() as conn:
        for ids in [('z-first', 'a-second'), ('a-first', 'z-second')]:
            sid = str(uuid4())
            sessions.append(sid)
            for identifier, command in zip(ids, ['whoami', 'uname']):
                conn.execute('INSERT INTO events VALUES(?,?,?,?,?,?)', (
                    identifier, stamp, 'command', sid, IP, json.dumps({'command': command})))
    repeated = behavior_report(db, days=7, now=NOW)['sequences']['top']
    assert len(repeated) == 1 and repeated[0]['sessions'] == 2
    assert repeated[0]['preview'] == ['whoami', 'uname']
    for sid in sessions:
        assert [row['data']['command'] for row in reversed(db.events(session_id=sid))] == ['whoami', 'uname']
