"""Bounded source context, separate from the selected SSH session."""
import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from app.web.analytics import summary
from app.web.database import Database
from app.web.reports import source_activity


NOW = datetime(2026, 12, 5, 12, 34, tzinfo=timezone.utc)
IP = '192.0.2.1'


def add(conn, sid, kind, *, age=0, ip=IP, data=None):
    conn.execute('INSERT INTO events VALUES(?,?,?,?,?,?)', (
        str(uuid4()), (NOW - timedelta(days=age)).isoformat(timespec='milliseconds'),
        kind, sid, ip, json.dumps(data or {})))


@pytest.mark.parametrize('days,expected_sessions,expected_attempts', [(1, 1, 2), (7, 2, 3), (30, 3, 3)])
def test_source_context_counts_other_whole_sessions_in_range(tmp_path, days, expected_sessions, expected_attempts):
    db = Database(tmp_path / 'events.sqlite')
    selected, first, partial, older = [str(uuid4()) for _ in range(4)]
    with db.connect() as conn:
        for kind in ['connection', 'auth_attempt', 'command', 'forward_open']:
            add(conn, selected, kind)
        for kind in ['connection', 'auth_attempt', 'auth_attempt', 'command', 'forward_open', 'disconnect']:
            add(conn, first, kind, data={'command': 'private-command', 'password': 'private-password'})
        add(conn, partial, 'auth_attempt', age=2)
        add(conn, older, 'connection', age=10)
        add(conn, str(uuid4()), 'connection', age=40)
        add(conn, str(uuid4()), 'connection', age=-2)
        add(conn, str(uuid4()), 'auth_attempt', ip='192.0.2.99')
    report = source_activity(db, IP, selected, days, now=NOW)
    assert report['sessions'] == expected_sessions and report['attempts'] == expected_attempts
    assert report['commands'] == report['forwardings'] == 1
    assert sum(row['attempts'] for row in report['activity']) == expected_attempts
    assert sum(row['commands'] for row in report['activity']) == 1
    assert all(row['session_id'] != selected for row in report['recent_sessions'])
    assert len(report['activity']) == (24 if days == 1 else days)
    assert 'private-command' not in repr(report) and 'private-password' not in repr(report)
    assert any(row['session_id'] == first and row['attempts'] == 2 for row in report['recent_sessions'])


def test_source_context_limits_recent_sessions_and_handles_empty_history(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    selected = str(uuid4())
    with db.connect() as conn:
        for _ in range(20):
            sid = str(uuid4())
            add(conn, sid, 'connection')
            add(conn, sid, 'command')
    report = source_activity(db, IP, selected, 7, now=NOW)
    assert report['sessions'] == 20 and len(report['recent_sessions']) == 10
    assert report['commands'] == 20
    empty = source_activity(db, '192.0.2.99', selected, 123, now=NOW)
    assert empty['days'] == 7 and empty['sessions'] == 0
    assert len(empty['activity']) == 7 and empty['recent_sessions'] == []


def test_source_context_has_no_unbounded_group_sort_and_binds_filters(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    original = db.connect
    statements = []

    @contextmanager
    def traced():
        with original() as conn:
            conn.set_trace_callback(statements.append)
            yield conn

    db.connect = traced
    assert source_activity(db, "' OR 1=1--", 'not-a-session', now=NOW)['sessions'] == 0
    with original() as conn:
        for sql in statements:
            if sql.startswith('SELECT'):
                assert not any('TEMP B-TREE FOR GROUP BY' in row['detail'] for row in conn.execute('EXPLAIN QUERY PLAN '+sql))


def test_source_window_includes_start_and_excludes_end(tmp_path):
    from app.web.analytics import activity_window
    db = Database(tmp_path / 'events.sqlite')
    start, step, length = activity_window(1, now=NOW)
    selected = str(uuid4())
    with db.connect() as conn:
        for stamp in [start - timedelta(milliseconds=1), start, start + step * length]:
            conn.execute('INSERT INTO events VALUES(?,?,?,?,?,?)', (
                str(uuid4()), stamp.isoformat(timespec='milliseconds'), 'connection',
                str(uuid4()), IP, '{}'))
    report = source_activity(db, IP, selected, 1, now=NOW)
    assert report['sessions'] == report['connections'] == 1
    assert report['activity'][0]['connections'] == 1
    assert sum(row['connections'] for row in report['activity']) == 1


def test_dashboard_return_visits_and_authentication_outcomes(tmp_path):
    db = Database(tmp_path / 'events.sqlite')
    # Current timestamps use the same normalized clock as the dashboard.
    stamp = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
    with db.connect() as conn:
        for ip, total in [(IP, 3), ('192.0.2.2', 2), ('192.0.2.3', 1)]:
            for _ in range(total):
                sid = str(uuid4())
                add(conn, sid, 'connection', ip=ip)
        for value in [True, False, None]:
            add(conn, str(uuid4()), 'auth_attempt', data={'accepted': value})
        add(conn, str(uuid4()), 'command', data={'command': 'echo test'})
        add(conn, str(uuid4()), 'forward_open')
        conn.execute('UPDATE events SET ts=?', (stamp,))
    report = summary(db, 7)
    assert report['returning_ips'] == 2 and report['additional_connections'] == 3
    assert report['returning_sources'] == [{'label': IP, 'count': 3}, {'label': '192.0.2.2', 'count': 2}]
    assert report['authentication'] == {'accepted': 1, 'rejected': 1, 'unknown': 1}
    assert report['commands'] == report['forwardings'] == 1
    assert sum(row['commands'] for row in report['activity']) == 1
    assert sum(row['forwardings'] for row in report['activity']) == 1
