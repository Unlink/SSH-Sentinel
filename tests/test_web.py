import csv
import hashlib
import io
import json
import re
import time

import pytest
from fastapi.testclient import TestClient

from app.common.config import Settings
from app.web.main import create_app
from app.web.auth import set_admin
from app.web.ingestion import Importer
from tests.test_ingestion import event


@pytest.fixture
def web(tmp_path):
    settings = Settings(event_dir=tmp_path / 'events', data_dir=tmp_path / 'data')
    settings.event_dir.mkdir()
    app = create_app(settings)
    set_admin(app.state.db, 'admin', 'a-long-test-password')
    with TestClient(app, base_url='http://localhost') as client:
        yield client, app, settings


def login(client, password='a-long-test-password', headers=None):
    page = client.get('/login')
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    return client.post('/login', data={'username': 'admin', 'password': password, 'csrf': csrf}, headers=headers, follow_redirects=False)


def test_all_commands_export_is_discoverable_and_not_paginated(web):
    client, app, settings = web
    rows = []
    for index in range(1205):
        row = event('command', username='scanner', command=f'echo synthetic-{index}')
        rows.append(row)
    hostile = event('command', command='=HYPERLINK("https://example.invalid")')
    rows.extend([hostile, event('auth_attempt', username='scanner', password='must-not-export')])
    (settings.event_dir / 'commands.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
    Importer(app.state.db, settings.event_dir).run()
    for suffix in ('csv', 'json'):
        assert client.get('/export.'+suffix+'?kind=command', follow_redirects=False).status_code == 303
    login(client)
    page = client.get('/history?username=absent&kind=disconnect').text
    assert 'href="/export.csv?kind=command"' in page
    assert 'href="/export.json?kind=command"' in page
    response = client.get('/export.json?kind=command')
    assert 'ssh-sentinel-commands.json' in response.headers['content-disposition']
    exported = response.json()
    assert len(exported) == 1206 and all(row['kind'] == 'command' for row in exported)
    assert {row['id'] for row in exported} == {row['id'] for row in rows if row['kind'] == 'command'}
    assert 'must-not-export' not in response.text
    response = client.get('/export.csv?kind=command')
    assert 'ssh-sentinel-commands.csv' in response.headers['content-disposition']
    commands = list(csv.DictReader(io.StringIO(response.text)))
    assert len(commands) == 1206
    assert next(row for row in commands if row['command'].startswith("'="))


def test_sessions_filter_by_strict_command_count_before_pagination(web):
    client, app, settings = web
    rows = []
    interesting = []
    for count in [0, 1] + [2] * 52:
        auth = event('auth_attempt', username='scanner', accepted=True)
        rows.append(auth)
        if count == 2:
            interesting.append(auth['session_id'])
        for _ in range(count):
            command = event('command', command='echo synthetic')
            command['session_id'] = auth['session_id']
            rows.append(command)
    (settings.event_dir / 'sessions.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
    Importer(app.state.db, settings.event_dir).run()
    login(client)
    url = '/history?commands_gt=1&username=scanner&kind=auth_attempt'
    first = client.get(url)
    ids = re.findall(r'aria-label="Session details ([^"]+)"', first.text)
    assert len(ids) == 50 and set(ids) <= set(interesting)
    assert 'commands_gt=1' in first.text and 'Next' in first.text
    assert 'name="commands_gt"' in first.text and 'More than N commands' in first.text
    second = client.get(url+'&page=2', headers={'HX-Request': 'true'})
    other_ids = re.findall(r'aria-label="Session details ([^"]+)"', second.text)
    assert len(other_ids) == 2 and set(ids + other_ids) == set(interesting)
    assert '2 commands' in second.text and 'commands_gt=1' in second.text
    assert 'No sessions match.' in client.get('/history?commands_gt=2').text
    assert len(re.findall(r'aria-label="Session details', client.get('/history?commands_gt=0&page=2').text)) == 3
    assert client.get('/history?commands_gt=').status_code == 200
    for invalid in ('-1', '1.5', 'abc', '2147483648', '9' * 100):
        assert client.get('/history', params={'commands_gt': invalid}).status_code == 400


def test_same_origin_browser_login_is_accepted(web):
    client, _, _ = web
    assert login(client, headers={'Origin': 'http://localhost'}).status_code == 303


def test_dashboard_and_login_errors_are_english(web):
    client, _, _ = web
    page = client.get('/login')
    assert '<html lang="en">' in page.text
    assert 'Welcome back.' in page.text
    assert 'Username' in page.text and 'Password' in page.text
    failed = login(client, password='wrong-password')
    assert failed.status_code == 401
    assert 'Invalid username or password.' in failed.text
    assert login(client).status_code == 303
    assert 'See what your honeypot caught.' in client.get('/').text
    assert 'Session history' in client.get('/history').text


def test_setup_login_protected_views_and_csrf(web):
    client, app, _ = web
    for url in ('/', '/history', '/api/stats', '/export.json', '/export.csv'):
        assert client.get(url, follow_redirects=False).status_code == 303
    assert client.post('/login', data={'username': 'admin', 'password': 'a-long-test-password'}).status_code == 403
    assert login(client).status_code == 303
    assert client.get('/').status_code == 200
    assert client.get('/api/stats?days=7').json()['connections'] == 0
    assert client.post('/logout').status_code == 403
    cookie = client.cookies.get('sentinel_session')
    assert cookie
    assert 'httponly' in login(client).headers['set-cookie'].lower()
    with app.state.db.connect() as conn:
        conn.execute('DELETE FROM admin')
        conn.execute('DELETE FROM sessions')
    assert client.get('/login').status_code == 503


def test_xss_session_detail_filters_and_csv_formulas(web):
    client, app, settings = web
    hostile = '<script>alert(1)</script>'
    e = event('auth_attempt', username=hostile, password='=HYPERLINK("https://evil")')
    (settings.event_dir / 'one.jsonl').write_text(json.dumps(e) + '\n')
    Importer(app.state.db, settings.event_dir).run()
    login(client)
    page = client.get('/history').text
    assert hostile not in page and '&lt;script&gt;' in page
    detail = client.get('/sessions/' + e['session_id']).text
    assert hostile not in detail and '&lt;script&gt;' in detail
    assert client.get('/api/events', params={'ip': '192.0.2.99'}).json() == []
    assert len(client.get('/api/events', params={'username': hostile}).json()) == 1
    assert client.get('/export.json').json()[0]['data']['password'].startswith('=')
    exported = list(csv.DictReader(io.StringIO(client.get('/export.csv').text)))
    assert exported[0]['password'].startswith("'=")
    assert 'default-src' in client.get('/').headers['content-security-policy']


def test_session_expiry_revocation_and_throttle(web):
    client, app, _ = web
    login(client)
    token = client.cookies.get('sentinel_session')
    with app.state.db.connect() as conn:
        conn.execute('UPDATE sessions SET expires=0')
    assert client.get('/api/stats', follow_redirects=False).status_code == 303
    login(client)
    set_admin(app.state.db, 'admin', 'another-long-password')
    assert client.get('/', follow_redirects=False).status_code == 303
    # Account reset revokes sessions; prior cookie grants no access.
    client.cookies.set('sentinel_session', token)
    assert client.get('/', follow_redirects=False).status_code == 303
    for _ in range(10):
        response = login(client, 'wrong')
    assert response.status_code == 429


def test_oversized_login_and_cross_origin_are_rejected(web):
    client, _, _ = web
    assert client.post('/login', content='x' * 9000,
                       headers={'Content-Type': 'application/x-www-form-urlencoded'}).status_code == 413
    assert client.post('/login', data={}, headers={'Origin': 'https://evil.example'}).status_code == 403


def test_password_reset_cannot_race_session_creation(tmp_path, monkeypatch):
    from contextlib import contextmanager
    import threading
    from app.web.auth import attempt_login, current_session, password_hash
    from app.web.database import Database
    db = Database(tmp_path / 'race.sqlite')
    set_admin(db, 'admin', 'a-long-test-password')
    replacement_hash = password_hash('new-secure-password')
    original = db.connect
    resetting, reset_done = threading.Event(), threading.Event()
    workers = []

    def reset():
        resetting.set()
        with original() as conn:
            conn.execute('UPDATE admin SET password_hash=?', (replacement_hash,))
            conn.execute('DELETE FROM sessions')
        reset_done.set()

    class Connection:
        def __init__(self, conn):
            self.conn = conn
        def execute(self, sql, params=()):
            if sql.startswith('INSERT INTO sessions'):
                worker = threading.Thread(target=reset)
                workers.append(worker)
                worker.start()
                assert resetting.wait(2)
                # Reset commits here only if login failed to lock the recheck/insert transaction.
                reset_done.wait(.5)
            return self.conn.execute(sql, params)

    @contextmanager
    def instrumented():
        with original() as conn:
            yield Connection(conn)

    monkeypatch.setattr(db, 'connect', instrumented)
    status, token, _ = attempt_login(db, '127.0.0.1', 'admin', 'a-long-test-password')
    for worker in workers:
        worker.join(3)
        assert not worker.is_alive()
    assert reset_done.is_set()
    assert status == 'ok'
    assert current_session(db, token) is None


def seed_session_events(app, settings, kinds, session_id=None, **data):
    from uuid import uuid4
    from datetime import datetime, timedelta, timezone
    session_id = session_id or str(uuid4())
    start = datetime.now(timezone.utc) - timedelta(seconds=max(60, len(kinds)))
    rows = []
    for index, kind in enumerate(kinds):
        row = event(kind, **data)
        row['session_id'] = session_id
        row['ts'] = (start + timedelta(seconds=index)).isoformat(timespec='milliseconds')
        rows.append(row)
    with (settings.event_dir/'session-overview.jsonl').open('a') as stream:
        stream.writelines(json.dumps(row)+'\n' for row in rows)
    Importer(app.state.db, settings.event_dir).run()
    return session_id


def test_history_groups_entire_sessions_and_hides_event_payloads(web):
    client, app, settings = web
    sid = seed_session_events(app, settings,
        ['connection','auth_attempt','shell_start','command','command','disconnect'],
        username='root', password='secret-not-in-overview', command='payload-not-in-overview', accepted=True)
    login(client)
    page = client.get('/history').text
    assert page.count(f'href="/sessions/{sid}"') == 1
    assert 'Session history' in page
    assert 'secret-not-in-overview' not in page and 'payload-not-in-overview' not in page
    assert 'Shell opened' in page and 'Closed' in page
    row = app.state.db.session_summaries()[0]
    assert row['event_count'] == 6 and row['attempts'] == 1 and row['commands'] == 2
    assert len(client.get('/api/events').json()) == 6
    assert 'secret-not-in-overview' in client.get('/sessions/'+sid).text
    assert len(client.get('/export.json').json()) == 6


def test_history_filters_match_across_events_and_keep_full_counts(web):
    client, app, settings = web
    from uuid import uuid4
    sid = str(uuid4())
    seed_session_events(app, settings, ['connection'], sid)
    seed_session_events(app, settings, ['auth_attempt'], sid, username='root', accepted=False)
    seed_session_events(app, settings, ['command'], sid, command='whoami')
    seed_session_events(app, settings, ['connection','disconnect'])
    login(client)
    page = client.get('/history', params={'username':'root','kind':'connection'}).text
    assert page.count(f'href="/sessions/{sid}"') == 1
    rows = app.state.db.session_summaries(username='root', kind='connection')
    assert len(rows) == 1 and rows[0]['event_count'] == 3 and rows[0]['commands'] == 1
    assert client.get('/history', params={'ip':'192.0.2.99'}).text.count('No sessions match') == 1
    partial = client.get('/history', params={'username':'root'}, headers={'HX-Request':'true'}).text
    assert '<html' not in partial and f'href="/sessions/{sid}"' in partial


def test_history_paginates_sessions_and_preserves_partial_session(web):
    client, app, settings = web
    for _ in range(51):
        seed_session_events(app, settings, ['connection','disconnect'])
    sid = seed_session_events(app, settings, ['auth_attempt'], username='partial-user', accepted=False)
    login(client)
    first, second = client.get('/history').text, client.get('/history?page=2').text
    ids_first = re.findall(r'href="/sessions/([^"?]+)"', first)
    ids_second = re.findall(r'href="/sessions/([^"?]+)"', second)
    assert len(ids_first) == 50 and len(ids_second) == 2
    assert not set(ids_first) & set(ids_second)
    assert 'Next' in first and 'Next' not in second
    row = app.state.db.session_summaries(session_id=sid)[0]
    assert row['event_count'] == 1 and row['first_seen'] == row['last_seen']
    page = client.get('/history', params={'session_id':sid}).text
    assert 'No disconnect recorded' in page and 'No authentication' in page


def test_virtual_forwarding_is_imported_grouped_and_escaped(web):
    client, app, settings = web
    hostile = '<script>forwarding_payload</script>'
    sid = seed_session_events(app, settings,
        ['connection','auth_attempt','forward_open','forward_close','disconnect'],
        username='admin', accepted=True, destination_host='probe.invalid', destination_port=443,
        simulated=True, sample_text=hostile, sample_base64='c3ludGhldGlj', received_bytes=9)
    login(client)
    page = client.get('/history').text
    assert 'Forwarding simulated' in page and '1 tunnel' in page
    assert hostile not in page
    row = app.state.db.session_summaries(session_id=sid)[0]
    assert row['forwardings'] == 1 and row['event_count'] == 5
    detail = client.get('/sessions/'+sid).text
    assert 'No connection to the requested destination was made.' in detail
    assert hostile not in detail and '&lt;script&gt;forwarding_payload&lt;/script&gt;' in detail
    assert 'probe.invalid:443' in detail
    assert sid in client.get('/history',params={'kind':'forward_open'}).text
    exported = client.get('/export.json',params={'session_id':sid}).json()
    assert len(exported) == 5 and any(e['kind']=='forward_close' for e in exported)


def test_session_detail_prioritizes_commands_and_collapses_technical_fields(web):
    client, app, settings = web
    sid = seed_session_events(app, settings,
        ['connection', 'auth_attempt', 'shell_start', 'command', 'disconnect'],
        username='root', password='synthetic-password', accepted=True, command="echo '<script>probe</script>'")
    login(client)
    page = client.get('/sessions/'+sid).text
    commands = re.search(r'<section id="commands".*?</section>', page, re.S).group(0)
    assert 'echo &#39;&lt;script&gt;probe&lt;/script&gt;&#39;' in commands
    assert 'synthetic-password' not in commands
    assert 'Shell opened' in page and 'Closed' in page
    assert 'First seen' in page and 'Last seen' in page
    assert '<details id="authentication"' in page and '<summary>Show password</summary>' in page
    technical = re.search(r'<details id="timeline"[^>]*>', page).group(0)
    assert 'open' not in technical
    assert 'Raw event fields' in page and 'synthetic-password' in page
    assert f'/export.json?session_id={sid}' in page


def test_session_detail_explains_empty_commands_and_missing_disconnect(web):
    client, app, settings = web
    sid = seed_session_events(app, settings, ['connection'])
    login(client)
    page = client.get('/sessions/'+sid).text
    assert 'No commands recorded.' in page
    assert 'No disconnect recorded' in page and 'No authentication' in page


def test_session_detail_marks_event_limit_and_uses_whole_session_summary(web):
    client, app, settings = web
    sid = seed_session_events(app, settings, ['auth_attempt'] + ['command'] * 1001,
                              username='original-user', accepted=True, command='echo synthetic')
    login(client)
    page = client.get('/sessions/'+sid).text
    assert 'Showing the latest 1,000 of 1002 retained events' in page
    assert '1001' in page and 'original-user' in page
    assert 'Exports include all retained events' in page


def test_source_reports_are_in_session_detail_and_dashboard(web):
    client, app, settings = web
    selected = seed_session_events(app, settings, ['connection', 'auth_attempt', 'command'],
                                   accepted=True, username='root', command='selected-private-input')
    related = seed_session_events(app, settings, ['connection', 'auth_attempt', 'command', 'forward_open'],
                                  accepted=False, username='scanner', command='related-private-input')
    assert client.get('/sessions/'+selected, follow_redirects=False).status_code == 303
    login(client)
    page = client.get('/sessions/'+selected+'?days=1').text
    context = page.split('id="source-context"', 1)[1].split('id="timeline"', 1)[0]
    assert 'Other activity from this IP' in context and 'Selected session excluded' in context
    assert f'href="/sessions/{related}"' in context
    assert f'href="/sessions/{selected}"' not in context
    assert 'selected-private-input' not in context and 'related-private-input' not in context
    encoded = re.search(r'<script id="source-activity-data" type="application/json">(.*?)</script>', context, re.S).group(1)
    points = json.loads(encoded)
    assert len(points) == 24 and sum(point['attempts'] for point in points) == 1
    assert sum(point['commands'] for point in points) == 1
    assert 'All sessions from this IP' in page
    dashboard = client.get('/').text
    assert 'Returning sources' in dashboard and 'Authentication outcomes' in dashboard
    report = client.get('/api/stats?days=1').json()
    assert report['returning_ips'] == 1 and report['additional_connections'] == 1


def test_behavior_reports_are_authenticated_scoped_and_escaped(web):
    client, app, settings = web
    hostile = '<script>behavior_probe</script>'
    sid = seed_session_events(app, settings, ['connection','auth_attempt','command','command','forward_open'],
                              accepted=True, username='root', command=hostile,
                              destination_host=hostile, destination_port=443)
    assert client.get('/reports', follow_redirects=False).status_code == 303
    login(client)
    page = client.get('/reports?days=7&ip=192.0.2.1')
    assert page.status_code == 200
    assert 'Post-login behavior' in page.text and 'Forwarding targets' in page.text
    assert 'Repeated command sequences' in page.text
    assert hostile not in page.text and '&lt;script&gt;behavior_probe&lt;/script&gt;' in page.text
    assert client.get('/reports?ip=invalid').status_code == 400
    assert client.get('/reports?ip=192.0.2.99').status_code == 200
    assert '/reports?' in client.get('/sessions/'+sid).text
    assert 'Behavior reports' in client.get('/').text


def test_geoip_flags_and_asn_on_all_ip_views_without_changing_export(web):
    from types import SimpleNamespace
    client,app,settings=web
    sid=seed_session_events(app,settings,['connection','auth_attempt','disconnect'],username='admin',accepted=True)
    info={'country_code':'SK','country_name':'Slovakia','asn':64500,
          'asn_name':'<script>ASN operator</script>','status':'found'}
    app.state.geoip=SimpleNamespace(lookup=lambda ip:info,release='2026-11',available=True,
        country_totals=lambda rows:{'countries':[], 'total_connections':sum(r['count'] for r in rows),
            'unknown_connections':sum(r['count'] for r in rows)})
    login(client)
    for url in ('/','/history','/sessions/'+sid):
        page=client.get(url).text
        assert '/static/flags/sk.svg' in page
        assert 'Slovakia' in page and 'AS64500' in page
        assert '<script>ASN operator</script>' not in page
        assert '&lt;script&gt;ASN operator&lt;/script&gt;' in page
        assert 'https://db-ip.com' in page
    partial=client.get('/history',headers={'HX-Request':'true'}).text
    assert '/static/flags/sk.svg' in partial and 'AS64500' in partial
    exported=client.get('/export.json',params={'session_id':sid}).json()
    assert all(set(e)=={'v','id','ts','kind','session_id','ip','data'} for e in exported)
    assert all('country_code' not in e['data'] for e in exported)


def test_world_map_renders_and_refreshes_with_no_external_resources(web):
    from types import SimpleNamespace
    client,app,settings=web
    seed_session_events(app,settings,['connection','auth_attempt','disconnect'],username='root',accepted=True)
    info={'country_code':'SK','country_name':'Slovakia','asn':64500,'asn_name':'Test network','status':'found'}
    app.state.geoip=SimpleNamespace(lookup=lambda ip:info,release='2026-11',available=True,
        country_totals=lambda rows:{'countries':[{'code':'SK','name':'Slovakia','count':sum(r['count'] for r in rows)}],
            'unknown_connections':0,'total_connections':sum(r['count'] for r in rows)})
    login(client)
    page=client.get('/?days=7').text
    assert 'id="country-map"' in page and '<svg' in page
    assert 'Country activity' in page and 'Slovakia: 1 connection' in page
    assert 'naturalearthdata.com' in page and 'Approximate GeoIP' in page
    assert 'hx-get="/?days=7"' in page
    overview=page.split('id="overview"',1)[1].split('id="activity-chart"',1)[0]
    assert 'id="country-map"' in overview
    assert 'tile.openstreetmap.org' not in page and 'maps.googleapis.com' not in page
    partial=client.get('/?days=7',headers={'HX-Request':'true'}).text
    assert 'Slovakia: 1 connection' in partial


def test_world_map_handles_empty_and_unavailable_geoip(web):
    client,app,settings=web
    login(client)
    assert 'No connections in this time range.' in client.get('/').text
    seed_session_events(app,settings,['connection','disconnect'])
    page=client.get('/').text
    assert 'No country could be determined.' in page
    assert 'Unknown / local: 1' in page
