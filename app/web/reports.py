"""Source context with bounded output and no captured-payload aggregation."""
import heapq

from app.web.analytics import activity_window


def source_activity(db, ip, session_id, days=7, *, now=None):
    days = days if days in (1, 7, 30) else 7
    start, step, length = activity_window(days, now=now)
    since = start.isoformat(timespec='milliseconds')
    until = (start + step * length).isoformat(timespec='milliseconds')
    report = dict(days=days, sessions=0, connections=0, attempts=0, commands=0,
                  forwardings=0, first_seen=None, last_seen=None, activity=[])
    with db.connect() as conn:
        conn.execute('BEGIN')
        rows = conn.execute('''SELECT session_id,MIN(ts) first_seen,MAX(ts) last_seen,
            SUM(kind='connection') connections,SUM(kind='auth_attempt') attempts,
            SUM(kind='command') commands,SUM(kind='forward_open') forwardings,
            MAX(kind='disconnect') closed
            FROM events INDEXED BY events_source_sessions
            WHERE ip=? AND session_id!=? AND ts>=? AND ts<? GROUP BY session_id''',
            (ip, session_id, since, until))

        def sessions():
            for row in rows:
                report['sessions'] += 1
                for key in ('connections', 'attempts', 'commands', 'forwardings'):
                    report[key] += row[key]
                report['first_seen'] = min(report['first_seen'] or row['first_seen'], row['first_seen'])
                report['last_seen'] = max(report['last_seen'] or row['last_seen'], row['last_seen'])
                yield dict(row)

        report['recent_sessions'] = heapq.nlargest(10, sessions(),
            key=lambda row: (row['last_seen'], row['session_id']))
        for index in range(length):
            begin = start + step * index
            row = conn.execute('''SELECT SUM(kind='connection') connections,
                SUM(kind='auth_attempt') attempts,SUM(kind='command') commands,
                SUM(kind='forward_open') forwardings FROM events INDEXED BY events_ip
                WHERE ip=? AND session_id!=? AND ts>=? AND ts<?''',
                (ip, session_id, begin.isoformat(timespec='milliseconds'),
                 (begin + step).isoformat(timespec='milliseconds'))).fetchone()
            bucket = {key: row[key] or 0 for key in ('connections', 'attempts', 'commands', 'forwardings')}
            bucket['time'] = begin.isoformat()[:13 if days == 1 else 10]
            report['activity'].append(bucket)
    return report
