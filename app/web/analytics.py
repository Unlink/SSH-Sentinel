"""Indexed aggregate queries, with UTC buckets and bounded top lists."""
from datetime import datetime, timedelta, timezone


def summary(db, days=1, *, geoip=None):
    days = days if days in (1, 7, 30) else 1
    now = datetime.now(timezone.utc)
    hourly = days == 1
    start = now.replace(minute=0, second=0, microsecond=0) if hourly else now.replace(hour=0, minute=0, second=0, microsecond=0)
    length = 24 if hourly else days
    step = timedelta(hours=1) if hourly else timedelta(days=1)
    start -= step * (length - 1)
    since = start.isoformat(timespec='milliseconds')
    result = {'connections': 0, 'attempts': 0, 'shells': 0, 'unique_ips': 0, 'unauthenticated': 0}
    with db.connect() as conn:
        conn.execute('BEGIN')
        for key, kind in [('connections', 'connection'), ('attempts', 'auth_attempt'), ('shells', 'shell_start')]:
            result[key] = conn.execute('SELECT count(*) FROM events WHERE kind=? AND ts>=?', (kind, since)).fetchone()[0]
        result['unique_ips'] = conn.execute('SELECT count(*) FROM (SELECT ip FROM events INDEXED BY events_ip WHERE ts>=? GROUP BY ip)', (since,)).fetchone()[0]
        result['unauthenticated'] = conn.execute("SELECT count(*) FROM events WHERE ts>=? AND kind='disconnect' AND json_extract(data, '$.authenticated')=0", (since,)).fetchone()[0]
        result['top_ips'] = [dict(row) for row in conn.execute("""SELECT ip label,count(*) count
            FROM events INDEXED BY events_connection_stats WHERE kind='connection' AND ts>=?
            GROUP BY ip ORDER BY count DESC,label LIMIT 10""", (since,))]
        for key, kind in [('top_users', 'auth_attempt'), ('top_commands', 'command')]:
            rows = conn.execute('''SELECT
                (SELECT CASE WHEN typeof(value)='text' THEN CAST(value AS BLOB) ELSE value END
                    FROM statistic_labels WHERE id=label_id) label,sum(n) count
                FROM statistic_hours WHERE kind=? AND hour>=? GROUP BY label_id
                ORDER BY count DESC,(SELECT value FROM statistic_labels WHERE id=label_id) LIMIT 10''', (kind, since[:13]))
            result[key] = [{'label': row['label'].decode('utf-8', errors='replace')
                           if isinstance(row['label'], bytes) else row['label'], 'count': row['count']}
                           for row in rows]
        if geoip is not None:
            weighted_ips = [dict(row) for row in conn.execute(
                "SELECT ip,count(*) count FROM events INDEXED BY events_connection_stats WHERE ts>=? AND kind='connection' GROUP BY ip", (since,))]
        width = 13 if hourly else 10
        result['activity'] = []
        for i in range(length):
            begin = start + i * step
            bucket = {'time': begin.isoformat()[:width]}
            for key, kind in [('connections', 'connection'), ('attempts', 'auth_attempt')]:
                bucket[key] = conn.execute('SELECT count(*) FROM events WHERE kind=? AND ts>=? AND ts<?',
                    (kind, begin.isoformat(timespec='milliseconds'), (begin + step).isoformat(timespec='milliseconds'))).fetchone()[0]
            result['activity'].append(bucket)
    if geoip is not None:
        result['origins'] = geoip.country_totals(weighted_ips)
    return result
