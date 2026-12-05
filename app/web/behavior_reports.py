"""On-demand behavior analysis using normalized command and destination IDs."""
import heapq
import json

from app.web.analytics import activity_window
from app.web.behavior_statistics import MAX_SEQUENCE_STEPS


def behavior_report(db, days=7, ip='', *, now=None):
    days = days if days in (1, 7, 30) else 7
    start, step, length = activity_window(days, now=now)
    bounds = [start.isoformat(timespec='milliseconds'), (start + step * length).isoformat(timespec='milliseconds')]
    where = 'ts>=? AND ts<?' + (' AND ip=?' if ip else '')
    values = bounds + ([ip] if ip else [])
    report = {'days': days, 'ip': ip, 'post_login': dict(total=0, idle=0, commands_only=0,
              forwarding_only=0, both=0, no_evidence=0), 'targets': dict(requests=0, unknown=0, top=[])}
    with db.connect() as conn:
        conn.execute('BEGIN')
        index = 'events_source_sessions' if ip else 'events_session'
        rows = conn.execute(f'''SELECT session_id,SUM(kind='command') commands,
            SUM(kind='forward_open') forwardings,MAX(CASE
            WHEN kind IN ('command','shell_start','shell_end','forward_open') THEN 1
            WHEN kind='auth_attempt' AND json_extract(data,'$.accepted')=1 THEN 1
            WHEN kind='disconnect' AND json_extract(data,'$.authenticated')=1 THEN 1 ELSE 0 END) authenticated
            FROM events INDEXED BY {index} WHERE {where} GROUP BY session_id''', values)
        for row in rows:
            counts = report['post_login']
            if not row['authenticated']:
                counts['no_evidence'] += 1
                continue
            counts['total'] += 1
            key = 'both' if row['commands'] and row['forwardings'] else 'commands_only' if row['commands'] else 'forwarding_only' if row['forwardings'] else 'idle'
            counts[key] += 1

        def targets():
            for row in conn.execute(f'''SELECT label_id,count(*) requests,
                    (SELECT value FROM behavior_labels WHERE id=label_id) target
                    FROM behavior_events WHERE kind='forward_open' AND {where} GROUP BY label_id''', values):
                report['targets']['requests'] += row['requests']
                if row['target'] is None:
                    report['targets']['unknown'] += row['requests']
                else:
                    host, port = json.loads(row['target'])
                    host = host.encode('utf-8', errors='surrogatepass').decode('utf-8', errors='replace')
                    yield {'host': host, 'port': port, 'requests': row['requests']}
        report['targets']['top'] = heapq.nsmallest(10, targets(), key=lambda row: (-row['requests'], row['host'], row['port']))

        map_index = 'behavior_event_sources' if ip else 'behavior_event_sessions'
        sizes = conn.execute(f'''SELECT count(*) considered,coalesce(sum(n<2),0) too_short,
            coalesce(sum(n>{MAX_SEQUENCE_STEPS}),0) too_long FROM (
            SELECT count(*) n FROM behavior_events INDEXED BY {map_index}
            WHERE kind='command' AND {where} GROUP BY session_id)''', values).fetchone()
        report['sequences'] = dict(sizes)
        query = f'''WITH eligible AS MATERIALIZED (
            SELECT session_id,MIN(ip) source_ip,count(*) steps
            FROM behavior_events INDEXED BY {map_index} WHERE kind='command' AND {where}
            GROUP BY session_id HAVING count(*) BETWEEN 2 AND {MAX_SEQUENCE_STEPS}
        ), sequences AS MATERIALIZED (
            SELECT session_id,source_ip,steps,(SELECT sentinel_sequence_key(label_id ORDER BY ts,event_order,event_id)
                FROM behavior_events WHERE kind='command' AND session_id=eligible.session_id AND {where}) sequence
            FROM eligible)
        SELECT count(*) sessions,count(DISTINCT source_ip) source_ips,MIN(session_id) example_session,
            MIN(steps) steps FROM sequences WHERE sequence IS NOT NULL GROUP BY sequence
        HAVING count(*)>=2 ORDER BY sessions DESC,steps DESC,sequence LIMIT 10'''
        repeated = [dict(row) for row in conn.execute(query, [*values, *values])]
        for group in repeated:
            preview = conn.execute(f'''SELECT value FROM behavior_events b JOIN behavior_labels l ON l.id=b.label_id
                WHERE b.kind='command' AND b.session_id=? AND b.{where}
                ORDER BY b.ts,b.event_order,b.event_id LIMIT 12''', [group['example_session'], *values])
            group['preview'] = [row['value'].decode('utf-8', errors='replace')[:256] for row in preview]
        report['sequences']['top'] = repeated
    return report
