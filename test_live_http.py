import urllib.request
import json
import os

def _resolve_urls():
    back = os.environ.get("TRACEX_API_URL")
    if not back:
        for port in [8000, 8001]:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1) as res:
                    if res.status == 200:
                        back = f"http://127.0.0.1:{port}"
                        break
            except Exception:
                pass
    if not back:
        back = "http://127.0.0.1:8000"

    front = os.environ.get("TRACEX_FRONTEND_URL")
    if not front:
        for port in [5173, 5174]:
            try:
                with urllib.request.urlopen(f"http://localhost:{port}/", timeout=1) as res:
                    if res.status == 200:
                        front = f"http://localhost:{port}"
                        break
            except Exception:
                pass
    if not front:
        front = "http://localhost:5173"
    return front, back

FRONTEND_URL, BACKEND_URL = _resolve_urls()

print(f"1. Checking Frontend ({FRONTEND_URL}/)...")
with urllib.request.urlopen(f"{FRONTEND_URL}/") as res:
    html = res.read().decode('utf-8')
    print(f"   Frontend Response: HTTP {res.status}, length: {len(html)} bytes")
    has_root = 'id="root"' in html
    print(f"   Has root div: {has_root}")

print(f"\n2. Checking Backend Health ({BACKEND_URL}/api/health)...")
with urllib.request.urlopen(f"{BACKEND_URL}/api/health") as res:
    data = json.loads(res.read().decode('utf-8'))
    print(f"   Health response: {data}")

print(f"\n3. Checking Backend Stats ({BACKEND_URL}/api/stats)...")
with urllib.request.urlopen(f"{BACKEND_URL}/api/stats") as res:
    data = json.loads(res.read().decode('utf-8'))
    print(f"   Total events: {data['total_events']}")
    print(f"   Total alerts: {data['total_alerts']}")
    print(f"   Alerts requiring review: {data['alerts_requiring_review']}")
    print(f"   High concern patterns: {data['high_concern_patterns']}")

print(f"\n4. Checking Correlated Alerts ({BACKEND_URL}/api/alerts)...")
with urllib.request.urlopen(f"{BACKEND_URL}/api/alerts") as res:
    data = json.loads(res.read().decode('utf-8'))
    print(f"   Alert count: {data['count']}")
    for a in data['alerts']:
        print(f"   - [{a['severity']}] {a['id']}: {a['title']} (Risk: {a['risk_score']}/100)")

print(f"\n5. Checking Scatter Events ({BACKEND_URL}/api/events/scatter)...")
with urllib.request.urlopen(f"{BACKEND_URL}/api/events/scatter") as res:
    data = json.loads(res.read().decode('utf-8'))
    print(f"   Scatter plot points count: {len(data)}")

print(f"\n6. Checking Detailed Alert Supporting Events ({BACKEND_URL}/api/alerts/{{id}})...")
with urllib.request.urlopen(f"{BACKEND_URL}/api/alerts") as res:
    alerts_data = json.loads(res.read().decode('utf-8'))['alerts']
    for a in alerts_data:
        aid = a['id']
        with urllib.request.urlopen(f"{BACKEND_URL}/api/alerts/{aid}") as a_res:
            detail = json.loads(a_res.read().decode('utf-8'))
            sup = detail.get('supporting_events', [])
            print(f"   - Alert {aid}: {len(sup)} supporting events, user: {detail.get('primary_user')}, ip: {detail.get('primary_ip')}")
            for i, ev in enumerate(sup[:2]):
                print(f"       Node {i+1}: [{ev.get('timestamp')}] {ev.get('event_type')} (action={ev.get('action')}, score={ev.get('severity_score')})")

print("\nAll live HTTP endpoint tests passed successfully!")
