"""
Backend smoke test.
NOTE: Does not use on_startup (removed — now uses asynccontextmanager lifespan).
"""
from database import init_db, get_all_events, get_all_alerts
from exporter import generate_pdf_report

print("Testing backend startup (init_db only — lifespan pattern)...")
init_db()
events = get_all_events()
alerts = get_all_alerts()
print(f"Events in DB: {len(events)}")
print(f"Alerts in DB: {len(alerts)}")

if alerts:
    first_alert = alerts[0]
    print(f"Testing PDF generation for alert {first_alert['id']}...")
    pdf_bytes = generate_pdf_report(first_alert)
    assert pdf_bytes and pdf_bytes[:4] == b'%PDF', "PDF must start with %PDF"
    assert len(pdf_bytes) > 1000, "PDF must be non-trivial"
    print(f"PDF generated successfully! Size: {len(pdf_bytes)} bytes")

print("All backend checks passed!")
