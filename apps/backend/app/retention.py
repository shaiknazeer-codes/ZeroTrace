"""One-shot maintenance or a daily production loop. Never log deleted content."""
import sys
import time
from sqlalchemy import text
from app.db import engine


def cleanup():
    total = 0
    for _ in range(10):
        with engine.begin() as conn:
            count = conn.scalar(text("SELECT public.zt_cleanup()+public.zt_monitor_cleanup()+public.zt_review_cleanup()"))
        total += count
        if not count:
            break
    print(f"Retention completed: {total} expired records handled", flush=True)


if __name__ == "__main__":
    while True:
        cleanup()
        if "--daily" not in sys.argv:
            break
        time.sleep(86400)
