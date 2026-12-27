from app.config import redis_url
from app.config import RAILWAY

from celery import Celery

queue = Celery("zerotrace", broker=redis_url())
queue.conf.update(accept_content=["json"], task_ignore_result=True)
queue.conf.imports = ("app.scans","app.automation")

queue.conf.beat_schedule = {
    "review-saved-evidence": {"task":"zerotrace.review_due", "schedule":60.0,
                              "options":{"expires":55}}
}

if RAILWAY:
    @queue.task(name="zerotrace.retention", shared=False)
    def daily_cleanup():
        from app.retention import cleanup
        cleanup()

    queue.conf.beat_schedule["daily-cleanup"] = {
        "task":"zerotrace.retention", "schedule":86400.0
    }
