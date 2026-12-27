from app.config import redis_url

from celery import Celery

queue = Celery("zerotrace", broker=redis_url())
queue.conf.update(accept_content=["json"], task_ignore_result=True)
queue.conf.imports = ("app.scans","app.automation")

queue.conf.beat_schedule = {
    "review-saved-evidence": {"task":"zerotrace.review_due", "schedule":60.0,
                              "options":{"expires":55}}
}
