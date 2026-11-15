"""Background job runner: each scan runs in a thread with its own log."""
from __future__ import annotations

import threading
import traceback
import uuid
from collections import OrderedDict
from typing import Callable

from .store import now, store

MAX_CONCURRENT = 3
_slots = threading.Semaphore(MAX_CONCURRENT)


class Job:
    def __init__(self, kind: str, title: str, fn: Callable[["Job"], None]):
        self.id = uuid.uuid4().hex[:10]
        self.kind = kind
        self.title = title
        self.fn = fn
        self.state = "queued"
        self.progress: int | None = None
        self.lines: list[str] = []
        self.error: str | None = None
        self.created = now()
        self.started: float | None = None
        self.finished: float | None = None
        self.cancelled = False
        self._procs: set = set()
        self._lock = threading.Lock()

    def log(self, msg: str) -> None:
        with self._lock:
            self.lines.append(msg)
            if len(self.lines) > 2000:
                self.lines = self.lines[-2000:]

    def attach(self, proc) -> None:
        self._procs.add(proc)

    def detach(self, proc) -> None:
        self._procs.discard(proc)

    def cancel(self) -> None:
        self.cancelled = True
        for p in list(self._procs):
            try:
                p.kill()
            except Exception:
                pass

    def _run(self) -> None:
        with _slots:
            if self.cancelled:
                self.state = "cancelled"
                return
            self.state, self.started = "running", now()
            try:
                self.fn(self)
                self.state = "cancelled" if self.cancelled else "done"
            except Exception as e:  # noqa: BLE001
                self.state, self.error = "error", str(e)
                self.log(f"ERROR: {e}")
                if not isinstance(e, (PermissionError, RuntimeError, ValueError)):
                    self.log(traceback.format_exc(limit=3))
            finally:
                self.finished = now()
                self.progress = 100
                store.event("scan", None, f"{self.title}: {self.state}")
                store.save()

    def start(self) -> "Job":
        threading.Thread(target=self._run, daemon=True, name=f"job-{self.id}").start()
        return self

    def to_dict(self, tail: int = 200) -> dict:
        return {"id": self.id, "kind": self.kind, "title": self.title, "state": self.state,
                "progress": self.progress, "error": self.error, "created": self.created,
                "started": self.started, "finished": self.finished, "log": self.lines[-tail:]}


class JobManager:
    def __init__(self):
        self.jobs: "OrderedDict[str, Job]" = OrderedDict()

    def submit(self, kind: str, title: str, fn: Callable[[Job], None]) -> Job:
        job = Job(kind, title, fn)
        self.jobs[job.id] = job
        while len(self.jobs) > 100:
            self.jobs.popitem(last=False)
        return job.start()

    def get(self, jid: str) -> Job | None:
        return self.jobs.get(jid)

    def list(self) -> list[dict]:
        return [j.to_dict(tail=30) for j in reversed(self.jobs.values())]


jobs = JobManager()
