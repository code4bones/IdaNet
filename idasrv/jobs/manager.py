"""Job tickets for debugger operations and deferred database reads.

Debugger jobs stay on one worker so hook events can be correlated with the
command that caused them. Deferred reads have separate workers and handlers
still marshal IDA API calls to the main thread.
"""

from __future__ import annotations

import queue
import re
import threading
import time
import uuid
from typing import Any, Callable

from ..errors import (
    DEBUGGER_BUSY,
    INTERNAL_ERROR,
    JOB_CANCELLED,
    JOB_NOT_FINISHED,
    JOB_NOT_FOUND,
    SHUTTING_DOWN,
    TIMEOUT,
    JobCancelled,
    RpcError,
)
from ..log import debug
from ..util import json_safe, now

TERMINAL_STATES = frozenset({"succeeded", "failed", "cancelled", "timeout"})
DEFERRED_WORKERS = 2


class Job:
    def __init__(
        self, job_id: str, method: str, runner: Callable[["Job"], Any], instance_id: str,
        *, deferred: bool = False,
    ) -> None:
        self.job_id = job_id
        self.method = method
        self.runner = runner
        self.instance_id = instance_id
        self.deferred = deferred
        self.state = "accepted"
        self.created_at = now()
        self.updated_at = self.created_at
        self.started_at: float | None = None
        self.finished_at: float | None = None
        self.progress: dict[str, Any] = {"done": 0, "total": 1, "message": "accepted"}
        self.result: Any = None
        self.error: dict[str, Any] | None = None
        self.cancel_event = threading.Event()
        self.done_event = threading.Event()

    @property
    def terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def set_progress(
        self,
        message: str | None = None,
        *,
        done: int | None = None,
        total: int | None = None,
    ) -> None:
        if message is not None:
            self.progress["message"] = str(message)
        if done is not None:
            self.progress["done"] = int(done)
        if total is not None:
            self.progress["total"] = int(total)

    def snapshot(self) -> dict[str, Any]:
        snapshot = {
            "job_id": self.job_id,
            "instance_id": self.instance_id,
            "method": self.method,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "progress": dict(self.progress),
            "result": None if self.deferred else json_safe(self.result),
            "error": json_safe(self.error),
            "cancel_requested": self.cancel_event.is_set(),
        }
        if self.deferred:
            snapshot.update(deferred=True, result_available=self.state == "succeeded")
        return snapshot


class JobManager:
    def __init__(
        self,
        instance_id: str,
        events: Any,
        *,
        max_jobs: int = 1024,
        ttl_seconds: float = 600.0,
        max_queue: int = 256,
    ) -> None:
        self.instance_id = instance_id
        self.events = events
        self.max_jobs = max(32, int(max_jobs))
        self.ttl_seconds = max(30.0, float(ttl_seconds))
        self._jobs: dict[str, Job] = {}
        self._order: list[str] = []
        self._lock = threading.RLock()
        self._cv = threading.Condition(self._lock)
        self._queue: queue.Queue[Job | None] = queue.Queue(maxsize=max_queue)
        self._deferred_queue: queue.Queue[Job | None] = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._workers: list[threading.Thread] = []

    def start(self) -> None:
        with self._lock:
            if self._workers or self._stop.is_set():
                return
            lanes = [("idasrv-jobs", self._queue)]
            lanes.extend(
                (f"idasrv-deferred-{index + 1}", self._deferred_queue)
                for index in range(DEFERRED_WORKERS)
            )
            for name, pending in lanes:
                worker = threading.Thread(target=self._worker_loop, args=(pending,), name=name, daemon=True)
                self._workers.append(worker)
                worker.start()

    def stop(self) -> None:
        with self._lock:
            self._stop.set()
            for job in self._jobs.values():
                if not job.terminal:
                    job.cancel_event.set()
                    if job.state in {"accepted", "queued"}:
                        self._finish_locked(job, state="cancelled")
        for pending in [self._queue] + [self._deferred_queue] * DEFERRED_WORKERS:
            try:
                pending.put_nowait(None)
            except queue.Full:
                pass
        deadline = time.monotonic() + 1.0
        for worker in self._workers:
            if worker is not threading.current_thread():
                worker.join(timeout=max(0.0, deadline - time.monotonic()))

    def submit(
        self, method: str, runner: Callable[[Job], Any], *, deferred: bool = False,
    ) -> dict[str, Any]:
        self.start()
        job = Job(uuid.uuid4().hex, method, runner, self.instance_id, deferred=deferred)
        pending = self._deferred_queue if deferred else self._queue
        with self._cv:
            if self._stop.is_set():
                raise RpcError(SHUTTING_DOWN, "the job service is shutting down", http_status=409)
            active = sum(1 for item in self._jobs.values() if not item.terminal)
            if active >= self.max_jobs:
                raise RpcError(
                    DEBUGGER_BUSY,
                    "too many active jobs",
                    {"active": active, "limit": self.max_jobs},
                    http_status=409,
                )
            try:
                pending.put_nowait(job)
            except queue.Full:
                raise RpcError(
                    DEBUGGER_BUSY,
                    "job queue is full",
                    {"limit": pending.maxsize},
                    http_status=409,
                )
            job.state = "queued"
            job.updated_at = now()
            self._jobs[job.job_id] = job
            self._order.append(job.job_id)
            self._prune_locked()
            return self._publish_locked(job)

    def get(self, job_id: str) -> Job:
        if not isinstance(job_id, str) or not job_id:
            raise RpcError(JOB_NOT_FOUND, "job not found", {"job_id": job_id})
        with self._lock:
            self._prune_locked()
            job = self._jobs.get(job_id)
        if job is None:
            raise RpcError(JOB_NOT_FOUND, "job not found", {"job_id": job_id})
        return job

    def status(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            return self.get(job_id).snapshot()

    def list(
        self,
        *,
        state: str | None = None,
        method_regex: re.Pattern[str] | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 1000))
        with self._lock:
            self._prune_locked()
            jobs = [self._jobs[job_id] for job_id in reversed(self._order) if job_id in self._jobs]
            if state:
                jobs = [job for job in jobs if job.state == state]
            if method_regex is not None:
                jobs = [job for job in jobs if method_regex.search(job.method)]
            snapshots = [job.snapshot() for job in jobs[:limit]]
        return {
            "instance_id": self.instance_id,
            "jobs": snapshots,
            "count": len(snapshots),
        }

    def result(self, job_id: str) -> Any:
        with self._lock:
            job = self.get(job_id)
            if not job.terminal:
                raise RpcError(
                    JOB_NOT_FINISHED,
                    "job has not finished",
                    job.snapshot(),
                    http_status=409,
                )
            if job.state == "succeeded":
                return job.result
            if job.state == "cancelled":
                raise RpcError(
                    JOB_CANCELLED,
                    "job was cancelled",
                    job.snapshot(),
                    http_status=409,
                )
            error = job.error or {}
            raise RpcError(
                int(error.get("code", INTERNAL_ERROR)),
                str(error.get("message", "job failed")),
                error.get("data") if job.deferred else {"job": job.snapshot(), "error": error},
                http_status=503 if job.state == "timeout" else 200,
            )

    def cancel(self, job_id: str) -> dict[str, Any]:
        job = self.get(job_id)
        with self._cv:
            if job.terminal:
                return job.snapshot()
            job.cancel_event.set()
            job.updated_at = now()
            job.progress["message"] = "cancellation requested"
            if job.state in {"accepted", "queued"}:
                self._finish_locked(job, state="cancelled")
            return self._publish_locked(job)

    def wait(self, job_id: str, *, timeout_ms: int = 30000) -> dict[str, Any]:
        job = self.get(job_id)
        deadline = time.monotonic() + max(1, int(timeout_ms)) / 1000.0
        with self._cv:
            while not job.terminal:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    snapshot = job.snapshot()
                    snapshot["wait_timed_out"] = True
                    return snapshot
                self._cv.wait(min(remaining, 0.25))
            snapshot = job.snapshot()
            snapshot["wait_timed_out"] = False
            return snapshot

    def _worker_loop(self, pending: queue.Queue[Job | None]) -> None:
        while not self._stop.is_set():
            try:
                job = pending.get(timeout=0.25)
            except queue.Empty:
                continue
            if job is None:
                break
            with self._cv:
                if self._stop.is_set():
                    return
                if job.terminal:
                    continue
                job.state = "running"
                job.started_at = now()
                job.updated_at = job.started_at
                job.progress = {"done": 0, "total": 1, "message": "running"}
                self._publish_locked(job)
            state = "succeeded"
            result = None
            error = None
            try:
                result = job.runner(job)
            except JobCancelled:
                state = "cancelled"
            except RpcError as exc:
                state = "timeout" if exc.code == TIMEOUT else "failed"
                error = exc.as_dict()
            except BaseException as exc:  # noqa: BLE001 - job boundary
                debug("job %s crashed: %r" % (job.job_id, exc))
                state = "failed"
                error = {
                    "code": INTERNAL_ERROR,
                    "message": "job crashed: %s" % exc,
                    "data": {"exception": type(exc).__name__},
                }
            with self._cv:
                if job.cancel_event.is_set() and (state == "succeeded" or job.deferred):
                    state, result, error = "cancelled", None, None
                self._finish_locked(job, state=state, result=result, error=error)
                self._publish_locked(job)

    def _publish_locked(self, job: Job) -> dict[str, Any]:
        snapshot = job.snapshot()
        self.events.publish("job", snapshot, job_id=job.job_id)
        return snapshot

    def _finish_locked(
        self,
        job: Job,
        *,
        state: str,
        result: Any = None,
        error: dict[str, Any] | None = None,
    ) -> None:
        job.state = state
        job.result = result
        job.error = error
        job.updated_at = now()
        job.finished_at = job.updated_at
        job.progress["message"] = state
        if state == "succeeded":
            job.progress["done"] = job.progress.get("total", 1)
        job.done_event.set()
        self._cv.notify_all()

    def _prune_locked(self) -> None:
        cutoff = now() - self.ttl_seconds
        remove = {
            job.job_id for job in self._jobs.values()
            if job.terminal and job.updated_at < cutoff
        }
        overflow = len(self._jobs) - len(remove) - self.max_jobs
        if overflow > 0:
            for job_id in self._order:
                if job_id not in remove and self._jobs[job_id].terminal:
                    remove.add(job_id)
                    overflow -= 1
                    if overflow == 0:
                        break
        if remove:
            for job_id in remove:
                del self._jobs[job_id]
            self._order = [job_id for job_id in self._order if job_id not in remove]

