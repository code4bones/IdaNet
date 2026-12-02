from __future__ import annotations

import re
import threading
import time
import unittest

from idasrv.errors import JOB_CANCELLED, JOB_NOT_FINISHED, JOB_NOT_FOUND, SHUTTING_DOWN, JobCancelled, RpcError
from idasrv.jobs.manager import JobManager


class FakeEvents:
    def __init__(self) -> None:
        self.items: list[tuple[str, object, str | None]] = []

    def publish(self, event_type: str, data=None, *, job_id=None) -> None:
        self.items.append((event_type, data, job_id))


class JobManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.events = FakeEvents()
        self.manager = JobManager("instance", self.events)

    def tearDown(self) -> None:
        self.manager.stop()

    def test_success_and_result(self) -> None:
        record = self.manager.submit("example", lambda job: {"value": 42})
        snapshot = self.manager.wait(record["job_id"], timeout_ms=2000)
        self.assertEqual(snapshot["state"], "succeeded")
        self.assertEqual(self.manager.result(record["job_id"]), {"value": 42})
        self.assertTrue(any(item[0] == "job" for item in self.events.items))

    def test_result_before_finish(self) -> None:
        release = threading.Event()
        record = self.manager.submit("wait", lambda job: release.wait(5))
        try:
            with self.assertRaises(RpcError) as raised:
                self.manager.result(record["job_id"])
            self.assertEqual(raised.exception.code, JOB_NOT_FINISHED)
        finally:
            release.set()
            self.manager.wait(record["job_id"], timeout_ms=2000)

    def test_wait_timeout(self) -> None:
        release = threading.Event()
        record = self.manager.submit("slow", lambda job: release.wait(5))
        try:
            snapshot = self.manager.wait(record["job_id"], timeout_ms=20)
            self.assertTrue(snapshot["wait_timed_out"])
            self.assertFalse(snapshot["state"] == "succeeded")
        finally:
            release.set()
            self.manager.wait(record["job_id"], timeout_ms=2000)

    def test_cancel_running_job(self) -> None:
        started = threading.Event()

        def runner(job):
            started.set()
            while True:
                if job.cancel_event.wait(0.01):
                    raise JobCancelled()
            return None

        record = self.manager.submit("cancel", runner)
        self.assertTrue(started.wait(2))
        self.manager.cancel(record["job_id"])
        snapshot = self.manager.wait(record["job_id"], timeout_ms=2000)
        self.assertEqual(snapshot["state"], "cancelled")
        with self.assertRaises(RpcError) as raised:
            self.manager.result(record["job_id"])
        self.assertEqual(raised.exception.code, JOB_CANCELLED)

    def test_list_and_status(self) -> None:
        record = self.manager.submit("example", lambda job: 1)
        self.manager.wait(record["job_id"], timeout_ms=2000)
        status = self.manager.status(record["job_id"])
        self.assertEqual(status["job_id"], record["job_id"])
        listing = self.manager.list(state="succeeded")
        self.assertEqual(listing["count"], 1)

    def test_list_filters_by_method_regex(self) -> None:
        first = self.manager.submit("dbg.start", lambda job: 1)
        second = self.manager.submit("idb.functions", lambda job: 2)
        self.manager.wait(first["job_id"], timeout_ms=2000)
        self.manager.wait(second["job_id"], timeout_ms=2000)
        listing = self.manager.list(method_regex=re.compile("^DBG\\.", re.IGNORECASE))
        self.assertEqual(listing["count"], 1)
        self.assertEqual(listing["jobs"][0]["method"], "dbg.start")

    def test_unknown_job(self) -> None:
        with self.assertRaises(RpcError):
            self.manager.status("missing")

    def test_two_deferred_workers_can_run_during_debugger_wait(self) -> None:
        debugger_started = threading.Event()
        read_started = [threading.Event(), threading.Event()]
        release = threading.Event()

        def blocking_job(started):
            started.set()
            return release.wait(5)

        debugger = self.manager.submit("dbg.wait", lambda job: blocking_job(debugger_started))
        try:
            self.assertTrue(debugger_started.wait(2))
            reads = [
                self.manager.submit(name, lambda job, event=event: blocking_job(event), deferred=True)
                for name, event in zip(("idb.strings", "idb.search_name"), read_started)
            ]
            self.assertTrue(all(event.wait(2) for event in read_started))
            self.assertEqual(self.manager.status(debugger["job_id"])["state"], "running")
            self.assertTrue(all(self.manager.status(read["job_id"])["state"] == "running" for read in reads))
        finally:
            release.set()
        for read in reads:
            job_id = read["job_id"]
            self.assertEqual(self.manager.wait(job_id, timeout_ms=2000)["state"], "succeeded")
            self.assertEqual(
                [data["state"] for _, data, event_job_id in self.events.items if event_job_id == job_id],
                ["queued", "running", "succeeded"],
            )

    def test_cancelled_deferred_job_skips_queued_execution(self) -> None:
        release = threading.Event()
        was_run = threading.Event()
        blockers = [
            self.manager.submit("idb.functions", lambda job: release.wait(5), deferred=True)
            for _ in range(2)
        ]
        try:
            waiting = self.manager.submit("idb.strings", lambda job: was_run.set(), deferred=True)
            self.assertEqual(self.manager.cancel(waiting["job_id"])["state"], "cancelled")
        finally:
            release.set()
        for blocker in blockers:
            self.assertEqual(self.manager.wait(blocker["job_id"], timeout_ms=2000)["state"], "succeeded")
        trailing = self.manager.submit("idb.search_name", lambda job: 1, deferred=True)
        self.assertEqual(self.manager.wait(trailing["job_id"], timeout_ms=2000)["state"], "succeeded")
        self.assertFalse(was_run.is_set())

    def test_deferred_history_evicts_oldest_finished_jobs_at_capacity(self) -> None:
        manager = JobManager("instance", self.events, max_jobs=32)
        self.addCleanup(manager.stop)
        ids = []
        for index in range(36):
            ticket = manager.submit("idb.strings", lambda job, value=index: value, deferred=True)
            ids.append(ticket["job_id"])
            self.assertEqual(manager.wait(ids[-1], timeout_ms=1000)["state"], "succeeded")
        self.assertEqual(manager.list(limit=1000)["count"], 32)
        with self.assertRaises(RpcError) as raised:
            manager.result(ids[0])
        self.assertEqual(raised.exception.code, JOB_NOT_FOUND)
        self.assertEqual(manager.result(ids[-1]), 35)

    def test_stop_rejects_new_jobs(self) -> None:
        self.manager.stop()
        with self.assertRaises(RpcError) as raised:
            self.manager.submit("idb.strings", lambda job: 1, deferred=True)
        self.assertEqual(raised.exception.code, SHUTTING_DOWN)


if __name__ == "__main__":
    unittest.main()
