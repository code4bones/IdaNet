from __future__ import annotations

import json
import unittest

from idasrv.events.bus import EventBus, sse_event


class EventBusTests(unittest.TestCase):
    def test_publish_and_subscribe(self) -> None:
        bus = EventBus("instance")
        subscription = bus.subscribe()
        event = bus.publish("dbg.bpt", {"ea": "0x10"}, job_id="job")
        self.assertEqual(event["seq"], 1)
        received = subscription.queue.get(timeout=1)
        self.assertEqual(received["type"], "dbg.bpt")
        self.assertEqual(received["job_id"], "job")
        bus.unsubscribe(subscription)
        bus.close()

    def test_close_notifies_subscriber(self) -> None:
        bus = EventBus("instance")
        subscription = bus.subscribe()
        bus.close()
        self.assertEqual(subscription.queue.get(timeout=1)["type"], "__closed__")

    def test_sse_event_format(self) -> None:
        raw = sse_event({"seq": 3, "type": "job", "data": {"x": 1}})
        text = raw.decode("utf-8")
        self.assertIn("id: 3\n", text)
        self.assertIn("event: job\n", text)
        payload = text.split("data: ", 1)[1].strip()
        self.assertEqual(json.loads(payload)["data"], {"x": 1})


if __name__ == "__main__":
    unittest.main()
