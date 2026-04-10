
import queue
import threading
import logging
from typing import Callable, List
from utils.schema import Event

logger = logging.getLogger("ids.bus")


class EventBus:

    def __init__(self):
        self._subscribers: List[Callable[[Event], None]] = []
        self._queue: queue.Queue = queue.Queue(maxsize=10_000)
        self._lock = threading.Lock()
        self._running = False
        self._thread: threading.Thread = None

    def subscribe(self, callback: Callable[[Event], None]):
        with self._lock:
            self._subscribers.append(callback)

    def publish(self, event: Event):
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            logger.warning("Event bus queue full — dropping event %s", event.event_id)

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._dispatch_loop, daemon=True, name="EventBus")
        self._thread.start()
        logger.info("EventBus started")

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=2)
        logger.info("EventBus stopped")

    def _dispatch_loop(self):
        while self._running:
            try:
                event = self._queue.get(timeout=0.1)
                with self._lock:
                    subs = list(self._subscribers)
                for cb in subs:
                    try:
                        cb(event)
                    except Exception as exc:
                        logger.exception("Subscriber error: %s", exc)
            except queue.Empty:
                continue

bus = EventBus()
