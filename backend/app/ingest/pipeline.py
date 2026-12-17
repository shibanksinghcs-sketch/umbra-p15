"""Bounded asyncio streaming pipeline connecting PacketSource to FlowTable."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass

from app.flows.table import FlowRecord, FlowTable
from app.ingest.base import PacketSource
from app.schemas.packet import ParsedPacket


@dataclass(slots=True)
class PipelineMetrics:
    """Operational metrics for the bounded streaming pipeline."""

    queue_depth: int = 0
    queue_maxsize: int = 10_000
    backpressure_events: int = 0
    dropped_packets: int = 0
    packets_enqueued: int = 0
    packets_processed: int = 0
    packets_parsed: int = 0
    packets_skipped: int = 0
    packets_malformed: int = 0
    unsupported_linktype: int = 0
    flows_active: int = 0
    flows_evicted: int = 0
    stage_delay_ms_last: float = 0.0


class StreamingPipeline:
    """Async producer-consumer pipeline with bounded queue and backpressure/drop metrics."""

    def __init__(
        self,
        source: PacketSource,
        *,
        flow_table: FlowTable | None = None,
        queue_maxsize: int = 10_000,
        drop_on_full: bool = False,
        on_flow: Callable[[ParsedPacket, FlowRecord], None] | None = None,
    ) -> None:
        if queue_maxsize < 1:
            raise ValueError("queue_maxsize must be at least 1")
        self.source = source
        self.flow_table = flow_table if flow_table is not None else FlowTable()
        self.queue: asyncio.Queue[ParsedPacket | None] = asyncio.Queue(maxsize=queue_maxsize)
        self.drop_on_full = drop_on_full
        self.on_flow = on_flow
        self.metrics = PipelineMetrics(queue_maxsize=queue_maxsize)

    def _sync_external_stats(self) -> None:
        parser = getattr(self.source, "parser", None)
        if parser is not None:
            stats = parser.stats
            self.metrics.packets_parsed = stats.parsed
            self.metrics.packets_skipped = stats.skipped
            self.metrics.packets_malformed = stats.malformed
            self.metrics.unsupported_linktype = stats.unsupported_linktype
        self.metrics.flows_active = len(self.flow_table)
        self.metrics.flows_evicted = self.flow_table.evictions
        self.metrics.queue_depth = self.queue.qsize()

    async def run(self) -> PipelineMetrics:
        """Run producer and consumer tasks until source exhausts or stops."""

        async def _producer() -> None:
            try:
                async for pkt in self.source.packets():
                    if self.drop_on_full:
                        try:
                            self.queue.put_nowait(pkt)
                            self.metrics.packets_enqueued += 1
                        except asyncio.QueueFull:
                            self.metrics.dropped_packets += 1
                    else:
                        if self.queue.full():
                            self.metrics.backpressure_events += 1
                        await self.queue.put(pkt)
                        self.metrics.packets_enqueued += 1
                        if self.metrics.packets_enqueued % 64 == 0:
                            await asyncio.sleep(0)
                    self.metrics.queue_depth = self.queue.qsize()
            finally:
                await self.queue.put(None)

        async def _consumer() -> None:
            while True:
                item = await self.queue.get()
                self.metrics.queue_depth = self.queue.qsize()
                if item is None:
                    self.queue.task_done()
                    break
                try:
                    record = self.flow_table.update(item)
                    self.metrics.packets_processed += 1
                    if item.ingest_ts is not None:
                        self.metrics.stage_delay_ms_last = max(
                            0.0, (time.monotonic() - item.ingest_ts) * 1000.0
                        )
                    if self.on_flow is not None:
                        self.on_flow(item, record)
                finally:
                    self.queue.task_done()

        producer_task = asyncio.create_task(_producer())
        consumer_task = asyncio.create_task(_consumer())
        try:
            await asyncio.gather(producer_task, consumer_task)
        except Exception:
            for task in (producer_task, consumer_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(producer_task, consumer_task, return_exceptions=True)
            raise
        finally:
            self._sync_external_stats()

        return self.metrics
