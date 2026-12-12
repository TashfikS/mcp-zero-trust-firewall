"""Hot-Path Decoupled Async Audit Queue Worker.

Balances sub-millisecond hot-path speed with forensic security guarantees:
1. `ALLOW` events -> `queue.put_nowait(event)` (~0.01ms RAM enqueue) and drained in bulk
   batch `INSERT`s by a background asyncio task.
2. `DENY` events (blocked attacks!) -> `await _write_batch([event])` synchronously BEFORE
   returning the error, ensuring an attacker cannot crash the process to erase evidence.
3. Graceful shutdown (`stop()`): flushes all remaining queued events to DB on `SIGTERM`.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from dataclasses import dataclass, replace
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from firewall.audit.models import AuditLog, Base
from firewall.audit.redactor import redact_sensitive_data

logger = logging.getLogger("firewall.audit")


@dataclass(frozen=True)
class AuditEvent:
    """In-memory audit payload before persistence to `audit_logs`."""

    tenant_id: str
    user_id: str
    role: str
    agent_id: str
    operation: str
    decision: str  # "ALLOW" or "DENY"
    tool_name: str | None = None
    arguments: dict[str, Any] | None = None
    policy_rule: str | None = None
    reason: str | None = None
    latency_ms: float = 0.0
    trace_id: str | None = None


class AsyncAuditLogger:
    """Background batch writer + synchronous `DENY` persistence for audit logs."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        owns_engine: bool = False,
        batch_size: int = 50,
        flush_interval_seconds: float = 0.15,
        auto_create_tables: bool = True,
    ) -> None:
        self.engine = engine
        self.owns_engine = owns_engine
        self.batch_size = max(1, batch_size)
        self.flush_interval_seconds = max(0.01, flush_interval_seconds)
        self.auto_create_tables = auto_create_tables

        self.session_factory = async_sessionmaker(
            self.engine,
            expire_on_commit=False,
            class_=AsyncSession,
        )
        self._queue: asyncio.Queue[AuditEvent] = asyncio.Queue()
        self._worker_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._flush_lock = asyncio.Lock()

        self.batches_written = 0
        self.events_written = 0

    @classmethod
    def from_url(
        cls,
        database_url: str,
        *,
        batch_size: int = 50,
        flush_interval_seconds: float = 0.15,
        auto_create_tables: bool = True,
    ) -> AsyncAuditLogger:
        engine = create_async_engine(database_url, future=True)
        return cls(
            engine,
            owns_engine=True,
            batch_size=batch_size,
            flush_interval_seconds=flush_interval_seconds,
            auto_create_tables=auto_create_tables,
        )

    async def start(self) -> None:
        """Create tables (if configured) and launch the background batch worker."""
        if self.auto_create_tables:
            async with self.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        self._stop_event.clear()
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(
                self._drain_loop(),
                name="firewall-audit-batch-worker",
            )

    async def stop(self) -> None:
        """Stop background worker, flush all remaining queued logs, and close engine."""
        self._stop_event.set()
        if self._worker_task is not None:
            self._worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._worker_task
            self._worker_task = None

        await self.flush()

        if self.owns_engine:
            await self.engine.dispose()

    @staticmethod
    def _prepare_event(event: AuditEvent) -> AuditEvent:
        """Assign a `trace_id` if absent and scrub sensitive PII/secrets."""
        redacted_args = (
            redact_sensitive_data(event.arguments)
            if event.arguments is not None
            else None
        )
        return replace(
            event,
            trace_id=event.trace_id or f"tr_{uuid.uuid4().hex[:16]}",
            arguments=redacted_args,
        )

    async def record(self, event: AuditEvent) -> str:
        """Record an audit event using Hot-Path Decoupling (`ALLOW` queued, `DENY` awaited)."""
        prepared = self._prepare_event(event)
        assert prepared.trace_id is not None

        if prepared.decision == "DENY":
            # High-severity security block: await immediate disk commit!
            await self._write_batch([prepared])
        else:
            # Normal allowed traffic: 0.01ms non-blocking enqueue off the hot path!
            self._queue.put_nowait(prepared)

        return prepared.trace_id

    async def _write_batch(self, events: list[AuditEvent]) -> None:
        if not events:
            return
        rows = [
            AuditLog(
                trace_id=ev.trace_id or f"tr_{uuid.uuid4().hex[:16]}",
                tenant_id=ev.tenant_id,
                user_id=ev.user_id,
                role=ev.role,
                agent_id=ev.agent_id,
                operation=ev.operation,
                tool_name=ev.tool_name,
                arguments_redacted=ev.arguments,
                decision=ev.decision,
                policy_rule=ev.policy_rule,
                reason=ev.reason,
                latency_ms=ev.latency_ms,
            )
            for ev in events
        ]
        async with self._flush_lock:
            async with self.session_factory() as session:
                session.add_all(rows)
                await session.commit()
            self.batches_written += 1
            self.events_written += len(rows)

    async def flush(self) -> None:
        """Drain all currently queued `ALLOW` events to the database immediately."""
        pending: list[AuditEvent] = []
        while not self._queue.empty():
            try:
                pending.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break

        for i in range(0, len(pending), self.batch_size):
            chunk = pending[i : i + self.batch_size]
            await self._write_batch(chunk)

    async def _drain_loop(self) -> None:
        """Background worker collecting queued `ALLOW` events into bulk `INSERT` batches."""
        while not self._stop_event.is_set():
            try:
                first = await self._queue.get()
            except asyncio.CancelledError:
                break

            batch = [first]
            # Wait briefly to coalesce concurrent bursts into a single bulk INSERT
            await asyncio.sleep(self.flush_interval_seconds)
            while len(batch) < self.batch_size and not self._queue.empty():
                try:
                    batch.append(self._queue.get_nowait())
                except asyncio.QueueEmpty:
                    break

            try:
                await self._write_batch(batch)
            except Exception:
                logger.exception("[AuditWorker] Failed writing batch of %d events", len(batch))

    async def query_logs(
        self,
        *,
        tenant_id: str | None = None,
        decision: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Flush pending queue items and return filtered audit logs ordered newest-first."""
        await self.flush()
        stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(max(1, min(limit, 500)))
        if tenant_id:
            stmt = stmt.where(AuditLog.tenant_id == tenant_id)
        if decision:
            stmt = stmt.where(AuditLog.decision == decision.upper())

        async with self.session_factory() as session:
            result = await session.execute(stmt)
            return [row.to_dict() for row in result.scalars().all()]
