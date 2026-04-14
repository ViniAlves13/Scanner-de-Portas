from __future__ import annotations

import asyncio
import errno
import socket
import time
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime

from scanner_de_portas.banner import grab_banner, guess_service
from scanner_de_portas.models import ScanResult, ScanState, TargetInfo

ResultCallback = Callable[[ScanResult], None]

_CLOSED_ERRNOS = {errno.ECONNREFUSED}
_UNREACHABLE_ERRNOS = {
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    getattr(errno, "EHOSTDOWN", 112),
}
_CLOSED_WINERRORS = {10061}
_UNREACHABLE_WINERRORS = {10051, 10064, 10065}


@dataclass(frozen=True, slots=True)
class ResolvedTarget:
    target: str
    original: str
    resolved_ip: str | None
    error: str | None = None


async def scan_targets(
    targets: Sequence[TargetInfo],
    ports: Sequence[int],
    *,
    timeout: float,
    banner_timeout: float,
    concurrency: int,
    retries: int = 0,
    on_result: ResultCallback | None = None,
) -> list[ScanResult]:
    semaphore = asyncio.Semaphore(concurrency)
    resolved_targets = await asyncio.gather(*(_resolve_target(target) for target in targets))
    results: list[ScanResult] = []
    tasks: list[asyncio.Task[ScanResult]] = []

    for target in resolved_targets:
        if target.error:
            for port in ports:
                result = _build_result(
                    target=target.target,
                    resolved_ip=target.resolved_ip,
                    port=port,
                    state=ScanState.UNREACHABLE,
                    latency_ms=None,
                    banner=None,
                    service_guess=None,
                    error=target.error,
                )
                results.append(result)
                if on_result:
                    on_result(result)
            continue

        for port in ports:
            tasks.append(
                asyncio.create_task(
                    _scan_port_with_semaphore(
                        target,
                        port,
                        timeout=timeout,
                        banner_timeout=banner_timeout,
                        retries=retries,
                        semaphore=semaphore,
                    )
                )
            )

    for task in asyncio.as_completed(tasks):
        result = await task
        results.append(result)
        if on_result:
            on_result(result)

    return sorted(results, key=lambda item: (item.target, item.port))


async def _resolve_target(target: TargetInfo) -> ResolvedTarget:
    if target.resolved_ip:
        return ResolvedTarget(
            target=target.target,
            original=target.original,
            resolved_ip=target.resolved_ip,
        )

    loop = asyncio.get_running_loop()
    try:
        addrinfos = await loop.getaddrinfo(
            target.target,
            None,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as exc:
        return ResolvedTarget(
            target=target.target,
            original=target.original,
            resolved_ip=None,
            error=f"Falha de DNS: {exc}",
        )

    if not addrinfos:
        return ResolvedTarget(
            target=target.target,
            original=target.original,
            resolved_ip=None,
            error="DNS nao retornou enderecos.",
        )

    preferred = next((info for info in addrinfos if info[0] == socket.AF_INET), addrinfos[0])
    resolved_ip = str(preferred[4][0])
    return ResolvedTarget(target=target.target, original=target.original, resolved_ip=resolved_ip)


async def _scan_port_with_semaphore(
    target: ResolvedTarget,
    port: int,
    *,
    timeout: float,
    banner_timeout: float,
    retries: int,
    semaphore: asyncio.Semaphore,
) -> ScanResult:
    async with semaphore:
        return await _scan_port(
            target,
            port,
            timeout=timeout,
            banner_timeout=banner_timeout,
            retries=retries,
        )


async def _scan_port(
    target: ResolvedTarget,
    port: int,
    *,
    timeout: float,
    banner_timeout: float,
    retries: int,
) -> ScanResult:
    last_result: ScanResult | None = None
    for attempt in range(retries + 1):
        last_result = await _scan_port_once(
            target,
            port,
            timeout=timeout,
            banner_timeout=banner_timeout,
        )
        if last_result.state in {ScanState.OPEN, ScanState.CLOSED}:
            return last_result
        if attempt < retries:
            await asyncio.sleep(0)

    if last_result is None:
        return _build_result(
            target=target.target,
            resolved_ip=target.resolved_ip,
            port=port,
            state=ScanState.ERROR,
            latency_ms=None,
            banner=None,
            service_guess=None,
            error="Scan nao executado.",
        )
    return last_result


async def _scan_port_once(
    target: ResolvedTarget,
    port: int,
    *,
    timeout: float,
    banner_timeout: float,
) -> ScanResult:
    started_at = time.perf_counter()
    writer: asyncio.StreamWriter | None = None

    try:
        reader, connected_writer = await asyncio.wait_for(
            asyncio.open_connection(host=target.resolved_ip, port=port),
            timeout=timeout,
        )
        writer = connected_writer
        latency_ms = _elapsed_ms(started_at)
        banner = await grab_banner(reader, connected_writer, port=port, timeout=banner_timeout)
        return _build_result(
            target=target.target,
            resolved_ip=target.resolved_ip,
            port=port,
            state=ScanState.OPEN,
            latency_ms=latency_ms,
            banner=banner,
            service_guess=guess_service(port, banner),
            error=None,
        )
    except TimeoutError:
        return _build_result(
            target=target.target,
            resolved_ip=target.resolved_ip,
            port=port,
            state=ScanState.FILTERED_OR_TIMEOUT,
            latency_ms=_elapsed_ms(started_at),
            banner=None,
            service_guess=guess_service(port, None),
            error="Tempo limite excedido.",
        )
    except OSError as exc:
        state = _state_from_os_error(exc)
        return _build_result(
            target=target.target,
            resolved_ip=target.resolved_ip,
            port=port,
            state=state,
            latency_ms=_elapsed_ms(started_at),
            banner=None,
            service_guess=guess_service(port, None),
            error=None if state == ScanState.CLOSED else str(exc),
        )
    except Exception as exc:
        return _build_result(
            target=target.target,
            resolved_ip=target.resolved_ip,
            port=port,
            state=ScanState.ERROR,
            latency_ms=_elapsed_ms(started_at),
            banner=None,
            service_guess=guess_service(port, None),
            error=str(exc),
        )
    finally:
        if writer is not None:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()


def _state_from_os_error(exc: OSError) -> ScanState:
    errno_value = getattr(exc, "errno", None)
    winerror_value = getattr(exc, "winerror", None)

    if errno_value in _CLOSED_ERRNOS or winerror_value in _CLOSED_WINERRORS:
        return ScanState.CLOSED
    if errno_value in _UNREACHABLE_ERRNOS or winerror_value in _UNREACHABLE_WINERRORS:
        return ScanState.UNREACHABLE
    return ScanState.ERROR


def _build_result(
    *,
    target: str,
    resolved_ip: str | None,
    port: int,
    state: ScanState,
    latency_ms: float | None,
    banner: str | None,
    service_guess: str | None,
    error: str | None,
) -> ScanResult:
    return ScanResult(
        target=target,
        resolved_ip=resolved_ip,
        port=port,
        state=state,
        latency_ms=round(latency_ms, 2) if latency_ms is not None else None,
        banner=banner,
        service_guess=service_guess,
        error=error,
        scanned_at=datetime.now(UTC).isoformat(),
    )


def _elapsed_ms(started_at: float) -> float:
    return (time.perf_counter() - started_at) * 1000
