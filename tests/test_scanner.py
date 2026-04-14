import asyncio
import socket

from scanner_de_portas.models import ScanState, TargetInfo
from scanner_de_portas.scanner import scan_targets


async def test_scan_open_port_with_banner():
    async def handle_client(reader, writer):
        writer.write(b"SSH-2.0-TestServer\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    try:
        results = await scan_targets(
            [TargetInfo(target="127.0.0.1", original="127.0.0.1", resolved_ip="127.0.0.1")],
            [port],
            timeout=1.0,
            banner_timeout=0.2,
            concurrency=10,
        )
    finally:
        server.close()
        await server.wait_closed()

    assert len(results) == 1
    assert results[0].state == ScanState.OPEN
    assert results[0].banner == "SSH-2.0-TestServer"
    assert results[0].service_guess == "ssh"


async def test_scan_open_port_without_banner():
    async def handle_client(reader, writer):
        await asyncio.sleep(0.2)
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    try:
        results = await scan_targets(
            [TargetInfo(target="127.0.0.1", original="127.0.0.1", resolved_ip="127.0.0.1")],
            [port],
            timeout=1.0,
            banner_timeout=0.1,
            concurrency=10,
        )
    finally:
        server.close()
        await server.wait_closed()

    assert results[0].state == ScanState.OPEN
    assert results[0].banner is None


async def test_scan_closed_local_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    results = await scan_targets(
        [TargetInfo(target="127.0.0.1", original="127.0.0.1", resolved_ip="127.0.0.1")],
        [port],
        timeout=1.0,
        banner_timeout=0.1,
        concurrency=10,
    )

    assert results[0].state in {ScanState.CLOSED, ScanState.FILTERED_OR_TIMEOUT}


async def test_dns_failure_reports_unreachable():
    results = await scan_targets(
        [TargetInfo(target="invalid.invalid", original="invalid.invalid", resolved_ip=None)],
        [80],
        timeout=0.2,
        banner_timeout=0.1,
        concurrency=10,
    )

    assert results[0].state == ScanState.UNREACHABLE
    assert "DNS" in (results[0].error or "")
