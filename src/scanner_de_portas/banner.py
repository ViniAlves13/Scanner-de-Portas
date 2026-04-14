from __future__ import annotations

import asyncio
import re

HTTP_PROBE_PORTS = {80, 8000, 8008, 8080, 8081, 8888}
MAX_BANNER_CHARS = 240
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

PORT_SERVICE_GUESSES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "smtp-submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3000: "http-alt",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm-ssl",
    6379: "redis",
    8000: "http-alt",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}


async def grab_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    port: int,
    timeout: float,
    max_bytes: int = 2_048,
) -> str | None:
    try:
        if port in HTTP_PROBE_PORTS:
            writer.write(
                b"HEAD / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: scanner-de-portas/0.1\r\n\r\n"
            )
            await asyncio.wait_for(writer.drain(), timeout=timeout)

        raw_banner = await asyncio.wait_for(reader.read(max_bytes), timeout=timeout)
    except (TimeoutError, ConnectionError, OSError):
        return None

    return sanitize_banner(raw_banner)


def sanitize_banner(raw_banner: bytes) -> str | None:
    if not raw_banner:
        return None

    text = raw_banner.decode("utf-8", errors="replace")
    text = CONTROL_CHARS_RE.sub("", text)
    text = " ".join(text.replace("\r", "\n").split())
    if not text:
        return None

    if len(text) > MAX_BANNER_CHARS:
        return f"{text[:MAX_BANNER_CHARS]}..."
    return text


def guess_service(port: int, banner: str | None) -> str | None:
    if banner:
        lowered = banner.lower()
        if "ssh-" in lowered:
            return "ssh"
        if "http/" in lowered or "server:" in lowered:
            return "http"
        if "smtp" in lowered:
            return "smtp"
        if "ftp" in lowered:
            return "ftp"
        if "redis" in lowered:
            return "redis"
        if "mysql" in lowered:
            return "mysql"
        if "postgresql" in lowered:
            return "postgresql"

    return PORT_SERVICE_GUESSES.get(port)
