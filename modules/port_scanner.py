import asyncio
import re
import socket
import ssl
from urllib.parse import urlsplit

from models import Port
from packet_log import LogCallback

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888,
    27017, 27018,
]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
    27017: "MongoDB", 27018: "MongoDB",
}

HTTP_PORTS = {80, 8000, 8008, 8080, 8888}
HTTPS_PORTS = {443, 8443}

DEFAULT_TIMEOUT = 1.0
MAX_CONCURRENT_CONNECTIONS = 500
BANNER_TIMEOUT = 1.5
MAX_BANNER = 1024


async def run(
    target: str,
    ports: list[int] | None = None,
    log_cb: LogCallback | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[Port]:
    hostname = _hostname(target)
    ip = _resolve(hostname)
    port_list = ports or COMMON_PORTS
    connection_limit = asyncio.Semaphore(MAX_CONCURRENT_CONNECTIONS)

    async def scan_with_limit(port: int) -> Port | None:
        async with connection_limit:
            return await scan_port(ip, port, hostname, timeout, log_cb)

    results = await asyncio.gather(*(scan_with_limit(p) for p in port_list))
    return [r for r in results if r is not None]


async def scan_port(
    ip: str,
    port: int,
    hostname: str,
    timeout: float = DEFAULT_TIMEOUT,
    log_cb: LogCallback | None = None,
) -> Port | None:
    address = f"{ip}:{port}"
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except asyncio.TimeoutError:
        _log(log_cb, address, "filtered", "", False)
        return None
    except ConnectionRefusedError:
        _log(log_cb, address, "closed", "", False)
        return None
    except OSError as error:
        _log(log_cb, address, "error", type(error).__name__, False)
        return None

    try:
        if port in HTTP_PORTS:
            raw = await _http_probe(reader, writer, hostname)
        else:
            raw = await _read(reader)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    if not raw and port in HTTPS_PORTS:
        raw = await _https_probe(ip, port, hostname, timeout)

    service, version = _identify(port, raw)
    banner = _banner(raw)

    _log(log_cb, address, "OPEN", f"{service} {version}".strip(), True)
    return Port(number=port, protocol="tcp", state="open", service=service, version=version, banner=banner)


def _log(log_cb: LogCallback | None, address: str, status: str, detail: str, is_open: bool) -> None:
    if log_cb:
        log_cb("TCP", address, status, detail, is_open)


async def _read(reader: asyncio.StreamReader) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(MAX_BANNER), timeout=BANNER_TIMEOUT)
    except (asyncio.TimeoutError, OSError):
        return b""


async def _http_probe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, hostname: str) -> bytes:
    try:
        writer.write(f"HEAD / HTTP/1.0\r\nHost: {hostname}\r\n\r\n".encode())
        await writer.drain()
    except OSError:
        return b""
    return await _read(reader)


async def _https_probe(ip: str, port: int, hostname: str, timeout: float) -> bytes:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=hostname),
            timeout=timeout + BANNER_TIMEOUT,
        )
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return b""
    try:
        return await _http_probe(reader, writer, hostname)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass


def _identify(port: int, raw: bytes) -> tuple[str, str]:
    service = SERVICE_NAMES.get(port, "unknown")
    if not raw:
        return service, ""

    text = raw.decode("latin-1")
    first_line = text.split("\n", 1)[0].strip()

    if first_line.startswith("SSH-"):
        parts = first_line.split("-", 2)
        return "SSH", _clean(parts[2] if len(parts) > 2 else first_line)

    if first_line.startswith("HTTP/"):
        name = "HTTPS" if port in HTTPS_PORTS else "HTTP"
        match = re.search(r"^server:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        return name, _clean(match.group(1)) if match else ""

    if len(raw) > 5 and raw[4] == 10 and b"\x00" in raw[5:]:
        return "MySQL", _clean(raw[5:raw.index(b"\x00", 5)].decode("latin-1"))

    if first_line.startswith("RFB "):
        return "VNC", _clean(first_line)

    greeting = re.match(r"^(?:\d{3}[ -]|\* OK |\+OK )(.*)$", first_line)
    if greeting:
        if service == "unknown":
            service = _guess_from_greeting(first_line)
        return service, _clean(greeting.group(1))

    return service, _clean(first_line)


def _guess_from_greeting(line: str) -> str:
    upper = line.upper()
    if line.startswith("+OK") or "POP3" in upper:
        return "POP3"
    if line.startswith("* OK") or "IMAP" in upper:
        return "IMAP"
    if "SMTP" in upper:
        return "SMTP"
    if "FTP" in upper:
        return "FTP"
    return "unknown"


def _banner(raw: bytes) -> str:
    if not raw:
        return ""
    first_line = raw.split(b"\n", 1)[0]
    printable = sum(32 <= b < 127 or b in (9, 13) for b in first_line)
    if printable < len(first_line) * 0.9:
        return ""
    return _clean(first_line.decode("latin-1"))


def _clean(value: str, limit: int = 80) -> str:
    value = "".join(ch for ch in value if ch.isprintable()).strip()
    return value[:limit]


def _hostname(target: str) -> str:
    url = target if "://" in target else f"//{target}"
    return urlsplit(url).hostname or target


def _resolve(hostname: str) -> str:
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return hostname
