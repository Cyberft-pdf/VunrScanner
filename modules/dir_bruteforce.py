import asyncio
import uuid
import aiohttp
from dataclasses import dataclass
from yarl import URL
from dataclasses import dataclass

import aiohttp

from packet_log import LogCallback

WORDLIST_QUICK = [
    "admin", "administrator", "admin.php", "admin/login", "wp-admin",
    "login", "signin", "dashboard", "panel", "cpanel", "phpmyadmin",
    ".env", ".git/HEAD", ".gitignore", ".htaccess", "config.php",
    "config.yml", "config.json", "settings.py", "web.config",
    "database.yml", "secrets.yml", ".DS_Store",
    "backup", "backup.zip", "backup.tar.gz", "backup.sql", "db.sql",
    "dump.sql", "old", "bak",
    "api", "api/v1", "api/v2", "api/v3", "swagger.json", "openapi.json",
    "api-docs", "graphql", "graphiql",
    "phpinfo.php", "info.php", "test.php", "debug", "status",
    "health", "healthz", "ping", "version", "robots.txt", "sitemap.xml",
    "wp-login.php", "wp-config.php", "xmlrpc.php",
    "joomla", "drupal", "magento",
    "logs", "log", "error.log", "access.log", "debug.log",
    "uploads", "upload", "files", "media", "static", "assets",
    "dev", "development", "staging", "test", "beta",
    "console", "shell", "terminal",
]

WORDLIST_DEEP = WORDLIST_QUICK + [
    "user", "users", "account", "accounts", "profile", "register",
    "password", "forgot-password", "reset-password",
    "shop", "store", "cart", "checkout", "order", "orders",
    "blog", "posts", "articles", "news", "feed", "rss.xml",
    "search", "contact", "about", "faq", "help", "support",
    "docs", "documentation", "wiki", "kb",
    "metrics", "monitoring", "grafana", "kibana",
    "jenkins", "ci", "cd", "build",
    ".well-known/security.txt", "security.txt", "humans.txt",
    "crossdomain.xml", "clientaccesspolicy.xml",
    "server-status", "server-info",
    "actuator", "actuator/health", "actuator/env", "actuator/beans",
    "trace", "env", "beans", "heapdump", "threaddump",
    "v1/users", "v2/users", "api/users", "api/admin",
]

SENSITIVE = {
    ".env", ".git", "config", "backup", "sql", "dump", "secret",
    "password", "phpinfo", "phpmyadmin", "debug", "shell", "console",
    "actuator", "heapdump", "threaddump",
}

FOUND_STATUSES = {200, 201, 204, 301, 302, 307, 308, 401, 403, 500}
REDIRECT_STATUSES = {301, 302, 307, 308}

REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=5)
MAX_BODY_BYTES = 64 * 1024
SIZE_TOLERANCE_BYTES = 50


@dataclass
class FoundPath:
    path: str
    status: int
    size: int = 0
    sensitive: bool = False
    redirect: str = ""


@dataclass
class Response:
    status: int
    size: int
    location: str


async def run(target: str, deep: bool = False, log_cb: LogCallback | None = None) -> list[FoundPath]:
    wordlist = WORDLIST_DEEP if deep else WORDLIST_QUICK

    connector = aiohttp.TCPConnector(ssl=False, limit=20)
    async with aiohttp.ClientSession(connector=connector) as session:
        base_url = await _find_real_base_url(session, _normalize_url(target))
        not_found_page = await _fetch_not_found_page(session, base_url)

        tasks = [_check(session, base_url, path, not_found_page, log_cb) for path in wordlist]
        results = await asyncio.gather(*tasks)

    return [r for r in results if r is not None]


async def _find_real_base_url(session: aiohttp.ClientSession, url: str) -> str:
    try:
        async with session.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True) as resp:
            final_url = resp.url
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return url

    original_url = URL(url)
    real_url = original_url.with_scheme(final_url.scheme).with_host(final_url.host).with_port(final_url.explicit_port)
    return str(real_url)


async def _fetch_not_found_page(session: aiohttp.ClientSession, base_url: str) -> Response | None:
    random_path = f"this-page-does-not-exist-{uuid.uuid4().hex[:12]}"
    try:
        response = await _fetch(session, _join(base_url, random_path))
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return None

    response.location = _remove_path(response.location, random_path)
    return response


async def _check(
    session: aiohttp.ClientSession,
    base_url: str,
    path: str,
    not_found_page: Response | None,
    log_cb: LogCallback | None = None,
) -> FoundPath | None:
    try:
        response = await _fetch(session, _join(base_url, path))
    except (aiohttp.ClientError, asyncio.TimeoutError) as error:
        _log(log_cb, path, "error", type(error).__name__, False)
        return None

    if response.status not in FOUND_STATUSES:
        _log(log_cb, path, str(response.status), "", False)
        return None

    if _is_same_as_not_found_page(response, path, not_found_page):
        _log(log_cb, path, str(response.status), "soft 404", False)
        return None

    sensitive = response.status == 200 and _is_sensitive(path)
    _log(log_cb, path, str(response.status), "SENSITIVE!" if sensitive else "", True)

    return FoundPath(
        path=path,
        status=response.status,
        size=response.size,
        sensitive=sensitive,
        redirect=response.location,
    )


async def _fetch(session: aiohttp.ClientSession, url: str) -> Response:
    async with session.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=False) as resp:
        body = await resp.content.read(MAX_BODY_BYTES)
        content_length = resp.headers.get("Content-Length", "")
        size = int(content_length) if content_length.isdigit() else len(body)
        location = resp.headers.get("Location", "") if resp.status in REDIRECT_STATUSES else ""
        return Response(status=resp.status, size=size, location=location)


def _is_same_as_not_found_page(response: Response, path: str, not_found_page: Response | None) -> bool:
    if not_found_page is None:
        return False

    if response.status != not_found_page.status:
        return False

    if response.status in REDIRECT_STATUSES:
        return _remove_path(response.location, path) == not_found_page.location

    return abs(response.size - not_found_page.size) <= SIZE_TOLERANCE_BYTES


def _remove_path(location: str, path: str) -> str:
    if path not in location:
        return location
    before, _, after = location.rpartition(path)
    return before + after


def _is_sensitive(path: str) -> bool:
    return any(keyword in path.lower() for keyword in SENSITIVE)


def _join(base_url: str, path: str) -> str:
    return f"{base_url.rstrip('/')}/{path.lstrip('/')}"


def _log(log_cb: LogCallback | None, path: str, status: str, detail: str, found: bool) -> None:
    if log_cb:
        log_cb("DIR", f"/{path}", status, detail, found)


def _normalize_url(target: str) -> str:
    if target.startswith("http://") or target.startswith("https://"):
        return target
    return f"http://{target}"
