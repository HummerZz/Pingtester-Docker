import asyncio
import html
import ipaddress
import os
import platform
import re
import socket
import statistics
import subprocess
import time
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

import psycopg
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, PlainTextResponse, Response


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return int(value)


def env_float(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return float(value)


def env_csv(name: str) -> list[str]:
    value = os.getenv(name, "")
    items = [x.strip() for x in value.split(",")]
    return [x for x in items if x]


APP_NAME = os.getenv("APP_NAME", "auto-network-monitor")
POSTGRES_DSN = os.getenv(
    "POSTGRES_DSN",
    "postgresql://monitor:monitor@postgres:5432/network_monitor",
)

PING_COUNT = env_int("PING_COUNT", 20)
INTERVAL_SECONDS = env_int("INTERVAL_SECONDS", 900)
PING_TIMEOUT_MS = env_int("PING_TIMEOUT_MS", 1000)

AUTO_DISCOVER_LOCAL = env_bool("AUTO_DISCOVER_LOCAL", True)
DISCOVERY_CONCURRENCY = env_int("DISCOVERY_CONCURRENCY", 64)
DISCOVERY_LIMIT = env_int("DISCOVERY_LIMIT", 254)
DISCOVERY_PING_TIMEOUT_MS = env_int("DISCOVERY_PING_TIMEOUT_MS", 700)

DISCOVERY_NETWORKS = env_csv("DISCOVERY_NETWORKS")
EXTERNAL_TARGETS = env_csv("EXTERNAL_TARGETS")
BLOCKED_TARGETS = env_csv("BLOCKED_TARGETS")

SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "").strip()
NOTIFY_ON_POLICY_CHANGE = env_bool("NOTIFY_ON_POLICY_CHANGE", True)
NOTIFY_ON_PACKET_LOSS = env_bool("NOTIFY_ON_PACKET_LOSS", True)
PACKET_LOSS_ALERT_THRESHOLD = env_float("PACKET_LOSS_ALERT_THRESHOLD", 20.0)

DB_CONNECT_RETRIES = env_int("DB_CONNECT_RETRIES", 30)
DB_CONNECT_DELAY_SECONDS = env_int("DB_CONNECT_DELAY_SECONDS", 2)


def get_conn() -> psycopg.Connection:
    return psycopg.connect(POSTGRES_DSN)


def wait_for_db() -> None:
    last_error = None
    for _ in range(DB_CONNECT_RETRIES):
        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
            return
        except Exception as exc:
            last_error = exc
            time.sleep(DB_CONNECT_DELAY_SECONDS)
    raise RuntimeError(f"Could not connect to Postgres: {last_error}")


def init_db() -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS results (
                    id BIGSERIAL PRIMARY KEY,
                    target TEXT NOT NULL,
                    target_group TEXT NOT NULL,
                    expected_state TEXT NOT NULL,
                    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    success BOOLEAN NOT NULL,
                    packet_loss_pct DOUBLE PRECISION NULL,
                    min_latency_ms DOUBLE PRECISION NULL,
                    avg_latency_ms DOUBLE PRECISION NULL,
                    max_latency_ms DOUBLE PRECISION NULL,
                    jitter_ms DOUBLE PRECISION NULL,
                    probable_cause TEXT NULL,
                    policy_status TEXT NOT NULL,
                    raw_output TEXT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_results_target_group_checked
                ON results (target, target_group, checked_at DESC)
                """
            )
        conn.commit()


def infer_probable_cause(
    packet_loss_pct: Optional[float],
    avg_latency_ms: Optional[float],
    raw_output: str,
) -> str:
    text = raw_output.lower()

    if (
        "could not find host" in text
        or "name or service not known" in text
        or "temporary failure in name resolution" in text
    ):
        return "DNS resolution failure"

    if "destination host unreachable" in text:
        return "Destination host unreachable"

    if "general failure" in text:
        return "Local route or network stack problem"

    if packet_loss_pct is None:
        return "Could not parse ping result"

    if packet_loss_pct >= 100:
        return "Target unreachable or blocked"

    if packet_loss_pct >= 50:
        return "Severe packet loss"

    if packet_loss_pct > 0:
        return "Intermittent packet loss"

    if avg_latency_ms is not None and avg_latency_ms >= 200:
        return "High latency"

    return "OK"


def parse_ping_output(output: str) -> dict:
    text = output.strip()
    lower = text.lower()

    packet_loss_pct = None
    min_latency_ms = None
    avg_latency_ms = None
    max_latency_ms = None
    jitter_ms = None

    m = re.search(r"\((\d+)%\s+loss\)", text, re.IGNORECASE)
    if m:
        packet_loss_pct = float(m.group(1))

    if packet_loss_pct is None:
        m = re.search(r"([0-9]+(?:\.[0-9]+)?)%\s+packet loss", lower)
        if m:
            packet_loss_pct = float(m.group(1))

    m = re.search(
        r"minimum\s*=\s*(\d+)ms,\s*maximum\s*=\s*(\d+)ms,\s*average\s*=\s*(\d+)ms",
        lower,
    )
    if m:
        min_latency_ms = float(m.group(1))
        max_latency_ms = float(m.group(2))
        avg_latency_ms = float(m.group(3))

    if avg_latency_ms is None:
        m = re.search(r"=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms", lower)
        if m:
            min_latency_ms = float(m.group(1))
            avg_latency_ms = float(m.group(2))
            max_latency_ms = float(m.group(3))
            jitter_ms = float(m.group(4))

    if (
        jitter_ms is None
        and min_latency_ms is not None
        and avg_latency_ms is not None
        and max_latency_ms is not None
    ):
        jitter_ms = round(
            statistics.pstdev([min_latency_ms, avg_latency_ms, max_latency_ms]),
            2,
        )

    probable_cause = infer_probable_cause(packet_loss_pct, avg_latency_ms, text)
    success = packet_loss_pct is not None and packet_loss_pct < 100

    return {
        "success": success,
        "packet_loss_pct": packet_loss_pct,
        "min_latency_ms": min_latency_ms,
        "avg_latency_ms": avg_latency_ms,
        "max_latency_ms": max_latency_ms,
        "jitter_ms": jitter_ms,
        "probable_cause": probable_cause,
        "raw_output": text,
    }


async def run_ping(target: str, count: int, timeout_ms: int) -> dict:
    system = platform.system().lower()

    if system == "windows":
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), target]
    else:
        timeout_seconds = max(int(timeout_ms / 1000), 1)
        cmd = ["ping", "-c", str(count), "-W", str(timeout_seconds), target]

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    stdout, _ = await proc.communicate()
    output = stdout.decode(errors="replace")
    return parse_ping_output(output)


def get_local_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return None


def get_windows_ipconfig_text() -> str:
    try:
        result = subprocess.run(
            ["ipconfig", "/all"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return result.stdout
    except Exception:
        return ""


def get_unix_route_text() -> str:
    for cmd in (["ip", "route"], ["route", "-n"], ["netstat", "-rn"]):
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if result.stdout.strip():
                return result.stdout
        except Exception:
            continue
    return ""


def get_gateway() -> Optional[str]:
    system = platform.system().lower()

    if system == "windows":
        text = get_windows_ipconfig_text()
        m = re.search(r"Default Gateway[ .:]*([\d.]+)", text, re.IGNORECASE)
        return m.group(1) if m else None

    text = get_unix_route_text()
    m = re.search(r"default via ([0-9.]+)", text)
    if m:
        return m.group(1)
    m = re.search(r"0\.0\.0\.0\s+([0-9.]+)", text)
    return m.group(1) if m else None


def get_dns_servers() -> list[str]:
    servers: list[str] = []
    system = platform.system().lower()

    if system == "windows":
        text = get_windows_ipconfig_text()
        capture_continuation = False
        for line in text.splitlines():
            if "DNS Servers" in line:
                m = re.search(r"DNS Servers[ .:]*([\d.]+)", line, re.IGNORECASE)
                if m:
                    servers.append(m.group(1))
                capture_continuation = True
                continue
            if capture_continuation:
                stripped = line.strip()
                if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", stripped):
                    servers.append(stripped)
                elif stripped:
                    capture_continuation = False
    else:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2:
                            servers.append(parts[1])
        except Exception:
            pass

    unique = []
    seen = set()
    for s in servers:
        if s not in seen:
            seen.add(s)
            unique.append(s)
    return unique


def derive_discovery_networks() -> list[ipaddress.IPv4Network]:
    networks: list[ipaddress.IPv4Network] = []

    for item in DISCOVERY_NETWORKS:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except Exception:
            pass

    if networks:
        return networks

    local_ip = get_local_ip()
    if not local_ip:
        return []

    try:
        return [ipaddress.ip_network(f"{local_ip}/24", strict=False)]
    except Exception:
        return []


async def quick_ping_once(target: str) -> bool:
    try:
        result = await run_ping(target, count=1, timeout_ms=DISCOVERY_PING_TIMEOUT_MS)
        return bool(result["success"])
    except Exception:
        return False


async def discover_local_hosts() -> list[str]:
    if not AUTO_DISCOVER_LOCAL:
        return []

    networks = derive_discovery_networks()
    candidates: list[str] = []

    for network in networks:
        hosts = [str(ip) for ip in network.hosts()]
        candidates.extend(hosts[:DISCOVERY_LIMIT])

    candidates = list(dict.fromkeys(candidates))

    semaphore = asyncio.Semaphore(DISCOVERY_CONCURRENCY)
    live_hosts: list[str] = []

    async def worker(ip: str) -> None:
        async with semaphore:
            if await quick_ping_once(ip):
                live_hosts.append(ip)

    await asyncio.gather(*(worker(ip) for ip in candidates))
    live_hosts.sort(key=lambda x: tuple(int(part) for part in x.split(".")))
    return live_hosts


def evaluate_policy(expected_state: str, success: bool) -> str:
    if expected_state == "reachable":
        return "OK" if success else "NOT OK"
    if expected_state == "blocked":
        return "OK - blocked as expected" if not success else "NOT OK - should be blocked"
    return "UNKNOWN"


def save_result(
    target: str,
    target_group: str,
    expected_state: str,
    result: dict,
    policy_status: str,
) -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO results (
                    target, target_group, expected_state, checked_at, success,
                    packet_loss_pct, min_latency_ms, avg_latency_ms, max_latency_ms,
                    jitter_ms, probable_cause, policy_status, raw_output
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    target,
                    target_group,
                    expected_state,
                    utc_now_iso(),
                    bool(result["success"]),
                    result["packet_loss_pct"],
                    result["min_latency_ms"],
                    result["avg_latency_ms"],
                    result["max_latency_ms"],
                    result["jitter_ms"],
                    result["probable_cause"],
                    policy_status,
                    result["raw_output"],
                ),
            )
        conn.commit()


def get_previous_latest_result(target: str, target_group: str) -> Optional[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT policy_status, packet_loss_pct, checked_at
                FROM results
                WHERE target = %s AND target_group = %s
                ORDER BY id DESC
                LIMIT 1
                """,
                (target, target_group),
            )
            row = cur.fetchone()
            if not row:
                return None
            return {
                "policy_status": row[0],
                "packet_loss_pct": row[1],
                "checked_at": row[2],
            }


def send_slack_message(text: str) -> None:
    if not SLACK_WEBHOOK_URL:
        return

    payload = ('{"text": %s}' % repr(text).replace("'", '"')).encode("utf-8")
    req = urllib.request.Request(
        SLACK_WEBHOOK_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            pass
    except Exception as exc:
        print(f"[notify] slack error: {exc}")


def maybe_notify(
    target: str,
    target_group: str,
    expected_state: str,
    result: dict,
    policy_status: str,
    previous: Optional[dict],
) -> None:
    messages: list[str] = []

    if NOTIFY_ON_POLICY_CHANGE:
        previous_policy = previous["policy_status"] if previous else None
        if previous_policy is not None and previous_policy != policy_status:
            messages.append(
                f"{APP_NAME}: policy change for {target_group} {target} | "
                f"expected={expected_state} | old={previous_policy} | new={policy_status} | "
                f"loss={result['packet_loss_pct']} | avg={result['avg_latency_ms']}"
            )

    if NOTIFY_ON_PACKET_LOSS:
        loss = result["packet_loss_pct"]
        previous_loss = previous["packet_loss_pct"] if previous else None
        if loss is not None and loss >= PACKET_LOSS_ALERT_THRESHOLD:
            if previous_loss is None or previous_loss < PACKET_LOSS_ALERT_THRESHOLD:
                messages.append(
                    f"{APP_NAME}: packet loss alert for {target_group} {target} | "
                    f"loss={loss}% | avg={result['avg_latency_ms']} | cause={result['probable_cause']}"
                )

    for msg in messages:
        print(f"[notify] {msg}")
        send_slack_message(msg)


async def build_targets() -> list[dict]:
    targets: list[dict] = []
    seen = set()

    local_ip = get_local_ip()
    gateway = get_gateway()
    dns_servers = get_dns_servers()
    local_hosts = await discover_local_hosts()

    def add_target(value: Optional[str], group: str, expected_state: str) -> None:
        if not value:
            return
        key = (value, group, expected_state)
        if key in seen:
            return
        seen.add(key)
        targets.append(
            {
                "target": value,
                "target_group": group,
                "expected_state": expected_state,
            }
        )

    add_target(local_ip, "local_self", "reachable")
    add_target(gateway, "local_gateway", "reachable")

    for item in dns_servers:
        add_target(item, "local_dns", "reachable")

    for item in local_hosts:
        add_target(item, "local_discovered", "reachable")

    for item in EXTERNAL_TARGETS:
        add_target(item, "external", "reachable")

    for item in BLOCKED_TARGETS:
        add_target(item, "blocked_by_policy", "blocked")

    return targets


def group_label(group_name: str) -> str:
    mapping = {
        "local_self": "Local self",
        "local_gateway": "Local gateway",
        "local_dns": "Local DNS",
        "local_discovered": "Local discovered host",
        "external": "External internet",
        "blocked_by_policy": "Blocked by policy",
    }
    return mapping.get(group_name, group_name)


def badge_for_policy_status(policy_status: str) -> str:
    if policy_status.startswith("OK - blocked"):
        return '<span class="badge blue">Blocked as expected</span>'
    if policy_status == "OK":
        return '<span class="badge green">OK</span>'
    if policy_status.startswith("NOT OK - should be blocked"):
        return '<span class="badge red">Policy fail</span>'
    if policy_status == "NOT OK":
        return '<span class="badge red">Fail</span>'
    return '<span class="badge gray">Unknown</span>'


def get_latest_results() -> list[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.target, r.target_group, r.expected_state, r.checked_at,
                       r.success, r.packet_loss_pct, r.avg_latency_ms,
                       r.probable_cause, r.policy_status
                FROM results r
                INNER JOIN (
                    SELECT target, target_group, MAX(id) AS max_id
                    FROM results
                    GROUP BY target, target_group
                ) latest
                ON r.id = latest.max_id
                ORDER BY r.target_group ASC, r.target ASC
                """
            )
            rows = cur.fetchall()

    results = []
    for row in rows:
        results.append(
            {
                "target": row[0],
                "target_group": row[1],
                "expected_state": row[2],
                "checked_at": row[3],
                "success": row[4],
                "packet_loss_pct": row[5],
                "avg_latency_ms": row[6],
                "probable_cause": row[7],
                "policy_status": row[8],
            }
        )
    return results


def get_history(target: str, target_group: str, limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT checked_at, success, packet_loss_pct, avg_latency_ms,
                       probable_cause, policy_status, raw_output
                FROM results
                WHERE target = %s AND target_group = %s
                ORDER BY id DESC
                LIMIT %s
                """,
                (target, target_group, limit),
            )
            rows = cur.fetchall()

    results = []
    for row in rows:
        results.append(
            {
                "checked_at": row[0],
                "success": row[1],
                "packet_loss_pct": row[2],
                "avg_latency_ms": row[3],
                "probable_cause": row[4],
                "policy_status": row[5],
                "raw_output": row[6],
            }
        )
    return results


def get_last_run_time() -> Optional[str]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT MAX(checked_at) FROM results")
            row = cur.fetchone()
            return str(row[0]) if row and row[0] else None


monitor_task: Optional[asyncio.Task] = None


async def monitoring_cycle() -> None:
    targets = await build_targets()

    for item in targets:
        target = item["target"]
        target_group = item["target_group"]
        expected_state = item["expected_state"]

        previous = get_previous_latest_result(target, target_group)

        try:
            result = await run_ping(target, count=PING_COUNT, timeout_ms=PING_TIMEOUT_MS)
        except Exception as exc:
            result = {
                "success": False,
                "packet_loss_pct": None,
                "min_latency_ms": None,
                "avg_latency_ms": None,
                "max_latency_ms": None,
                "jitter_ms": None,
                "probable_cause": f"Monitor error: {exc}",
                "raw_output": str(exc),
            }

        policy_status = evaluate_policy(expected_state, bool(result["success"]))
        save_result(target, target_group, expected_state, result, policy_status)
        maybe_notify(target, target_group, expected_state, result, policy_status, previous)

        print(
            f"[{utc_now_iso()}] {target_group} {target} "
            f"success={result['success']} loss={result['packet_loss_pct']} "
            f"policy={policy_status}"
        )


async def monitor_loop() -> None:
    while True:
        await monitoring_cycle()
        await asyncio.sleep(INTERVAL_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global monitor_task
    wait_for_db()
    init_db()
    monitor_task = asyncio.create_task(monitor_loop())
    yield
    if monitor_task:
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="Auto Network Monitor",
    version="2.0.0",
    lifespan=lifespan,
)


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)


@app.get("/health", response_class=PlainTextResponse)
def health() -> str:
    return "ok"


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    rows = get_latest_results()
    last_checked = get_last_run_time() or "No checks yet"
    local_ip = get_local_ip() or "Unknown"
    gateway = get_gateway() or "Unknown"
    dns_servers = ", ".join(get_dns_servers()) or "None"
    networks = ", ".join(str(n) for n in derive_discovery_networks()) or "None"

    table_rows = ""
    for row in rows:
        target = html.escape(str(row["target"]))
        target_group = html.escape(group_label(str(row["target_group"])))
        expected_state = html.escape(str(row["expected_state"]))
        checked_at = html.escape(str(row["checked_at"]))
        packet_loss = "null" if row["packet_loss_pct"] is None else f"{row['packet_loss_pct']}%"
        avg_latency = "null" if row["avg_latency_ms"] is None else f"{row['avg_latency_ms']} ms"
        probable_cause = html.escape(str(row["probable_cause"] or ""))
        policy_status = html.escape(str(row["policy_status"] or ""))
        status_badge = badge_for_policy_status(str(row["policy_status"] or ""))
        history_url = f"/history/{target}?group={row['target_group']}"

        table_rows += f"""
        <tr>
            <td>{status_badge}</td>
            <td>{target}</td>
            <td>{target_group}</td>
            <td>{expected_state}</td>
            <td>{packet_loss}</td>
            <td>{avg_latency}</td>
            <td>{probable_cause}</td>
            <td>{policy_status}</td>
            <td>{checked_at}</td>
            <td><a href="{history_url}">History</a></td>
        </tr>
        """

    if not table_rows:
        table_rows = '<tr><td colspan="10">No results yet. Wait for the first cycle.</td></tr>'

    return f"""
    <html>
    <head>
        <title>Auto Network Monitor</title>
        <meta http-equiv="refresh" content="30">
        <style>
            body {{
                font-family: Arial, sans-serif;
                max-width: 1400px;
                margin: 40px auto;
                padding: 0 20px;
                background: #f5f7fb;
                color: #111;
            }}
            .card {{
                background: white;
                padding: 24px;
                border-radius: 12px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.08);
                margin-bottom: 20px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
            }}
            th, td {{
                text-align: left;
                padding: 12px;
                border-bottom: 1px solid #e5e7eb;
                vertical-align: top;
                font-size: 14px;
            }}
            th {{ background: #f9fafb; }}
            .badge {{
                display: inline-block;
                padding: 4px 10px;
                border-radius: 999px;
                font-size: 12px;
                font-weight: bold;
                white-space: nowrap;
            }}
            .green {{ background: #dcfce7; color: #166534; }}
            .red {{ background: #fee2e2; color: #991b1b; }}
            .blue {{ background: #dbeafe; color: #1d4ed8; }}
            .gray {{ background: #e5e7eb; color: #374151; }}
            a {{ color: #0b57d0; text-decoration: none; }}
            code {{
                background: #eef2ff;
                padding: 2px 6px;
                border-radius: 6px;
            }}
        </style>
    </head>
    <body>
        <div class="card">
            <h1>Auto Network Monitor</h1>
            <p><strong>Local IP:</strong> {html.escape(local_ip)}</p>
            <p><strong>Detected discovery networks:</strong> {html.escape(networks)}</p>
            <p><strong>Gateway:</strong> {html.escape(gateway)}</p>
            <p><strong>DNS:</strong> {html.escape(dns_servers)}</p>
            <p><strong>Ping count:</strong> {PING_COUNT}</p>
            <p><strong>Interval:</strong> {INTERVAL_SECONDS} seconds</p>
            <p><strong>Last completed save:</strong> {html.escape(last_checked)}</p>
            <p><strong>External targets:</strong> <code>{html.escape(",".join(EXTERNAL_TARGETS))}</code></p>
            <p><strong>Blocked targets:</strong> <code>{html.escape(",".join(BLOCKED_TARGETS))}</code></p>
        </div>

        <div class="card">
            <h2>Latest Results</h2>
            <table>
                <thead>
                    <tr>
                        <th>Status</th>
                        <th>Target</th>
                        <th>Group</th>
                        <th>Expected</th>
                        <th>Packet Loss</th>
                        <th>Average Latency</th>
                        <th>Probable Cause</th>
                        <th>Policy Status</th>
                        <th>Checked At (UTC)</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>
                    {table_rows}
                </tbody>
            </table>
        </div>
    </body>
    </html>
    """


@app.get("/history/{target:path}", response_class=HTMLResponse)
def history_page(target: str, group: str) -> str:
    rows = get_history(target, group, limit=100)
    safe_target = html.escape(target)
    safe_group = html.escape(group_label(group))

    history_rows = ""
    latest_raw = ""
    for i, row in enumerate(rows):
        checked_at = html.escape(str(row["checked_at"]))
        success = "Yes" if row["success"] else "No"
        packet_loss = "null" if row["packet_loss_pct"] is None else f"{row['packet_loss_pct']}%"
        avg_latency = "null" if row["avg_latency_ms"] is None else f"{row['avg_latency_ms']} ms"
        probable_cause = html.escape(str(row["probable_cause"] or ""))
        policy_status = html.escape(str(row["policy_status"] or ""))

        if i == 0:
            latest_raw = html.escape(str(row["raw_output"] or ""))

        history_rows += f"""
        <tr>
            <td>{checked_at}</td>
            <td>{success}</td>
            <td>{packet_loss}</td>
            <td>{avg_latency}</td>
            <td>{probable_cause}</td>
            <td>{policy_status}</td>
        </tr>
        """

    if not history_rows:
        history_rows = '<tr><td colspan="6">No history found.</td></tr>'

    return f"""
    <html>
    <head>
        <title>History - {safe_target}</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                max-width: 1200px;
                margin: 40px auto;
                padding: 0 20px;
                background: #f5f7fb;
            }}
            .card {{
                background: white;
                padding: 24px;
                border-radius: 12px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.08);
                margin-bottom: 20px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
            }}
            th, td {{
                text-align: left;
                padding: 12px;
                border-bottom: 1px solid #e5e7eb;
            }}
            pre {{
                white-space: pre-wrap;
                background: #f9fafb;
                padding: 14px;
                border-radius: 8px;
                overflow-x: auto;
            }}
            a {{ color: #0b57d0; text-decoration: none; }}
        </style>
    </head>
    <body>
        <div class="card">
            <h1>History for {safe_target}</h1>
            <p><strong>Group:</strong> {safe_group}</p>
            <p><a href="/">Back to dashboard</a></p>
        </div>

        <div class="card">
            <h2>Saved Checks</h2>
            <table>
                <thead>
                    <tr>
                        <th>Checked At (UTC)</th>
                        <th>Success</th>
                        <th>Packet Loss</th>
                        <th>Average Latency</th>
                        <th>Probable Cause</th>
                        <th>Policy Status</th>
                    </tr>
                </thead>
                <tbody>
                    {history_rows}
                </tbody>
            </table>
        </div>

        <div class="card">
            <h2>Latest Raw Ping Output</h2>
            <pre>{latest_raw}</pre>
        </div>
    </body>
    </html>
    """


if __name__ == "__main__":
    import uvicorn

    wait_for_db()
    init_db()
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=False)