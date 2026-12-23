import csv
import ipaddress
import json
import os
import sqlite3
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from queue import Queue
from typing import Optional

import geoip2.database
import psutil
import requests
import typer
from rich.console import Console
from rich.live import Live
from rich.table import Table

app = typer.Typer(
    help="NetTracer - Moniteur de sockets temps réel avec GeoIP & Threat Intel."
)

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    # Sortie redirigée : Windows utilise cp1252 par défaut, qui ne sait pas
    # encoder les emojis ni les bordures du tableau.
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8", errors="replace")

console = Console()

# --- CONFIGURATION & CACHE ---
GEOIP_DB_NAME = "GeoLite2-City.mmdb"
CACHE_DB_NAME = "nettracer_cache.db"


def get_data_dir() -> Path:
    """Dossier des données : %LOCALAPPDATA%\\NetTracer sous Windows, sinon le dossier courant.

    Un terminal administrateur Windows s'ouvre dans System32 : il ne faut pas
    y écrire le cache.
    """
    if not IS_WINDOWS:
        return Path(".")
    base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    return Path(base) / "NetTracer"


def find_geoip_db() -> Optional[Path]:
    """Cherche la base GeoIP : dossier courant, à côté de l'exécutable, puis données."""
    candidates = [Path(".")]
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).parent)
    candidates.append(get_data_dir())
    for folder in candidates:
        if (folder / GEOIP_DB_NAME).is_file():
            return folder / GEOIP_DB_NAME
    return None


DB_CACHE_PATH = get_data_dir() / CACHE_DB_NAME
CACHE_TTL_HOURS = 24
RETRY_DELAY_SECONDS = 300

NO_KEY = "No Key"
API_ERROR = "API Error"

ip_queue = Queue()
pending_ips = set()
# IP dont la vérification a échoué -> heure à partir de laquelle réessayer
failed_ips: dict[str, float] = {}

geoip_reader = None
_geoip_path = find_geoip_db()
if _geoip_path:
    try:
        geoip_reader = geoip2.database.Reader(_geoip_path)
    except Exception:
        pass


def init_sqlite_cache():
    DB_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_CACHE_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS ip_reputation (
            ip TEXT PRIMARY KEY, score INTEGER, usage_type TEXT, updated_at INTEGER
        )
    """
    )
    conn.commit()
    conn.close()


def get_cached_reputation(ip: str):
    conn = sqlite3.connect(DB_CACHE_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT score, usage_type, updated_at FROM ip_reputation WHERE ip = ?",
        (ip,),
    )
    row = cursor.fetchone()
    conn.close()
    # Les anciennes versions enregistraient les échecs avec un score de 0.
    if row and row[1] in (NO_KEY, API_ERROR):
        return None, None
    if row and (time.time() - row[2] < CACHE_TTL_HOURS * 3600):
        return row[0], row[1]
    return None, None


def save_cached_reputation(ip: str, score: int, usage_type: str):
    conn = sqlite3.connect(DB_CACHE_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT OR REPLACE INTO ip_reputation VALUES (?, ?, ?, ?)",
        (ip, score, usage_type, int(time.time())),
    )
    conn.commit()
    conn.close()


def fetch_abuseipdb_score(ip: str, api_key: str) -> tuple[Optional[int], str]:
    """Retourne (score, type d'usage), avec un score None si l'IP n'a pas pu être vérifiée."""
    if not api_key:
        return None, NO_KEY
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": api_key}
    try:
        res = requests.get(
            url,
            headers=headers,
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            timeout=3,
        )
        if res.status_code == 200:
            data = res.json().get("data", {})
            return data.get("abuseConfidenceScore"), data.get(
                "usageType", "Unknown"
            )
    except Exception:
        pass
    return None, API_ERROR


def reputation_worker(api_key: str):
    while True:
        ip = ip_queue.get()
        if ip is None:
            break
        score, usage = get_cached_reputation(ip)
        if score is None:
            score, usage = fetch_abuseipdb_score(ip, api_key)
            if score is None:
                failed_ips[ip] = time.time() + RETRY_DELAY_SECONDS
            else:
                save_cached_reputation(ip, score, usage)
                failed_ips.pop(ip, None)
        pending_ips.discard(ip)
        ip_queue.task_done()


# --- HELPERS ---
def is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return True


def get_country_flag(code: str) -> str:
    if not code or len(code) != 2:
        return "🌐"
    if IS_WINDOWS:
        # Les polices Windows n'ont pas de glyphes de drapeaux.
        return code.upper()
    return chr(ord(code[0].upper()) + 127397) + chr(ord(code[1].upper()) + 127397)


def get_geoip_info(ip_str: str) -> str:
    if not geoip_reader:
        return "N/A"
    try:
        res = geoip_reader.city(ip_str)
        return f"{get_country_flag(res.country.iso_code or '')} {res.country.name or 'Inconnu'}"
    except Exception:
        return "🌐 Inconnu"


def format_reputation(score: Optional[int], failed: bool = False) -> str:
    if score is None and failed:
        return "[dim]Non vérifié[/dim]"
    if score is None:
        return "[dim]Analyse...[/dim]"
    if score == 0:
        return "[bold green]0% (Clean)[/bold green]"
    if score < 20:
        return f"[green]{score}% (Faible)[/green]"
    if score < 50:
        return f"[bold yellow]{score}% (Suspect)[/bold yellow]"
    return f"[bold red]{score}% (DANGEREUX)[/bold red]"


def get_active_connections(
    proc_filter: Optional[str], port_filter: Optional[int], min_score: int
):
    results = []
    try:
        connections = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        rights = "administrateur" if IS_WINDOWS else "root/sudo"
        console.print(
            f"[bold red]Erreur: Droits {rights} requis pour lister les PIDs.[/bold red]"
        )
        raise typer.Exit(1)

    for conn in connections:
        if not conn.raddr or is_private_ip(conn.raddr.ip):
            continue

        r_host, r_port = conn.raddr.ip, conn.raddr.port

        # Filtre par port
        if port_filter and r_port != port_filter:
            continue

        # Récupération processus
        proc_name = "Inconnu"
        if conn.pid:
            try:
                proc_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        # Filtre par nom de processus
        if proc_filter and proc_filter.lower() not in proc_name.lower():
            continue

        score, _ = get_cached_reputation(r_host)
        if (
            score is None
            and r_host not in pending_ips
            and time.time() >= failed_ips.get(r_host, 0)
        ):
            pending_ips.add(r_host)
            ip_queue.put(r_host)

        # Filtre par score minimal d'abus
        if min_score > 0 and (score is None or score < min_score):
            continue

        results.append(
            {
                "pid": conn.pid or "N/A",
                "process": proc_name,
                "r_host": r_host,
                "r_port": r_port,
                "geo": get_geoip_info(r_host),
                "score": score,
                "status": conn.status,
            }
        )

    return results


CSV_FIELDS = ["pid", "process", "r_host", "r_port", "geo", "score", "status"]


def append_csv(path: str, conns: list[dict]):
    file_exists = os.path.exists(path)
    # Excel sous Windows a besoin du BOM pour reconnaître l'UTF-8
    # (Python ne l'écrit qu'en début de fichier, même en mode ajout).
    encoding = "utf-8-sig" if IS_WINDOWS else "utf-8"
    with open(path, "a", newline="", encoding=encoding) as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(["timestamp", *CSV_FIELDS])
        now = datetime.now().isoformat()
        for c in conns:
            writer.writerow([now, *(c[field] for field in CSV_FIELDS)])


# --- COMMANDES CLI ---
@app.command()
def monitor(
    process: Optional[str] = typer.Option(
        None, "--proc", "-p", help="Filtrer par nom de processus (ex: curl)"
    ),
    port: Optional[int] = typer.Option(
        None, "--port", help="Filtrer par port distant (ex: 443)"
    ),
    min_score: int = typer.Option(
        0, "--min-score", "-s", help="Afficher seulement si score >= valeur"
    ),
    export_csv: Optional[str] = typer.Option(
        None, "--csv", help="Fichier de sortie CSV pour enregistrer les sessions"
    ),
    api_key: Optional[str] = typer.Option(
        None,
        "--api-key",
        envvar="ABUSEIPDB_API_KEY",
        help="Clé API AbuseIPDB (ou via env ABUSEIPDB_API_KEY)",
    ),
):
    """Lance le moniteur de connexions réseau TUI en temps réel."""
    init_sqlite_cache()

    worker = threading.Thread(
        target=reputation_worker, args=(api_key or "",), daemon=True
    )
    worker.start()

    def generate_table():
        table = Table(
            title="NetTracer v1.0 - Network Socket & Threat Intel Monitor",
            expand=True,
        )
        table.add_column("PID", style="cyan", justify="right")
        table.add_column("Processus", style="bold green")
        table.add_column("IP Distante", style="bold yellow")
        table.add_column("Port D.", style="bold yellow", justify="right")
        table.add_column("Géolocalisation", style="bold white")
        table.add_column("Score Abus", style="bold")
        table.add_column("Statut", style="magenta")

        conns = get_active_connections(process, port, min_score)
        for c in conns:
            table.add_row(
                str(c["pid"]),
                c["process"],
                c["r_host"],
                str(c["r_port"]),
                c["geo"],
                format_reputation(c["score"], c["r_host"] in failed_ips),
                c["status"],
            )
        return table

    try:
        with Live(generate_table(), refresh_per_second=1, console=console) as live:
            while True:
                time.sleep(1)
                conns = get_active_connections(process, port, min_score)

                # Export CSV au fil de l'eau si demandé
                if export_csv and conns:
                    append_csv(export_csv, conns)

                live.update(generate_table())
    except KeyboardInterrupt:
        if geoip_reader:
            geoip_reader.close()
        console.print("\n[bold yellow]NetTracer arrêté.[/bold yellow]")


if __name__ == "__main__":
    app()
