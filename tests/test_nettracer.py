import csv
import sys
from pathlib import Path

import pytest

from nettracer import nettracer as nt

CONN = {
    "pid": 42,
    "process": "curl",
    "r_host": "1.1.1.1",
    "r_port": 443,
    "geo": "🌐 Inconnu",
    "score": None,
    "status": "ESTABLISHED",
}


@pytest.mark.parametrize("windows", [True, False])
def test_csv_roundtrip(tmp_path, monkeypatch, windows):
    monkeypatch.setattr(nt, "IS_WINDOWS", windows)
    path = tmp_path / "out.csv"
    nt.append_csv(str(path), [CONN])
    nt.append_csv(str(path), [CONN])

    bom = "\ufeff".encode()
    assert path.read_bytes().count(bom) == (1 if windows else 0)
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2
    assert rows[1]["geo"] == "🌐 Inconnu"
    assert rows[1]["r_port"] == "443"


def test_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(nt, "IS_WINDOWS", True)
    assert nt.get_data_dir() == tmp_path / "NetTracer"
    monkeypatch.setattr(nt, "IS_WINDOWS", False)
    assert nt.get_data_dir() == Path(".")


def test_geoip_db_lookup_order(tmp_path, monkeypatch):
    cwd, exe_dir, data = (tmp_path / n for n in ("cwd", "exe", "NetTracer"))
    for folder in (cwd, exe_dir, data):
        folder.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setattr(nt, "IS_WINDOWS", True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe_dir / "nettracer.exe"))

    assert nt.find_geoip_db() is None
    for folder in (data, exe_dir, cwd):
        (folder / nt.GEOIP_DB_NAME).touch()
        assert nt.find_geoip_db().resolve().parent == folder.resolve()


def test_country_label(monkeypatch):
    monkeypatch.setattr(nt, "IS_WINDOWS", True)
    assert nt.get_country_flag("fr") == "FR"
    monkeypatch.setattr(nt, "IS_WINDOWS", False)
    assert nt.get_country_flag("fr") == "🇫🇷"


def test_cache_created_in_missing_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(nt, "DB_CACHE_PATH", tmp_path / "a" / "cache.db")
    nt.init_sqlite_cache()
    nt.save_cached_reputation("1.1.1.1", 7, "ISP")
    assert nt.get_cached_reputation("1.1.1.1") == (7, "ISP")
