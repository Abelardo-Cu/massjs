#!/usr/bin/env python3
"""M19 · motor de diff: estado por dominio entre pasadas.

Guarda por dominio lo necesario para no repetir trabajo cuando el sitio no ha
cambiado:

  domain_state(domain, manifest_hash, ruleset_version, analysis_version,
               last_scan, last_change, home_etag, home_lm, home_sig, base_url)
  domain_blob(domain, sha, url, first_seen, last_seen)

`manifest_hash = sha256(sorted(shas de blobs first-party) + base_url)`: los
blobs first-party son las paginas HTML y los JS servidos por el propio dominio
(o subdominio); el sha incluye el contenido, asi que cualquier cambio real en
esos recursos cambia el hash. Los validadores HTTP (`ETag`, `Last-Modified`) y
la firma estructural de portada (`home_sig`) permiten comprobar sin descargar
todo si merece la pena pasar a la pasada completa.

`domain_blob` guarda los shas de la ultima pasada: al cambiar el manifest solo
se escanean los blobs nuevos (el delta).
"""
from __future__ import annotations

import sqlite3
import threading
import time

DDL = """
CREATE TABLE IF NOT EXISTS domain_state(
  domain TEXT PRIMARY KEY,
  manifest_hash TEXT NOT NULL,
  ruleset_version TEXT,
  analysis_version TEXT,
  last_scan INTEGER,
  last_change INTEGER,
  home_etag TEXT,
  home_lm TEXT,
  home_sig TEXT,
  base_url TEXT,
  home_sha TEXT
);
CREATE TABLE IF NOT EXISTS domain_blob(
  domain TEXT NOT NULL,
  sha TEXT NOT NULL,
  url TEXT,
  first_seen INTEGER,
  last_seen INTEGER,
  PRIMARY KEY(domain, sha)
);
CREATE TABLE IF NOT EXISTS domain_link(
  domain TEXT NOT NULL,
  url TEXT NOT NULL,
  first_seen INTEGER,
  last_seen INTEGER,
  PRIMARY KEY(domain, url)
);
"""
COLS = ("domain", "manifest_hash", "ruleset_version", "analysis_version",
        "last_scan", "last_change", "home_etag", "home_lm", "home_sig",
        "base_url", "home_sha")


class Estado:
    """Estado SQLite con conexion por hilo (massjs lo usa desde un pool)."""

    def __init__(self, path):
        self.path = str(path)
        self._loc = threading.local()
        c = self._c()
        c.executescript(DDL)
        try:
            cols = {r[1] for r in c.execute("PRAGMA table_info(domain_state)")}
            if "home_sha" not in cols:
                c.execute("ALTER TABLE domain_state ADD COLUMN home_sha TEXT")
        except sqlite3.OperationalError:
            pass
        try:
            c.execute("PRAGMA journal_mode=WAL")
        except Exception:
            pass
        c.commit()

    def _c(self) -> sqlite3.Connection:
        c = getattr(self._loc, "c", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30)
            c.execute("PRAGMA busy_timeout=30000")
            self._loc.c = c
        return c

    def carga(self, domain: str):
        c = self._c()
        try:
            row = c.execute(
                "select domain, manifest_hash, ruleset_version, analysis_version,"
                " last_scan, last_change, home_etag, home_lm, home_sig, base_url,"
                " home_sha"
                " from domain_state where domain=?", (domain,)).fetchone()
        except sqlite3.OperationalError:
            c.executescript(DDL)
            c.commit()
            row = None
        return dict(zip(COLS, row)) if row else None

    def shas(self, domain: str) -> set[str]:
        c = self._c()
        try:
            return {r[0] for r in c.execute(
                "select sha from domain_blob where domain=?", (domain,))}
        except sqlite3.OperationalError:
            return set()

    def guarda(self, domain: str, manifest_hash: str, ruleset_version: str,
               analysis_version: str, base_url: str, shas, home_etag=None,
               home_lm=None, home_sig=None, ts: int | None = None,
               home_sha=None) -> bool:
        """Guarda estado y blobs de la pasada. Devuelve True si cambio.

        `shas`: iterable de (sha, url) o de sha (url se guarda vacia).
        """
        ts = int(time.time() if ts is None else ts)
        pares = []
        for it in shas:
            if isinstance(it, str):
                pares.append((it, ""))
            else:
                pares.append((it[0], (it[1] or "")[:2000]))
        c = self._c()
        try:
            old = c.execute(
                "select manifest_hash, last_change from domain_state where domain=?",
                (domain,)).fetchone()
            cambio = old is None or old[0] != manifest_hash
            last_change = ts if cambio else (old[1] or ts)
            c.execute(
                "insert into domain_state(domain, manifest_hash, ruleset_version,"
                " analysis_version, last_scan, last_change, home_etag, home_lm,"
                " home_sig, base_url, home_sha) values(?,?,?,?,?,?,?,?,?,?,?)"
                " on conflict(domain) do update set manifest_hash=excluded.manifest_hash,"
                " ruleset_version=excluded.ruleset_version,"
                " analysis_version=excluded.analysis_version,"
                " last_scan=excluded.last_scan, last_change=excluded.last_change,"
                " home_etag=coalesce(excluded.home_etag, domain_state.home_etag),"
                " home_lm=coalesce(excluded.home_lm, domain_state.home_lm),"
                " home_sig=coalesce(excluded.home_sig, domain_state.home_sig),"
                " base_url=coalesce(excluded.base_url, domain_state.base_url),"
                " home_sha=coalesce(excluded.home_sha, domain_state.home_sha)",
                (domain, manifest_hash, ruleset_version, analysis_version, ts,
                 last_change, home_etag, home_lm, home_sig, base_url, home_sha))
            c.execute("delete from domain_blob where domain=?", (domain,))
            c.executemany(
                "insert or replace into domain_blob(domain, sha, url, first_seen,"
                " last_seen) values(?,?,?,?,?)",
                [(domain, sha, url, ts, ts) for sha, url in pares])
            c.commit()
            return cambio
        except sqlite3.OperationalError:
            try:
                c.rollback()
            except Exception:
                pass
            raise

    def toca(self, domain: str, ts: int | None = None, home_etag=None,
             home_lm=None, home_sig=None, home_sha=None) -> None:
        """Pasada sin cambios: actualiza last_scan y validadores."""
        ts = int(time.time() if ts is None else ts)
        c = self._c()
        c.execute(
            "update domain_state set last_scan=?,"
            " home_etag=coalesce(?, home_etag), home_lm=coalesce(?, home_lm),"
            " home_sig=coalesce(?, home_sig), home_sha=coalesce(?, home_sha)"
            " where domain=?",
            (ts, home_etag, home_lm, home_sig, home_sha, domain))
        c.commit()

    def borra(self, domain: str) -> None:
        c = self._c()
        c.execute("delete from domain_state where domain=?", (domain,))
        c.execute("delete from domain_blob where domain=?", (domain,))
        try:
            c.execute("delete from domain_link where domain=?", (domain,))
        except sqlite3.OperationalError:
            pass
        c.commit()

    def links(self, domain: str) -> set[str]:
        """Enlaces ya vistos (portadas anteriores y secciones visitadas)."""
        c = self._c()
        try:
            return {r[0] for r in c.execute(
                "select url from domain_link where domain=?", (domain,))}
        except sqlite3.OperationalError:
            return set()

    def guarda_links(self, domain: str, urls, ts: int | None = None) -> None:
        """Registra enlaces vistos (union con los ya guardados)."""
        ts = int(time.time() if ts is None else ts)
        c = self._c()
        try:
            c.executemany(
                "insert into domain_link(domain, url, first_seen, last_seen)"
                " values(?,?,?,?) on conflict(domain, url) do update set"
                " last_seen=excluded.last_seen",
                [(domain, u[:2000], ts, ts) for u in urls if u])
            c.commit()
        except sqlite3.OperationalError:
            try:
                c.rollback()
            except Exception:
                pass
            raise
