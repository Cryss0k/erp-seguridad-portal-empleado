"""
Capa de datos portable - Portal del Empleado.

- ProducciÃ³n (Render): PostgreSQL en Neon, con TLS obligatorio (sslmode=require).
- Pruebas y CI: SQLite temporal, sin tocar jamÃ¡s la base de producciÃ³n.

Se usan dos URL distintas (principio de mÃ­nimo privilegio):
  DATABASE_URL        -> la usa la aplicaciÃ³n (rol con SELECT/INSERT/UPDATE solamente)
  DATABASE_ADMIN_URL  -> la usa init_db.py para crear tablas (rol propietario)
Si no hay DATABASE_URL se usa SQLite local (PORTAL_DB_PATH).
"""
import os
from functools import lru_cache

from sqlalchemy import create_engine, event


def normalizar_url(url: str) -> str:
    """Acepta postgres:// y postgresql:// y fuerza el driver psycopg 3."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def url_bd(admin: bool = False) -> str:
    url = os.environ.get("DATABASE_ADMIN_URL") if admin else None
    url = url or os.environ.get("DATABASE_URL")
    if not url:
        url = "sqlite:///" + os.environ.get("PORTAL_DB_PATH", "portal_empleado.db")
    return normalizar_url(url)


def es_sqlite(url: str) -> bool:
    return url.startswith("sqlite")


@lru_cache(maxsize=2)
def get_engine(admin: bool = False):
    url = url_bd(admin)
    opciones = {"pool_pre_ping": True}  # Neon suspende conexiones inactivas
    if not es_sqlite(url):
        opciones.update(pool_size=5, max_overflow=0, pool_recycle=300)
        if "sslmode=" not in url:
            opciones["connect_args"] = {"sslmode": "require"}  # canal cifrado hacia la BD
    engine = create_engine(url, **opciones)
    if es_sqlite(url):

        @event.listens_for(engine, "connect")
        def _activar_claves_foraneas(conexion, _registro):
            cursor = conexion.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def get_db():
    """ConexiÃ³n transaccional: confirma al salir del bloque `with`, revierte ante errores."""
    return get_engine().begin()
