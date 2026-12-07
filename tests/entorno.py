"""
Prepara el entorno de pruebas UNA sola vez por proceso (los mÃ³dulos de prueba lo importan antes que `app`).
Todo es efÃ­mero: llaves aleatorias y una base SQLite temporal. JamÃ¡s se usa DATABASE_URL de un .env real.
"""
import os
import secrets
import tempfile

from cryptography.fernet import Fernet

_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp.close()
RUTA_BD = _tmp.name
URL_BD = "sqlite:///" + RUTA_BD.replace("\\", "/")

os.environ.update(
    {
        "FLASK_SECRET_KEY": secrets.token_hex(32),
        "JWT_SECRET_KEY": secrets.token_hex(32),
        "DATA_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "PORTAL_DB_PATH": RUTA_BD,
        "DATABASE_URL": URL_BD,  # fuerza SQLite aunque exista un .env apuntando a Neon
        "DATABASE_ADMIN_URL": URL_BD,
        "FLASK_DEBUG": "0",
        "COOKIE_SECURE": "0",
        "TRUST_PROXY": "0",
        "RATELIMIT_ENABLED": "1",
        "APP_ENV": "test",
    }
)
