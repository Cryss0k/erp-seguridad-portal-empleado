"""VerificaciÃ³n de credenciales compartida por el login web y la API."""
import secrets

from sqlalchemy import text
from werkzeug.security import check_password_hash, generate_password_hash

import db
import seguridad as seg

# Hash de relleno: se verifica cuando el RUT no existe, para no revelar si la cuenta existe por tiempo de respuesta
HASH_RELLENO = generate_password_hash(secrets.token_urlsafe(16))


def verificar(rut: str, password: str):
    """Devuelve {'id', 'nombre'} si las credenciales son vÃ¡lidas; si no, None."""
    with db.get_db() as conn:
        fila = (
            conn.execute(
                text("SELECT id, nombre, password_hash FROM empleados WHERE rut_idx = :idx"),
                {"idx": seg.indice_rut(seg.normalizar_rut(rut))},
            )
            .mappings()
            .first()
        )
    hash_guardado = fila["password_hash"] if fila else HASH_RELLENO
    if check_password_hash(hash_guardado, password) and fila:
        return {"id": fila["id"], "nombre": fila["nombre"]}
    return None
