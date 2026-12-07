"""
API REST v1 - Portal del Empleado (consumo externo, p. ej. futura app mÃ³vil).

Controles (OWASP API Security Top 10 - 2023):
  API1 BOLA        : la identidad sale solo del token firmado; nunca de la URL ni del cuerpo.
  API2 Auth rota   : JWT HS256 de 15 min (iss/aud/exp obligatorios), error genÃ©rico y lÃ­mite de intentos.
  API3 BOPLA       : listados con montos enmascarados; el monto completo solo en el detalle propio.
  API4 Recursos    : lÃ­mite de tasa, tamaÃ±o mÃ¡ximo de peticiÃ³n y paginaciÃ³n acotada.
  API5 BFLA        : sin funciones administrativas; solo lectura del propio empleado.
  API8 Config      : cabeceras de seguridad, errores JSON genÃ©ricos, TLS terminado en el borde.
  API9 Inventario  : rutas versionadas (/api/v1) y Ãºnicas rutas publicadas.
"""
import functools
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import text

import autenticacion
import db
import seguridad as seg
from extensiones import limiter

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

EMISOR = "portal-empleado"
AUDIENCIA = "portal-empleado-api"
VIGENCIA_SEGUNDOS = 900
LIMITE_MAXIMO = 50


def error(codigo, mensaje, cabeceras=None):
    resp = jsonify({"error": {"codigo": codigo, "mensaje": mensaje}})
    resp.status_code = codigo
    for nombre, valor in (cabeceras or {}).items():
        resp.headers[nombre] = valor
    return resp


def emitir_token(empleado_id: int) -> str:
    ahora = datetime.now(timezone.utc)
    carga = {
        "sub": str(empleado_id),
        "iss": EMISOR,
        "aud": AUDIENCIA,
        "iat": ahora,
        "exp": ahora + timedelta(seconds=VIGENCIA_SEGUNDOS),
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(carga, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def requiere_token(vista):
    @functools.wraps(vista)
    def envoltura(*args, **kwargs):
        rechazo = {"WWW-Authenticate": "Bearer"}
        cabecera = request.headers.get("Authorization", "")
        esquema, _, credencial = cabecera.partition(" ")
        if esquema.lower() != "bearer" or not credencial or len(credencial) > 2048:
            return error(401, "AutenticaciÃ³n requerida", rechazo)
        try:
            carga = jwt.decode(
                credencial.strip(),
                current_app.config["JWT_SECRET_KEY"],
                algorithms=["HS256"],  # lista fija: bloquea alg=none y confusiÃ³n de algoritmos
                audience=AUDIENCIA,
                issuer=EMISOR,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
            )
            g.empleado_id = int(carga["sub"])
        except (jwt.PyJWTError, ValueError, TypeError):
            return error(401, "Token invÃ¡lido o expirado", rechazo)
        return vista(*args, **kwargs)

    return envoltura


@bp.post("/auth/token")
@limiter.limit("5 per minute")
def token():
    if not request.is_json:
        return error(415, "Se requiere Content-Type: application/json")
    datos = request.get_json(silent=True)
    if not isinstance(datos, dict):
        return error(400, "Cuerpo JSON invÃ¡lido")
    rut, clave = datos.get("rut"), datos.get("password")
    if (
        not isinstance(rut, str)
        or not isinstance(clave, str)
        or not seg.rut_valido(rut.strip())
        or not clave
        or len(clave) > 128
    ):
        return error(400, "Formato de RUT o contraseÃ±a invÃ¡lido")
    empleado = autenticacion.verificar(rut.strip(), clave)
    if not empleado:
        return error(401, "RUT o contraseÃ±a incorrectos", {"WWW-Authenticate": "Bearer"})
    return jsonify(
        {"access_token": emitir_token(empleado["id"]), "token_type": "Bearer", "expires_in": VIGENCIA_SEGUNDOS}
    )


@bp.get("/liquidaciones")
@requiere_token
def listar_liquidaciones():
    """Liquidaciones del empleado del token, con el monto enmascarado."""
    try:
        limite = int(request.args.get("limit", 24))
    except ValueError:
        return error(400, "El parÃ¡metro limit debe ser un entero")
    if not 1 <= limite <= LIMITE_MAXIMO:
        return error(400, f"El parÃ¡metro limit debe estar entre 1 y {LIMITE_MAXIMO}")
    with db.get_db() as conn:
        filas = (
            conn.execute(
                text(
                    "SELECT id, periodo, monto_enc FROM liquidaciones "
                    "WHERE empleado_id = :e ORDER BY periodo DESC LIMIT :n"
                ),
                {"e": g.empleado_id, "n": limite},
            )
            .mappings()
            .all()
        )
    datos = [
        {"id": f["id"], "periodo": f["periodo"], "monto": seg.enmascarar_monto(seg.descifrar(f["monto_enc"]))}
        for f in filas
    ]
    return jsonify({"data": datos, "count": len(datos)})


@bp.get("/liquidaciones/<int:liq_id>")
@requiere_token
def detalle_liquidacion(liq_id):
    """Monto completo: solo si la liquidaciÃ³n pertenece al empleado del token (anti-BOLA)."""
    with db.get_db() as conn:
        fila = (
            conn.execute(
                text("SELECT id, periodo, monto_enc FROM liquidaciones WHERE id = :i AND empleado_id = :e"),
                {"i": liq_id, "e": g.empleado_id},
            )
            .mappings()
            .first()
        )
    if not fila:
        return error(404, "Recurso no encontrado")
    return jsonify({"id": fila["id"], "periodo": fila["periodo"], "monto": seg.descifrar(fila["monto_enc"])})


# [AVANCE-DEMO] Los nuevos endpoints de la demostraciÃ³n CI/CD se agregan debajo de esta lÃ­nea.


@bp.get("/vacaciones/estado")
@requiere_token
def estado_vacaciones():
    """Estado de las solicitudes de vacaciones del empleado del token (sin el texto libre del motivo)."""
    with db.get_db() as conn:
        filas = (
            conn.execute(
                text(
                    "SELECT id, fecha_inicio, fecha_fin, estado FROM vacaciones "
                    "WHERE empleado_id = :e ORDER BY id DESC LIMIT 50"
                ),
                {"e": g.empleado_id},
            )
            .mappings()
            .all()
        )
    return jsonify({"data": [dict(f) for f in filas], "count": len(filas)})
