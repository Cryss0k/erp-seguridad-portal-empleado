"""
ERP Seguridad LTDA - Portal del Empleado
EvaluaciÃ³n Sumativa 4 - Despliegue en la nube (Render + Neon), API REST y CI/CD (Sprint 3)

Medidas acumuladas (ver tickets de Jira):
  - Consultas parametrizadas y validaciÃ³n de entradas en servidor
  - Identidad resuelta solo desde la sesiÃ³n o el token (anti-IDOR / BOLA)
  - ContraseÃ±as con hash y sal (scrypt); secretos y llaves solo por variables de entorno
  - Datos sensibles cifrados en reposo y enmascarados en las vistas
  - Cookie de sesiÃ³n HttpOnly + SameSite + expiraciÃ³n; protecciÃ³n CSRF
  - Cabeceras HTTP de seguridad; errores genÃ©ricos sin informaciÃ³n interna
  - LÃ­mite de intentos (rate limiting) y API REST con JWT de vida corta
"""
import os
from datetime import timedelta

from dotenv import load_dotenv
from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy import text
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

import autenticacion  # noqa: E402
import db  # noqa: E402
import seguridad as seg  # noqa: E402
from api import bp as api_bp  # noqa: E402
from extensiones import csrf, limiter  # noqa: E402

app = Flask(__name__)
app.config.update(
    SECRET_KEY=seg.exigir_variable("FLASK_SECRET_KEY"),
    JWT_SECRET_KEY=seg.exigir_variable("JWT_SECRET_KEY"),
    SESSION_COOKIE_NAME="portal_sesion",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
    SESSION_REFRESH_EACH_REQUEST=True,
    MAX_CONTENT_LENGTH=16 * 1024,
    RATELIMIT_ENABLED=os.environ.get("RATELIMIT_ENABLED", "1") == "1",
    RATELIMIT_STORAGE_URI="memory://",
    RATELIMIT_DEFAULT="600 per hour",
    RATELIMIT_HEADERS_ENABLED=True,
)

# DetrÃ¡s del proxy de Render la IP real del cliente viene en X-Forwarded-For (necesario para el rate limiting)
if os.environ.get("TRUST_PROXY", "0") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

csrf.init_app(app)
limiter.init_app(app)
app.register_blueprint(api_bp)
csrf.exempt(api_bp)  # la API no usa cookies: se protege con token Bearer, no con CSRF

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)


def requiere_sesion():
    return "empleado_id" not in session


@app.after_request
def cabeceras_seguridad(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
    if app.config["SESSION_COOKIE_SECURE"]:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


def pagina_error(codigo, mensaje):
    """HTML para el sitio web y JSON para la API; nunca trazas ni detalles internos."""
    if request.path.startswith("/api/"):
        resp = jsonify({"error": {"codigo": codigo, "mensaje": mensaje}})
        resp.status_code = codigo
        return resp
    return render_template("error.html", codigo=codigo, mensaje=mensaje), codigo


MENSAJES_ERROR = {
    400: "Solicitud invÃ¡lida.",
    404: "Recurso no encontrado.",
    405: "MÃ©todo no permitido.",
    413: "La solicitud es demasiado grande.",
    429: "Demasiadas solicitudes. Intenta nuevamente en unos minutos.",
    500: "OcurriÃ³ un error interno. Intenta nuevamente mÃ¡s tarde.",
}
for _codigo, _mensaje in MENSAJES_ERROR.items():
    app.register_error_handler(_codigo, lambda _e, c=_codigo, m=_mensaje: pagina_error(c, m))


@app.route("/healthz", methods=["GET"])
@limiter.exempt
def healthz():
    """Chequeo de salud para Render y la prueba de humo del pipeline (sin datos sensibles)."""
    try:
        with db.get_db() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - el detalle del fallo no se expone
        return jsonify({"status": "error"}), 503
    return jsonify({"status": "ok", "version": os.environ.get("RENDER_GIT_COMMIT", "dev")[:7]})


@app.route("/", methods=["GET"])
def home():
    return redirect(url_for("dashboard" if "empleado_id" in session else "login"))


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        rut = request.form.get("rut", "").strip()
        password = request.form.get("password", "")

        if not seg.rut_valido(rut) or not password or len(password) > 128:
            return render_template("login.html", error="Formato de RUT o contraseÃ±a invÃ¡lido"), 400

        empleado = autenticacion.verificar(rut, password)
        if empleado:
            session.clear()
            session.permanent = True
            session["empleado_id"] = empleado["id"]
            session["nombre"] = empleado["nombre"]
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="RUT o contraseÃ±a incorrectos"), 401

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard", methods=["GET"])
def dashboard():
    if requiere_sesion():
        return redirect(url_for("login"))
    with db.get_db() as conn:
        fila = (
            conn.execute(
                text("SELECT nombre, rut_enc, email_enc, telefono_enc FROM empleados WHERE id = :e"),
                {"e": session["empleado_id"]},
            )
            .mappings()
            .first()
        )
    if not fila:
        session.clear()
        return redirect(url_for("login"))
    resumen = {
        "nombre": fila["nombre"],
        "rut": seg.enmascarar_rut(seg.descifrar(fila["rut_enc"])),
        "email": seg.enmascarar_email(seg.descifrar(fila["email_enc"])),
        "telefono": seg.enmascarar_telefono(seg.descifrar(fila["telefono_enc"])),
    }
    return render_template("dashboard.html", resumen=resumen)


@app.route("/liquidaciones", methods=["GET"])
def liquidaciones():
    """Lista de liquidaciones del empleado en sesiÃ³n, con el monto enmascarado."""
    if requiere_sesion():
        return redirect(url_for("login"))
    with db.get_db() as conn:
        filas = (
            conn.execute(
                text("SELECT id, periodo, monto_enc FROM liquidaciones WHERE empleado_id = :e ORDER BY periodo DESC"),
                {"e": session["empleado_id"]},
            )
            .mappings()
            .all()
        )
    lista = [
        {"id": f["id"], "periodo": f["periodo"], "monto": seg.enmascarar_monto(seg.descifrar(f["monto_enc"]))}
        for f in filas
    ]
    return render_template("liquidaciones.html", liquidaciones=lista)


@app.route("/liquidaciones/<int:liq_id>", methods=["GET"])
def liquidacion_detalle(liq_id):
    """Detalle con el monto completo: solo si la liquidaciÃ³n pertenece al empleado en sesiÃ³n."""
    if requiere_sesion():
        return redirect(url_for("login"))
    with db.get_db() as conn:
        fila = (
            conn.execute(
                text("SELECT id, periodo, monto_enc FROM liquidaciones WHERE id = :i AND empleado_id = :e"),
                {"i": liq_id, "e": session["empleado_id"]},
            )
            .mappings()
            .first()
        )
    if not fila:
        abort(404)
    return render_template(
        "liquidacion_detalle.html", periodo=fila["periodo"], monto=seg.descifrar(fila["monto_enc"])
    )


@app.route("/vacaciones", methods=["GET", "POST"])
def vacaciones():
    if requiere_sesion():
        return redirect(url_for("login"))

    empleado_id = session["empleado_id"]
    error, status = None, 200

    if request.method == "POST":
        inicio = seg.fecha_valida(request.form.get("fecha_inicio", ""))
        fin = seg.fecha_valida(request.form.get("fecha_fin", ""))
        motivo = request.form.get("motivo", "").strip()

        if not inicio or not fin:
            error, status = "Las fechas deben tener formato AAAA-MM-DD y ser vÃ¡lidas", 400
        elif fin < inicio:
            error, status = "La fecha de fin no puede ser anterior a la de inicio", 400
        elif len(motivo) > 200:
            error, status = "El motivo no puede superar los 200 caracteres", 400
        else:
            with db.get_db() as conn:
                conn.execute(
                    text(
                        "INSERT INTO vacaciones (empleado_id, fecha_inicio, fecha_fin, motivo) "
                        "VALUES (:e, :i, :f, :m)"
                    ),
                    {"e": empleado_id, "i": inicio.isoformat(), "f": fin.isoformat(), "m": motivo},
                )

    with db.get_db() as conn:
        solicitudes = [
            dict(f)
            for f in conn.execute(
                text(
                    "SELECT fecha_inicio, fecha_fin, motivo, estado FROM vacaciones "
                    "WHERE empleado_id = :e ORDER BY id"
                ),
                {"e": empleado_id},
            )
            .mappings()
            .all()
        ]
    return render_template("vacaciones.html", solicitudes=solicitudes, error=error), status


@app.route("/datos-personales", methods=["GET", "POST"])
def datos_personales():
    """Los datos se muestran enmascarados; solo se cambian los campos que se completen."""
    if requiere_sesion():
        return redirect(url_for("login"))

    empleado_id = session["empleado_id"]
    error, mensaje, status = None, None, 200

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        telefono = request.form.get("telefono", "").strip()

        if not email and not telefono:
            error, status = "Completa al menos un campo para actualizar", 400
        elif email and not seg.email_valido(email):
            error, status = "Correo electrÃ³nico invÃ¡lido", 400
        elif telefono and not seg.telefono_valido(telefono):
            error, status = "TelÃ©fono invÃ¡lido (solo dÃ­gitos, 8 a 15, con + opcional)", 400
        else:
            with db.get_db() as conn:
                if email:
                    conn.execute(
                        text("UPDATE empleados SET email_enc = :v WHERE id = :e"),
                        {"v": seg.cifrar(email), "e": empleado_id},
                    )
                if telefono:
                    conn.execute(
                        text("UPDATE empleados SET telefono_enc = :v WHERE id = :e"),
                        {"v": seg.cifrar(telefono), "e": empleado_id},
                    )
            mensaje = "Datos actualizados"

    with db.get_db() as conn:
        fila = (
            conn.execute(
                text("SELECT rut_enc, email_enc, telefono_enc FROM empleados WHERE id = :e"),
                {"e": empleado_id},
            )
            .mappings()
            .first()
        )
    datos = {
        "rut": seg.enmascarar_rut(seg.descifrar(fila["rut_enc"])),
        "email": seg.enmascarar_email(seg.descifrar(fila["email_enc"])),
        "telefono": seg.enmascarar_telefono(seg.descifrar(fila["telefono_enc"])),
    }
    return render_template("datos_personales.html", datos=datos, error=error, mensaje=mensaje), status


if __name__ == "__main__":
    # Solo desarrollo local; en producciÃ³n se sirve con gunicorn (ver render.yaml).
    # No revelar versiones de Werkzeug/Python en la cabecera Server
    from werkzeug.serving import WSGIRequestHandler

    WSGIRequestHandler.server_version = "Portal-Empleado"
    WSGIRequestHandler.sys_version = ""
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")
