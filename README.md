# erp-seguridad-portal-empleado

MÃ³dulo **Portal del Empleado** â€” ERP "Seguridad LTDA" (Desarrollo Seguro / DevSecOps).
Desplegado en **Render** con base de datos **PostgreSQL en Neon**, API REST segura y pipeline **GitHub Actions**
(Security Gate DAST con OWASP ZAP + despliegue continuo).

## Funcionalidades
Login, consulta de liquidaciones, solicitud de vacaciones y actualizaciÃ³n de datos personales (web), mÃ¡s una API REST v1.

## Ejecutar en local (SQLite)
```bash
pip install -r requirements.txt
python generar_env.py            # crea .env con llaves aleatorias (no se sube a GitHub)
python init_db.py --semilla      # crea la BD y muestra, una sola vez, las claves de prueba
python app.py                    # http://127.0.0.1:5000
```
Las contraseÃ±as de prueba **no estÃ¡n en el repositorio**: se generan al azar al ejecutar `init_db.py`.

## API REST v1
| MÃ©todo y ruta | DescripciÃ³n |
|---|---|
| `POST /api/v1/auth/token` | Entrega un JWT de 15 min (`{"rut": "...", "password": "..."}`). 5 intentos/min por IP |
| `GET /api/v1/liquidaciones?limit=24` | Liquidaciones propias con el monto enmascarado |
| `GET /api/v1/liquidaciones/{id}` | Monto completo, solo si la liquidaciÃ³n es del titular del token |
| `GET /healthz` | Salud del servicio (sin datos sensibles) |

```bash
TOKEN=$(curl -s -X POST "$APP_URL/api/v1/auth/token" -H "Content-Type: application/json" \
  -d '{"rut":"<rut>","password":"<clave>"}' | python -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
curl -s "$APP_URL/api/v1/liquidaciones" -H "Authorization: Bearer $TOKEN"
```

## Medidas de seguridad
| Medida | DÃ³nde |
|---|---|
| ContraseÃ±as con hash y sal (scrypt) | `autenticacion.py`, `init_db.py` |
| Secretos y llaves solo en variables de entorno (`.env` ignorado por Git; en producciÃ³n, panel de Render) | `seguridad.py`, `.env.example`, `render.yaml` |
| Cifrado en reposo (Fernet) de RUT, correo, telÃ©fono y montos; enmascarado en vistas | `seguridad.py` |
| Cookie `HttpOnly`, `SameSite=Lax`, `Secure` + HSTS en producciÃ³n, expiraciÃ³n de 15 min, CSRF | `app.py` |
| Cabeceras HTTP: CSP, X-Frame-Options, nosniff, Referrer-Policy, COOP/COEP/CORP | `app.py` |
| Consultas parametrizadas (SQLAlchemy) y validaciÃ³n de entradas | `app.py`, `api.py`, `seguridad.py` |
| Identidad solo desde sesiÃ³n/token (anti-IDOR/BOLA) | `app.py`, `api.py` |
| JWT HS256 con `iss`/`aud`/`exp` obligatorios y algoritmo fijado | `api.py` |
| LÃ­mite de intentos (login web y API) | `app.py`, `api.py`, `extensiones.py` |
| Errores genÃ©ricos (HTML/JSON), debug apagado, sin trazas | `app.py` |
| Base de datos: TLS obligatorio, rol de la app con mÃ­nimo privilegio, CHECK/FK, `DROP` bloqueado en producciÃ³n | `db.py`, `init_db.py`, `sql/privilegios.sql` |
| Security Gate en cada PR: pruebas + gitleaks + OWASP ZAP; despliegue solo tras el merge | `.github/workflows/` |

## Pruebas de seguridad
```bash
python -m unittest discover tests -v
```
Usan SQLite temporal y llaves aleatorias; nunca tocan la base de producciÃ³n.

## Despliegue y CI/CD
Paso a paso completo en [`docs/FLUJO_CICD.md`](docs/FLUJO_CICD.md). Matriz de seguridad y evaluaciÃ³n mÃ³vil en
[`docs/MATRIZ_SEGURIDAD.md`](docs/MATRIZ_SEGURIDAD.md).
