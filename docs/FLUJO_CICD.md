# Flujo CI/CD paso a paso â€” Portal del Empleado (EVS4)

```
 feature/EMP-xx â”€â”€PRâ”€â”€â–º main â”€â”€mergeâ”€â”€â–º GitHub Actions (deploy) â”€â”€Deploy Hookâ”€â”€â–º Render â”€â”€â–º Neon (PostgreSQL)
        â”‚                 â–²
        â””â”€ CI: tests + gitleaks + OWASP ZAP (Security Gate; si falla, GitHub bloquea el merge)
```

## 0. QuÃ© hay en el repositorio
| Archivo | FunciÃ³n |
|---|---|
| `.github/workflows/ci.yml` | Se ejecuta en cada PR hacia `main`: `tests`, `gitleaks` y `zap-dast` (Security Gate) |
| `.github/workflows/deploy.yml` | Se ejecuta al fusionar en `main`: dispara el Deploy Hook de Render y hace una prueba de humo |
| `.zap/rules.tsv` | QuÃ© alertas de ZAP bloquean el PR (FAIL) y cuÃ¡les solo avisan (WARN) |
| `render.yaml`, `gunicorn.conf.py` | ConfiguraciÃ³n del servicio en Render |
| `sql/privilegios.sql` | Rol de base de datos con mÃ­nimo privilegio |

## 1. Base de datos en Neon
1. Crea un proyecto en Neon (regiÃ³n cercana a la de Render, p. ej. us-east) y una base `portal`.
2. Copia la cadena de conexiÃ³n del rol propietario (incluye `sslmode=require`). SerÃ¡ `DATABASE_ADMIN_URL`.
3. Nunca pegues estas cadenas en el cÃ³digo, en capturas del informe ni en el chat.

## 2. Llaves de la aplicaciÃ³n
1. En tu mÃ¡quina: `python generar_env.py` crea `.env` con `FLASK_SECRET_KEY`, `JWT_SECRET_KEY` y `DATA_ENCRYPTION_KEY`.
2. UsarÃ¡s **los mismos tres valores** en Render. Guarda una copia segura de `DATA_ENCRYPTION_KEY`: sin ella no se pueden leer los datos cifrados.

## 3. Servicio web en Render
1. New â†’ Web Service â†’ conecta el repositorio de GitHub (o New â†’ Blueprint para usar `render.yaml`).
2. Runtime Python. Build: `pip install -r requirements.txt && python init_db.py`. Start: `gunicorn app:app -c gunicorn.conf.py`. Health check: `/healthz`.
3. Variables de entorno: `APP_ENV=production`, `COOKIE_SECURE=1`, `TRUST_PROXY=1`, `FLASK_DEBUG=0`, `PYTHON_VERSION=3.12.8`,
   `FLASK_SECRET_KEY`, `JWT_SECRET_KEY`, `DATA_ENCRYPTION_KEY`, `DATABASE_ADMIN_URL` y, por ahora, `DATABASE_URL` con el mismo valor que la admin.
4. **Auto-Deploy: Off** (el despliegue debe ocurrir solo desde el pipeline, despuÃ©s del Security Gate).
5. Settings â†’ Deploy Hook: copia la URL (es un secreto).
6. El primer despliegue crea las tablas (`init_db.py` solo crea lo que falte; nunca borra).

## 4. Datos de demostraciÃ³n (una sola vez)
1. En tu `.env` local agrega temporalmente `DATABASE_ADMIN_URL=<la de Neon>`.
2. `python init_db.py --semilla` â†’ carga los 2 empleados y muestra sus contraseÃ±as **una sola vez**. AnÃ³talas fuera del repositorio.
3. Borra `DATABASE_ADMIN_URL` de tu `.env` local para no apuntar a producciÃ³n por accidente.

## 5. MÃ­nimo privilegio en la base de datos
1. En la consola de Neon crea el rol `portal_app`. Ejecuta `sql/privilegios.sql` en el SQL Editor.
2. En Render cambia `DATABASE_URL` por la cadena del rol `portal_app` y vuelve a desplegar.
3. VerificaciÃ³n para el informe: conectado como `portal_app`, `DROP TABLE empleados;` debe fallar con "permission denied".

## 6. Secretos y variables en GitHub
Settings â†’ Secrets and variables â†’ Actions:
- Secret `RENDER_DEPLOY_HOOK_URL` = URL del Deploy Hook.
- Variable `APP_URL` = URL pÃºblica de Render (p. ej. `https://portal-empleado.onrender.com`; no es un secreto).
- Settings â†’ Collaborators: agrega al docente.

## 7. Primer Pull Request (infraestructura)
1. `bash aplicar_evs4.sh EMP-xx --push` (usa el ticket del Sprint 3) y abre el PR hacia `main`.
2. Espera a que corran los tres jobs. Si `zap-dast` falla, descarga el artefacto `zap-report` y corrige.
3. Fusiona el PR. `deploy.yml` se dispara y verifica la URL pÃºblica.

## 8. ProtecciÃ³n de `main` (Security Gate)
Settings â†’ Branches â†’ Add rule para `main` (los checks solo aparecen en la lista despuÃ©s de haber corrido una vez):
- Require a pull request before merging.
- Require status checks to pass: `tests`, `gitleaks`, `zap-dast`; y "Require branches to be up to date".
- Do not allow bypassing the above settings (incluye administradores). Bloquea force-push y borrado.

Alternativa por lÃ­nea de comandos (reemplaza OWNER/REPO):
```bash
gh api -X PUT repos/OWNER/REPO/branches/main/protection --input - <<'JSON'
{"required_status_checks":{"strict":true,"contexts":["tests","gitleaks","zap-dast"]},
 "enforce_admins":true,
 "required_pull_request_reviews":{"required_approving_review_count":1},
 "restrictions":null}
JSON
```
Si trabajas solo y no puedes aprobar tu propio PR, usa `required_approving_review_count: 0` (igual exige PR y checks).

## 9. Jira (Sprint 3) y trazabilidad
- Cada tarea del Sprint 3 es un ticket `EMP-xx`. La rama se llama `feature/EMP-xx-descripcion`.
- Cada commit empieza con la clave y un Smart Commit: `EMP-xx #comment quÃ© hiciste`.
- El tÃ­tulo del PR lleva la clave; Jira enlaza solo ramas, commits y PR de GitHub.

## 10. DemostraciÃ³n de un nuevo avance (Etapa 4)
1. `bash scripts/avance_demo.sh EMP-yy --push` crea la rama, agrega `GET /api/v1/vacaciones/estado` con sus pruebas y hace commit.
2. Abre el PR hacia `main` â†’ corre el Security Gate (captura: checks en verde y artefacto ZAP).
3. (Opcional, muy convincente) antes, en otra rama, quita una cabecera de seguridad en `app.py`, abre el PR y muestra que **GitHub bloquea el merge**; luego cierra ese PR.
4. Fusiona â†’ `deploy.yml` despliega â†’ prueba de humo OK.
5. Muestra el cambio en vivo:
```bash
curl -s "$APP_URL/healthz"                                   # versiÃ³n = commit reciÃ©n fusionado
curl -s "$APP_URL/api/v1/vacaciones/estado" -H "Authorization: Bearer $TOKEN"
```

## 11. Evidencias para el informe (sin secretos visibles)
- Panel de Render con las variables **ocultas**, Auto-Deploy Off, y la URL pÃºblica con candado HTTPS.
- Neon: rol `portal_app` y el error `permission denied` al intentar `DROP`.
- Reglas de protecciÃ³n de `main`; PR con los 3 checks; artefacto `zap-report`; run de `deploy.yml` en verde.
- Prueba `curl`/Postman de la API (con el token recortado) y la tabla de trazabilidad de `docs/MATRIZ_SEGURIDAD.md`.

## 12. Notas de seguridad
- `gitleaks` revisa el Ã¡rbol de trabajo actual. El historial de Git de sprints anteriores contuvo un `secret_key` de desarrollo: ya no estÃ¡ en el cÃ³digo, y en producciÃ³n se usan llaves nuevas.
- Si alguna llave o cadena de conexiÃ³n se expone, **rÃ³tala** (nuevas llaves en Render / nueva contraseÃ±a del rol en Neon).
- Para el informe: ZAP baseline es un anÃ¡lisis pasivo; el anÃ¡lisis activo de EVS3 queda como evidencia complementaria.
