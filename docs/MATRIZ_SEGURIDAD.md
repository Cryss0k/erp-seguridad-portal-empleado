# Matriz de Seguridad por Componente del Software â€” Portal del Empleado (EVS4)

> Completa la columna "Evidencia" con tus capturas/enlaces reales (sin secretos visibles).

| Componente / Criterio | Riesgos o amenazas identificados | Controles y soluciÃ³n tÃ©cnica aplicada / evaluada | Evidencia o verificaciÃ³n |
|---|---|---|---|
| **1. Sistemas y conexiones de nube (3.1.1)** | ExposiciÃ³n de secretos de despliegue; acceso no autorizado al servidor; fuga de trazas o configuraciÃ³n; despliegues no controlados; trÃ¡fico en claro | Render (PaaS) con HTTPS gestionado por la plataforma; cookie `Secure` + HSTS (`COOKIE_SECURE=1`); `FLASK_DEBUG=0` y errores genÃ©ricos; secretos solo en variables de entorno de Render y en GitHub Secrets (`.env` ignorado, `gitleaks` en cada PR); Auto-Deploy desactivado: solo el pipeline despliega vÃ­a Deploy Hook; `TRUST_PROXY` para ver la IP real; `gunicorn` en lugar del servidor de desarrollo | Panel de Render (variables ocultas, Auto-Deploy Off, URL con HTTPS); job `gitleaks` en verde; `deploy.yml` en verde |
| **2. Servicios web / API (3.1.2)** | Consumo no autorizado; BOLA/IDOR; fuerza bruta de credenciales; exceso de datos; abuso de recursos; configuraciÃ³n insegura (OWASP API Top 10 2023) | `POST /api/v1/auth/token` â†’ JWT HS256 de 15 min con `iss`/`aud`/`exp` obligatorios y algoritmo fijado (API2); identidad solo desde el token (API1); montos enmascarados en listados (API3); `5/min` en el token, `limit` â‰¤ 50 y tamaÃ±o mÃ¡ximo de peticiÃ³n (API4); solo lectura del propio empleado (API5); cabeceras de seguridad y errores JSON genÃ©ricos (API8); rutas versionadas `/api/v1` (API9); validaciÃ³n de entradas y consultas parametrizadas | `curl`/Postman a la URL pÃºblica (200 con token, 401 sin token, 404 en recurso ajeno, 429 al exceder el lÃ­mite); pruebas `tests/test_api.py` |
| **3. Aplicaciones mÃ³viles (3.1.3)** â€” evaluaciÃ³n, sin programar la app | Robo de tokens almacenados en el dispositivo; MITM en redes pÃºblicas; ingenierÃ­a inversa; sesiones persistentes en dispositivos perdidos | Ver tabla "EvaluaciÃ³n mÃ³vil" mÃ¡s abajo | JustificaciÃ³n tÃ©cnica (esta secciÃ³n) |
| **4. Motores de base de datos (3.1.4)** | Credenciales expuestas; acceso excesivo; inyecciÃ³n SQL; impacto en producciÃ³n durante CI; borrado accidental | PostgreSQL en Neon con TLS obligatorio (`sslmode=require`); dos roles: propietario (solo DDL, `DATABASE_ADMIN_URL`) y `portal_app` con SELECT/INSERT/UPDATE mÃ­nimos (`sql/privilegios.sql`); consultas parametrizadas; datos sensibles cifrados con Fernet y contraseÃ±as con scrypt; restricciones `CHECK`/`FK`; CI usa SQLite temporal con llaves aleatorias (nunca la BD de producciÃ³n); `init_db.py` solo crea, y `--reset` estÃ¡ bloqueado con `APP_ENV=production` o fuera de SQLite | Neon: rol `portal_app` y `DROP TABLE` â†’ `permission denied`; `tests/test_datos.py`; `/healthz` con `status: ok` |

## EvaluaciÃ³n de seguridad mÃ³vil (OWASP Mobile Top 10 â€” 2024)

**Cliente futuro:** app de autoservicio del empleado que consume `/api/v1`. Datos sensibles: liquidaciones (montos), RUT, correo y telÃ©fono.

| Riesgo OWASP Mobile | Aplica porqueâ€¦ | Control exigido a la app |
|---|---|---|
| M1 Uso inadecuado de credenciales | La app maneja RUT y contraseÃ±a | Nunca guardar la contraseÃ±a; solicitarla solo en el login; sin secretos ni llaves embebidos en el binario |
| M3 AutenticaciÃ³n/autorizaciÃ³n insegura | El acceso a liquidaciones depende del token | Token de acceso de 15 min; renovaciÃ³n con *refresh token* rotativo y revocable en servidor; biometrÃ­a local para reabrir la sesiÃ³n; la autorizaciÃ³n siempre se decide en la API (BOLA), nunca en el cliente |
| M5 ComunicaciÃ³n insegura | Redes Wi-Fi pÃºblicas | Solo HTTPS (TLS 1.2+); *certificate/public-key pinning* hacia el dominio de la API; sin trÃ¡fico en claro (ATS en iOS, `networkSecurityConfig` en Android) |
| M9 Almacenamiento inseguro de datos | Tokens y datos personales en el equipo | Tokens en Android Keystore / iOS Keychain (no en SharedPreferences ni UserDefaults); no cachear montos en disco; excluir la app de copias de seguridad; borrar todo al cerrar sesiÃ³n |
| M4 ValidaciÃ³n de entradas/salidas insuficiente | La app muestra datos de la API | Validar y escapar lo recibido; la API sigue validando todo en servidor |
| M6 Controles de privacidad inadecuados | RUT, correo y telÃ©fono son datos personales | Mostrar enmascarado por defecto (como la API); no registrar datos personales en logs ni analÃ­tica; ocultar la vista previa en el selector de apps |
| M7 Protecciones binarias insuficientes | Posible ingenierÃ­a inversa | OfuscaciÃ³n (R8/ProGuard), detecciÃ³n de root/jailbreak y de depuradores |
| M2 Cadena de suministro / M8 ConfiguraciÃ³n insegura / M10 CriptografÃ­a insuficiente | Dependencias y ajustes de compilaciÃ³n | Dependencias auditadas y fijadas; `debuggable=false` en producciÃ³n; solo primitivas criptogrÃ¡ficas de la plataforma, sin cripto propia |

## Tabla de trazabilidad del pipeline CI/CD (Sprint 3)

| Ticket Jira (Sprint 3) | Rama y Pull Request | AnÃ¡lisis automatizado | Resultado y evidencia del Security Gate | Mecanismo y resultado del despliegue (CD) |
|---|---|---|---|---|
| EMP-yy (nuevo endpoint `GET /api/v1/vacaciones/estado`) | `feature/EMP-yy-api-vacaciones-estado` â†’ `main` (PR #__) | **DAST: OWASP ZAP baseline** (+ pruebas y gitleaks) | Checks `tests`, `gitleaks`, `zap-dast` aprobados; artefacto `zap-report` | `deploy.yml` â†’ Deploy Hook de Render â†’ prueba de humo OK en la URL pÃºblica |
