-- MÃ­nimo privilegio en Neon (ejecutar UNA vez con el rol propietario, despuÃ©s de `python init_db.py`).
--
-- 1) En la consola de Neon crea el rol "portal_app" (Roles > New role) y copia su cadena de conexiÃ³n:
--    esa es la DATABASE_URL de Render. La del rol propietario es la DATABASE_ADMIN_URL.
-- 2) Pega y ejecuta esto en el SQL Editor de Neon:

GRANT USAGE ON SCHEMA public TO portal_app;

-- La aplicaciÃ³n solo necesita leer/actualizar empleados, leer liquidaciones y registrar vacaciones.
GRANT SELECT, UPDATE ON empleados TO portal_app;
GRANT SELECT ON liquidaciones TO portal_app;
GRANT SELECT, INSERT ON vacaciones TO portal_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO portal_app;

-- Sin DELETE, sin DDL (CREATE/ALTER/DROP) y sin acceso a otras tablas.
-- VerificaciÃ³n: conectado como portal_app, `DROP TABLE empleados;` debe fallar con "permission denied".
