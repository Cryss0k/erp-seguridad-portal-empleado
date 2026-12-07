"""Pruebas de la capa de datos: esquema idempotente, bloqueo de DROP en producciÃ³n y URL de conexiÃ³n."""
import os
import unittest

import entorno  # noqa: F401  (debe ir antes de importar la aplicaciÃ³n)
import db
import init_db


class PruebasDatos(unittest.TestCase):
    def setUp(self):
        self.claves = init_db.crear_bd(reset=True)

    def contar(self, tabla):
        from sqlalchemy import text
        with db.get_db() as conn:
            return conn.execute(text(f"SELECT COUNT(*) FROM {tabla}")).scalar_one()

    def test_crear_esquema_no_borra_datos(self):
        init_db.crear_esquema()
        init_db.crear_esquema()
        self.assertEqual(self.contar("empleados"), 2)
        self.assertEqual(self.contar("liquidaciones"), 4)

    def test_semilla_no_duplica(self):
        self.assertEqual(init_db.sembrar(), {})
        self.assertEqual(self.contar("empleados"), 2)

    def test_reset_bloqueado_en_produccion(self):
        anterior = os.environ["APP_ENV"]
        os.environ["APP_ENV"] = "production"
        try:
            with self.assertRaises(RuntimeError):
                init_db.borrar_todo()
        finally:
            os.environ["APP_ENV"] = anterior
        self.assertEqual(self.contar("empleados"), 2)

    def test_reset_remoto_requiere_confirmacion(self):
        with self.assertRaises(RuntimeError):
            init_db.validar_reset("postgresql+psycopg://usuario@host.ejemplo/bd")
        init_db.validar_reset("postgresql+psycopg://usuario@host.ejemplo/bd", confirmado_remoto=True)
        init_db.validar_reset("sqlite:///local.db")

    def test_normalizacion_de_url_y_driver(self):
        self.assertTrue(db.normalizar_url("postgres://usuario@host.ejemplo/bd").startswith("postgresql+psycopg://"))
        self.assertTrue(db.normalizar_url("postgresql://usuario@host.ejemplo/bd").startswith("postgresql+psycopg://"))
        self.assertEqual(db.normalizar_url("sqlite:///x.db"), "sqlite:///x.db")

    def test_restricciones_de_la_base(self):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError
        with self.assertRaises(IntegrityError):
            with db.get_db() as conn:
                conn.execute(text("INSERT INTO vacaciones (empleado_id, fecha_inicio, fecha_fin) "
                                  "VALUES (1, '2026-12-10', '2026-12-01')"))
        with self.assertRaises(IntegrityError):
            with db.get_db() as conn:
                conn.execute(text("INSERT INTO vacaciones (empleado_id, fecha_inicio, fecha_fin) "
                                  "VALUES (999, '2026-12-01', '2026-12-10')"))


if __name__ == "__main__":
    unittest.main()
