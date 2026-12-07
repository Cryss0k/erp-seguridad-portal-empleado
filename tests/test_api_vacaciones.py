"""Pruebas del avance de la demostraciÃ³n: GET /api/v1/vacaciones/estado."""
import unittest

import entorno  # noqa: F401  (debe ir antes de importar la aplicaciÃ³n)
import app as portal  # noqa: E402
import db  # noqa: E402
import init_db  # noqa: E402
from sqlalchemy import text  # noqa: E402

JUAN = "12.345.678-5"


class PruebasEstadoVacaciones(unittest.TestCase):
    def setUp(self):
        self.claves = init_db.crear_bd(reset=True)
        self.c = portal.app.test_client()
        with db.get_db() as conn:
            conn.execute(text("INSERT INTO vacaciones (empleado_id, fecha_inicio, fecha_fin, motivo, estado) "
                              "VALUES (1, '2026-12-01', '2026-12-10', 'descanso', 'Aprobada')"))
            conn.execute(text("INSERT INTO vacaciones (empleado_id, fecha_inicio, fecha_fin, motivo) "
                              "VALUES (2, '2026-12-05', '2026-12-06', 'ajena')"))

    def bearer(self):
        r = self.c.post("/api/v1/auth/token", json={"rut": JUAN, "password": self.claves[JUAN]})
        return {"Authorization": "Bearer " + r.get_json()["access_token"]}

    def test_requiere_token(self):
        self.assertEqual(self.c.get("/api/v1/vacaciones/estado").status_code, 401)

    def test_devuelve_solo_las_propias_y_sin_motivo(self):
        r = self.c.get("/api/v1/vacaciones/estado?empleado_id=2", headers=self.bearer())
        self.assertEqual(r.status_code, 200)
        cuerpo = r.get_json()
        self.assertEqual(cuerpo["count"], 1)
        self.assertEqual(cuerpo["data"][0]["estado"], "Aprobada")
        self.assertNotIn("motivo", cuerpo["data"][0])
        self.assertNotIn("ajena", r.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
