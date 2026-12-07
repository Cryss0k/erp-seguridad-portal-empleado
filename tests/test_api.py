"""
Pruebas de la API REST v1 (OWASP API Security Top 10).
Ejecutar: python -m unittest discover tests -v
"""
import os
import unittest
from datetime import datetime, timedelta, timezone

import entorno  # noqa: F401  (debe ir antes de importar la aplicaciÃ³n)
import jwt
import app as portal  # noqa: E402
import init_db  # noqa: E402
from extensiones import limiter  # noqa: E402
limiter.enabled = False

JUAN, MARIA = "12.345.678-5", "9.876.543-3"
RUT_INEXISTENTE = "11.111.111-1"  # DV vÃ¡lido, sin cuenta
SECRETO = os.environ["JWT_SECRET_KEY"]


def firmar(**cambios):
    ahora = datetime.now(timezone.utc)
    carga = {"sub": "1", "iss": "portal-empleado", "aud": "portal-empleado-api",
             "iat": ahora, "exp": ahora + timedelta(minutes=5)}
    carga.update(cambios)
    return jwt.encode(carga, SECRETO, algorithm="HS256")


class PruebasApi(unittest.TestCase):
    def setUp(self):
        self.claves = init_db.crear_bd(reset=True)
        self.c = portal.app.test_client()

    def pedir_token(self, rut=JUAN, password=None):
        clave = password if password is not None else self.claves.get(rut, "x" * 8)
        return self.c.post("/api/v1/auth/token", json={"rut": rut, "password": clave})

    def bearer(self, rut=JUAN):
        r = self.pedir_token(rut)
        self.assertEqual(r.status_code, 200)
        return {"Authorization": "Bearer " + r.get_json()["access_token"]}

    # ---------------- autenticaciÃ³n (API2)
    def test_token_valido_con_claims_y_vigencia_corta(self):
        r = self.pedir_token()
        self.assertEqual(r.status_code, 200)
        cuerpo = r.get_json()
        self.assertEqual(cuerpo["token_type"], "Bearer")
        self.assertEqual(cuerpo["expires_in"], 900)
        carga = jwt.decode(cuerpo["access_token"], SECRETO, algorithms=["HS256"], audience="portal-empleado-api")
        self.assertEqual(carga["iss"], "portal-empleado")
        self.assertEqual(carga["exp"] - carga["iat"], 900)
        self.assertNotIn("rut", carga)

    def test_token_no_exige_csrf(self):
        self.assertEqual(self.pedir_token().status_code, 200)

    def test_error_generico_igual_para_cuenta_inexistente_y_clave_mala(self):
        malo = self.pedir_token(password="clave-incorrecta")
        inexistente = self.pedir_token(rut=RUT_INEXISTENTE, password="clave-incorrecta")
        self.assertEqual(malo.status_code, 401)
        self.assertEqual(inexistente.status_code, 401)
        self.assertEqual(malo.get_json(), inexistente.get_json())
        self.assertEqual(malo.headers["WWW-Authenticate"], "Bearer")

    def test_entradas_invalidas_en_token(self):
        for cuerpo in ({"rut": "' OR '1'='1", "password": "x"}, {"rut": JUAN}, {"rut": 123, "password": "x"},
                       {"rut": JUAN, "password": "x" * 200}, {}):
            self.assertEqual(self.c.post("/api/v1/auth/token", json=cuerpo).status_code, 400, cuerpo)
        self.assertEqual(self.c.post("/api/v1/auth/token", data="rut=1").status_code, 415)
        self.assertEqual(self.c.post("/api/v1/auth/token", json=["lista"]).status_code, 400)
        self.assertEqual(self.c.get("/api/v1/auth/token").status_code, 405)

    def test_limite_de_intentos_en_api(self):
        limiter.enabled = True
        limiter.reset()
        try:
            estados = [self.pedir_token(password="clave-incorrecta").status_code for _ in range(6)]
        finally:
            limiter.enabled = False
            limiter.reset()
        self.assertEqual(estados[:5], [401] * 5)
        self.assertEqual(estados[5], 429)

    # ---------------- validaciÃ³n del token
    def test_recursos_requieren_token_valido(self):
        self.assertEqual(self.c.get("/api/v1/liquidaciones").status_code, 401)
        self.assertEqual(self.c.get("/api/v1/liquidaciones", headers={"Authorization": "Basic abc"}).status_code, 401)
        malos = {
            "basura": "no-es-un-jwt",
            "vencido": firmar(exp=datetime.now(timezone.utc) - timedelta(minutes=1)),
            "otro emisor": firmar(iss="otro"),
            "otra audiencia": firmar(aud="otra"),
            "sin exp": jwt.encode({"sub": "1", "iss": "portal-empleado", "aud": "portal-empleado-api",
                                   "iat": datetime.now(timezone.utc)}, SECRETO, algorithm="HS256"),
            "firma ajena": jwt.encode({"sub": "1", "iss": "portal-empleado", "aud": "portal-empleado-api",
                                       "iat": datetime.now(timezone.utc),
                                       "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
                                      "x" * 40, algorithm="HS256"),
            "alg none": jwt.encode({"sub": "1", "iss": "portal-empleado", "aud": "portal-empleado-api"},
                                   None, algorithm="none"),
        }
        for nombre, tok in malos.items():
            r = self.c.get("/api/v1/liquidaciones", headers={"Authorization": "Bearer " + tok})
            self.assertEqual(r.status_code, 401, nombre)
            self.assertEqual(r.get_json()["error"]["mensaje"], "Token invÃ¡lido o expirado", nombre)

    # ---------------- BOLA / datos expuestos (API1, API3)
    def test_listado_solo_propio_y_enmascarado(self):
        r = self.c.get("/api/v1/liquidaciones?empleado_id=2", headers=self.bearer())
        self.assertEqual(r.status_code, 200)
        cuerpo = r.get_json()
        self.assertEqual(cuerpo["count"], 2)
        for item in cuerpo["data"]:
            self.assertEqual(item["monto"], "$*.***.***")
        self.assertNotIn("1.800.000", r.get_data(as_text=True))

    def test_detalle_propio_si_y_ajeno_no(self):
        import sqlite3
        conn = sqlite3.connect(entorno.RUTA_BD)
        propia = conn.execute("SELECT id FROM liquidaciones WHERE empleado_id = 1").fetchone()[0]
        ajena = conn.execute("SELECT id FROM liquidaciones WHERE empleado_id = 2").fetchone()[0]
        conn.close()
        h = self.bearer()
        ok = self.c.get(f"/api/v1/liquidaciones/{propia}", headers=h)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["monto"], "$1.250.000")
        self.assertEqual(self.c.get(f"/api/v1/liquidaciones/{ajena}", headers=h).status_code, 404)

    def test_paginacion_acotada(self):
        h = self.bearer()
        self.assertEqual(self.c.get("/api/v1/liquidaciones?limit=1", headers=h).get_json()["count"], 1)
        for valor in ("0", "51", "abc", "-3"):
            self.assertEqual(self.c.get(f"/api/v1/liquidaciones?limit={valor}", headers=h).status_code, 400, valor)

    # ---------------- configuraciÃ³n (API8) y errores
    def test_cabeceras_y_errores_json_genericos(self):
        r = self.c.get("/api/v1/liquidaciones", headers=self.bearer())
        self.assertEqual(r.headers["Content-Type"], "application/json")
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", r.headers)
        inexistente = self.c.get("/api/v1/no-existe")
        self.assertEqual(inexistente.status_code, 404)
        self.assertEqual(inexistente.get_json()["error"]["codigo"], 404)
        self.assertNotIn(b"Traceback", inexistente.data)
        self.assertEqual(self.c.delete("/api/v1/liquidaciones", headers=self.bearer()).status_code, 405)


if __name__ == "__main__":
    unittest.main()
