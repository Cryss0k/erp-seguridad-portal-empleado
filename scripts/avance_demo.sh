#!/usr/bin/env bash
# DemostraciÃ³n de la Etapa 4: crea una rama con un NUEVO avance (endpoint GET /api/v1/vacaciones/estado)
# enlazado a un ticket del Sprint 3, listo para abrir el Pull Request que pasa por el Security Gate.
#
# Uso: bash scripts/avance_demo.sh EMP-30 [--push]
set -euo pipefail

TICKET="${1:-}"
PUSH=0
[ "${2:-}" = "--push" ] && PUSH=1
if ! [[ "$TICKET" =~ ^[A-Z][A-Z0-9]+-[0-9]+$ ]]; then
  echo "Uso: bash scripts/avance_demo.sh EMP-30 [--push]   (clave del ticket del Sprint 3)"; exit 1
fi

cd "$(git rev-parse --show-toplevel)"
grep -q "AVANCE-DEMO" api.py || { echo "api.py no tiene el marcador [AVANCE-DEMO]. Â¿Ya aplicaste aplicar_evs4.sh?"; exit 1; }
grep -q "estado_vacaciones" api.py && { echo "El endpoint ya existe en api.py."; exit 1; }
git diff --quiet && git diff --cached --quiet || { echo "Hay cambios sin commitear. Haz commit o stash primero."; exit 1; }

PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c "import sys" >/dev/null 2>&1; then PY="$c"; break; fi
done
[ -n "$PY" ] || { echo "No encuentro Python."; exit 1; }

RAMA="feature/${TICKET}-api-vacaciones-estado"
git switch -c "$RAMA"

"$PY" - <<'PYEOF'
ruta = "api.py"
codigo = open(ruta, encoding="utf-8").read()
nuevo = '''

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
'''
open(ruta, "w", encoding="utf-8", newline="\n").write(codigo.rstrip("\n") + "\n" + nuevo)
PYEOF

cat > tests/test_api_vacaciones.py <<'PYEOF'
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
PYEOF

echo "Ejecutando pruebas..."
"$PY" -m unittest discover tests

git add api.py tests/test_api_vacaciones.py
git commit -q -m "${TICKET} #comment API: endpoint GET /api/v1/vacaciones/estado con token Bearer y pruebas"

echo
echo "Listo. Rama: $RAMA"
if [ "$PUSH" = "1" ]; then
  git push -u origin "$RAMA"
  echo "Abre el Pull Request hacia main en GitHub (tÃ­tulo: ${TICKET} ...)."
else
  echo "Siguiente paso: git push -u origin $RAMA   y abre el Pull Request hacia main."
fi
