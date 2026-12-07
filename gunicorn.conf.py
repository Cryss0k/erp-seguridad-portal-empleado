"""ConfiguraciÃ³n de gunicorn para Render. El puerto lo entrega la plataforma en PORT."""
import os

bind = "0.0.0.0:" + os.environ.get("PORT", "10000")
# 1 proceso con hilos: el rate limiting en memoria cuenta bien (con varios procesos cada uno contarÃ­a aparte)
workers = 1
threads = 4
timeout = 30
graceful_timeout = 20
limit_request_line = 4094
limit_request_fields = 50
accesslog = "-"
errorlog = "-"
