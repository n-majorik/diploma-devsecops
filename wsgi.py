import os

from flaskr import create_app
from flaskr.db import ensure_schema

secret = os.environ["FLASK_SECRET_KEY"]
if len(secret) < 32:
    raise RuntimeError("FLASK_SECRET_KEY must contain at least 32 characters")

app = create_app({
    "SECRET_KEY": secret,
    "DATABASE": os.environ.get("FLASK_DATABASE", "/data/flaskr.sqlite"),
    "SESSION_COOKIE_SAMESITE": "Lax",
})

with app.app_context():
    ensure_schema()
