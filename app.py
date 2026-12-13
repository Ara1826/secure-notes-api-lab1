import html
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click
import jwt
from flask import Blueprint, Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash


AUTH_SCHEME = "Bearer"


def create_app():
    app = Flask(__name__, static_folder=None)
    secret = os.environ.get("JWT_SECRET", "")
    if len(secret.encode()) < 32:
        raise RuntimeError("Set JWT_SECRET to at least 32 random bytes.")
    Path(app.instance_path).mkdir(exist_ok=True)
    database = os.environ.get("NOTES_DB", str(Path(app.instance_path) / "notes.sqlite"))
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    dummy_hash = generate_password_hash(secrets.token_urlsafe(24))

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(database)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_error):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    with app.app_context():
        db().executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL
            );
        """)

    @app.cli.command("create-user")
    @click.argument("login")
    @click.password_option()
    def create_user(login, password):
        """Create a local account with a password entered at the prompt."""
        if not 1 <= len(login) <= 100 or not 12 <= len(password) <= 256:
            raise click.ClickException("Login: 1–100 characters. Password: 12–256 characters.")
        try:
            with db():
                db().execute("INSERT INTO users(login,password_hash) VALUES (?,?)",
                             (login, generate_password_hash(password, method="scrypt")))
        except sqlite3.IntegrityError:
            raise click.ClickException("This login already exists.") from None
        click.echo("Account created.")

    @app.after_request
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    def json_fields():
        payload = request.get_json(silent=True)
        return payload if isinstance(payload, dict) else {}

    @app.post("/auth/login")
    def login():
        fields = json_fields()
        username, password = fields.get("login"), fields.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify(error="Expected login and password strings"), 400
        if not 1 <= len(username) <= 100 or not 1 <= len(password) <= 256:
            return jsonify(error="Invalid credentials"), 401
        user = db().execute("SELECT id,password_hash FROM users WHERE login=?", (username,)).fetchone()
        valid = check_password_hash(user["password_hash"] if user else dummy_hash, password)
        if not user or not valid:
            return jsonify(error="Invalid credentials"), 401
        now = datetime.now(timezone.utc)
        claims = {"sub": str(user["id"]), "iat": now, "exp": now + timedelta(minutes=15),
                  "iss": "notes-api", "aud": "notes-client"}
        return jsonify(access_token=jwt.encode(claims, secret, algorithm="HS256"),
                       token_type=AUTH_SCHEME, expires_in=900)

    api = Blueprint("notes", __name__, url_prefix="/api")

    @api.before_request
    def authenticate():
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() == AUTH_SCHEME.lower() and token:
            try:
                claims = jwt.decode(token, secret, algorithms=["HS256"], issuer="notes-api",
                                    audience="notes-client",
                                    options={"require": ["sub", "iat", "exp", "iss", "aud"]})
                g.owner = claims["sub"]
                return None
            except jwt.InvalidTokenError:
                pass
        return jsonify(error="Valid bearer token required"), 401, {"WWW-Authenticate": AUTH_SCHEME}

    @api.get("/data")
    def list_notes():
        rows = db().execute("SELECT id,body FROM notes WHERE owner=? ORDER BY id", (g.owner,))
        return jsonify(notes=[{"id": r["id"], "text": html.escape(r["body"])} for r in rows])

    @api.post("/data")
    def add_note():
        body = json_fields().get("text")
        if not isinstance(body, str) or not body.strip() or len(body) > 500:
            return jsonify(error="Expected nonblank text, at most 500 characters"), 400
        with db():
            row = db().execute("INSERT INTO notes(owner,body) VALUES (?,?)", (g.owner, body))
        return jsonify(id=row.lastrowid, text=html.escape(body)), 201

    app.register_blueprint(api)
    return app
