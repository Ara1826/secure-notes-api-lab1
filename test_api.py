import os
import secrets
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import jwt
from app import create_app


class NotesTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.key = secrets.token_hex(32)
        env = patch.dict(os.environ, JWT_SECRET=self.key, NOTES_DB=str(Path(folder.name) / "db"))
        env.start()
        self.addCleanup(env.stop)
        self.app = create_app()
        self.client = self.app.test_client()
        self.password = secrets.token_urlsafe(20)
        for name in ("reader", "writer"):
            result = self.app.test_cli_runner().invoke(args=["create-user", name],
                                                       input=(self.password + "\n") * 2)
            self.assertEqual(result.exit_code, 0, result.output)

    def auth(self, name):
        response = self.client.post("/auth/login", json={"login": name, "password": self.password})
        self.assertEqual(response.status_code, 200)
        return {"Authorization": "Bearer " + response.json["access_token"]}

    def test_create_read_and_isolate(self):
        writer = self.auth("writer")
        result = self.client.post("/api/data", headers=writer, json={"text": "A < B & C"})
        self.assertEqual(result.status_code, 201)
        self.assertEqual(result.json["text"], "A &lt; B &amp; C")
        self.assertEqual(self.client.get("/api/data", headers=writer).json["notes"], [result.json])
        self.assertEqual(self.client.get("/api/data", headers=self.auth("reader")).json["notes"], [])

    def test_reject_unauthenticated_requests(self):
        self.assertEqual(self.client.get("/api/data").status_code, 401)
        self.assertEqual(self.client.post("/api/data", json={"text": "hello"}).status_code, 401)
        for login in ("reader", "O'Brien"):
            reply = self.client.post("/auth/login", json={"login": login, "password": "incorrect"})
            self.assertEqual(reply.status_code, 401)

    def test_reject_expired_and_untrusted_tokens(self):
        now = datetime.now(timezone.utc)
        claims = {"sub": "1", "iss": "notes-api", "aud": "notes-client",
                  "iat": now - timedelta(minutes=5), "exp": now - timedelta(seconds=1)}
        expired = jwt.encode(claims, self.key, algorithm="HS256")
        claims["exp"] = now + timedelta(minutes=5)
        wrong_key = jwt.encode(claims, secrets.token_hex(32), algorithm="HS256")
        for token in (expired, wrong_key):
            reply = self.client.get("/api/data", headers={"Authorization": "Bearer " + token})
            self.assertEqual(reply.status_code, 401)

    def test_invalid_input(self):
        auth = self.auth("reader")
        for body in ([], {"text": "  "}, {"text": "x" * 501}):
            self.assertEqual(self.client.post("/api/data", headers=auth, json=body).status_code, 400)


if __name__ == "__main__":
    unittest.main()
