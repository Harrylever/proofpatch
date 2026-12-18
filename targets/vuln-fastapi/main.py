# DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import sqlite3

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
  INSERT INTO users (username, password, role) VALUES
    ('alice', 'correct-horse', 'user'),
    ('admin', 's3cret-admin-pw', 'admin');
""")

app = FastAPI()


class Login(BaseModel):
    username: str
    password: str


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/login")
def login(login: Login):
    sql = f"SELECT id, username, role FROM users WHERE username = '{login.username}' AND password = '{login.password}'"
    try:
        rows = db.execute(sql).fetchall()
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"error": str(e)}, status_code=500)
    if not rows:
        return JSONResponse({"error": "invalid credentials"}, status_code=401)
    users = [{"id": r[0], "username": r[1], "role": r[2]} for r in rows]
    return {"ok": True, "users": users}
