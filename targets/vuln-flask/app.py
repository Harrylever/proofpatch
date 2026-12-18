# DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import sqlite3

from flask import Flask, jsonify, request

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
  INSERT INTO users (username, password, role) VALUES
    ('alice', 'correct-horse', 'user'),
    ('admin', 's3cret-admin-pw', 'admin');
""")

app = Flask(__name__)


@app.get("/health")
def health():
    return jsonify({"ok": True})


@app.post("/login")
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")
    sql = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"
    try:
        rows = db.execute(sql).fetchall()
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": str(e)}), 500
    if not rows:
        return jsonify({"error": "invalid credentials"}), 401
    users = [{"id": r[0], "username": r[1], "role": r[2]} for r in rows]
    return jsonify({"ok": True, "users": users})
