import sqlite3
import subprocess

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse

from app.routers import items

app = FastAPI()
app.include_router(items.router, prefix="/api")

db = sqlite3.connect(":memory:")


@app.get("/users/{user_id}")
def get_user(user_id: str):
    cur = db.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    return cur.fetchall()


@app.get("/safe/{user_id}")
def get_user_safe(user_id: str):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchall()


@app.get("/numeric/{user_id}")
def get_numeric(user_id: int):
    cur = db.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cur.fetchall()


@app.post("/ping")
async def ping(request: Request):
    host = request.query_params.get("host")
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)
    return {"out": out.stdout}


@app.get("/files")
def read_file(name: str):
    return FileResponse(f"/srv/files/{name}")


@app.get("/health")
def health():
    return {"ok": True}
