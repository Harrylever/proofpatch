from fastapi import APIRouter

from app import crud

router = APIRouter(prefix="/items")


@router.get("/search")
def search(q: str):
    return crud.find_items(q)


@router.post("/calc")
def calc(expr: str):
    return {"result": eval(expr)}
