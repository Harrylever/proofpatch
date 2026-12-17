import sqlite3

conn = sqlite3.connect(":memory:")


def find_items(term):
    sql = "SELECT * FROM items WHERE name LIKE '%" + term + "%'"
    return conn.execute(sql).fetchall()
