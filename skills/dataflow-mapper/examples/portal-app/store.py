"""Database helpers for the portal sample. Never run it."""
import sqlite3


def db():
    return sqlite3.connect("portal.db")


def find_user(name):
    cur = db().execute("SELECT id, salt, hash FROM users WHERE name = ?", (name,))
    row = cur.fetchone()
    return None if row is None else {"id": row[0], "salt": row[1], "hash": row[2]}


def is_admin(uid):
    return db().execute("SELECT 1 FROM admins WHERE uid = ?", (uid,)).fetchone() is not None


def get_order(order_id):
    return db().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()


def get_order_for(order_id, uid):
    sql = "SELECT * FROM orders WHERE id = ? AND owner = ?"
    return db().execute(sql, (order_id, uid)).fetchone()


def purge_orders():
    conn = db()
    conn.execute("DELETE FROM orders")
    conn.commit()


def report():
    return db().execute("SELECT owner, COUNT(*) FROM orders GROUP BY owner").fetchall()
