"""Database helpers for the sample target. Never run it."""
import sqlite3


def connect():
    return sqlite3.connect("app.db")


def find_user(uid):
    cur = connect().cursor()
    cur.execute("SELECT name FROM users WHERE id = '" + uid + "'")
    return str(cur.fetchone())


def find_user_safe(uid):
    cur = connect().cursor()
    cur.execute("SELECT name FROM users WHERE id = ?", (uid,))
    return str(cur.fetchone())
