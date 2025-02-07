import sqlite3
from flask import g
from config import DATABASE_PATH
def get_db_connection():
    if 'db' not in g:
        # Create a new connection if it does not exist
        g.db = sqlite3.connect(DATABASE_PATH)
        g.db.row_factory = sqlite3.Row  # This allows you to access columns by name

    return g.db
