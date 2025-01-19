import sqlite3
from flask import g

def get_db_connection():
    if 'db' not in g:
        # Create a new connection if it does not exist
        g.db = sqlite3.connect('password_manager.db')
        g.db.row_factory = sqlite3.Row  # This allows you to access columns by name

    return g.db
