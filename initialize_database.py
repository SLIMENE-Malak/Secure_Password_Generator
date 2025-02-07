import sqlite3
from config import DATABASE_PATH
def initialize_database():
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()

    # Create passwords table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Create policy table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS policy (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            min_length INTEGER NOT NULL,
            require_uppercase BOOLEAN NOT NULL,
            require_lowercase BOOLEAN NOT NULL,
            require_numbers BOOLEAN NOT NULL,
            require_special BOOLEAN NOT NULL,
            special_characters TEXT DEFAULT "!@#$%^&*",
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Insert default policy
    cursor.execute('''
        INSERT OR IGNORE INTO policy (id, min_length, require_uppercase, require_lowercase, 
                                      require_numbers, require_special, special_characters)
        VALUES (1, 8, 1, 1, 1, 1, "!@#$%^&*")
    ''')

    conn.commit()
    conn.close()
    print("Database initialized successfully.")

if __name__ == "__main__":
    initialize_database()
