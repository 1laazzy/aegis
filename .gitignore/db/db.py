import sqlite3
from pathlib import Path

db_path = Path(__file__).resolve().parent / "aegis.db"

db = sqlite3.connect(db_path)

cur=db.cursor()


cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        
        login TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL 
    )
""")


cur.execute('INSERT INTO users VALUES ("lazy", "21364i3urfjdf2342hgjhdfg")')



db.commit()
db.close()