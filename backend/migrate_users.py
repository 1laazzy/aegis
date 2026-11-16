"""Run with the server stopped. Preserves existing account credentials."""
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from uuid import uuid4

DB_PATH = Path(__file__).resolve().parent / 'aegis.db'


def migrate(path=DB_PATH):
    if not path.is_file():
        raise RuntimeError('Database does not exist')
    with closing(sqlite3.connect(path, timeout=5)) as db:
        columns = {row[1] for row in db.execute('PRAGMA table_info(users)')}
        if {'account_id', 'is_active'} <= columns:
            print('Already migrated; no changes.')
            return
        if columns != {'id', 'login', 'password_hash'}:
            raise RuntimeError('Unexpected users schema; no changes made')
        if db.execute('SELECT COUNT(*) FROM direct_chats').fetchone()[0]:
            raise RuntimeError('Existing chats require a separate migration')
        backup = path.with_name(
            f'aegis.backup-{datetime.now():%Y%m%d-%H%M%S}-{uuid4().hex[:8]}.db'
        )
        with closing(sqlite3.connect(backup)) as target:
            db.backup(target)
        print('Backup:', backup)
        db.execute('PRAGMA foreign_keys = OFF')
        db.execute('BEGIN EXCLUSIVE')
        try:
            original = db.execute(
                'SELECT id, login, password_hash FROM users ORDER BY id'
            ).fetchall()
            db.execute('''CREATE TABLE users_migrating (
                id INTEGER PRIMARY KEY,
                account_id TEXT NOT NULL UNIQUE,
                login TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK (is_active IN (0, 1))
            )''')
            db.executemany(
                'INSERT INTO users_migrating '
                '(id, account_id, login, password_hash) VALUES (?, ?, ?, ?)',
                [(uid, str(uuid4()), login, hashed) for uid, login, hashed in original],
            )
            db.execute('DROP TABLE users')
            db.execute('ALTER TABLE users_migrating RENAME TO users')
            preserved = db.execute(
                'SELECT id, login, password_hash FROM users ORDER BY id'
            ).fetchall()
            if preserved != original:
                raise RuntimeError('Credential preservation check failed')
            if db.execute('PRAGMA foreign_key_check').fetchall():
                raise RuntimeError('Foreign key check failed')
            if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                raise RuntimeError('Integrity check failed')
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.execute('PRAGMA foreign_keys = ON')
        print(f'Migrated successfully. Preserved accounts: {len(original)}')


if __name__ == '__main__':
    migrate()
