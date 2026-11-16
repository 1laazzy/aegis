import sqlite3
from pathlib import Path



DB_PATH = Path(__file__).resolve().parent / "client.db"


def get_dialogs(db):
    cursor = db.execute("""
        SELECT recipient, body, created_at
        FROM messages
        WHERE id IN (
            SELECT MAX(id)
            FROM messages
            GROUP BY recipient
        )
        ORDER BY id DESC
    """)

    return cursor.fetchall()


def search_messages(db, recipient, query):
    query = query.strip()

    if not query:
        raise ValueError("Поисковый запрос не может быть пустым.")

    messages = get_messages_for_recipient(db, recipient)
    normalized_query = query.casefold()

    return [
        message
        for message in messages
        if normalized_query in message[2].casefold()
    ]


def initialize_database(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY,
            recipient TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.commit()


def save_message(db, recipient, text):
    recipient = recipient.strip()
    text = text.strip()

    if not recipient or not text:
        raise ValueError("Получатель и сообщение не могут быть пустыми.")

    with db:
        db.execute(
            """
            INSERT INTO messages (recipient, body)
            VALUES (?, ?)
            """,
            (recipient, text),
        )


def get_messages(db):
    cursor = db.execute(
        """
        SELECT id, recipient, body
        FROM messages
        ORDER BY id
        """
    )
    return cursor.fetchall()


def get_messages_for_recipient(db, recipient):
    cursor = db.execute(
        """
        SELECT id, recipient, body, created_at
        FROM messages
        WHERE recipient = ?
        ORDER BY id
        """,
        (recipient,),
    )

    return cursor.fetchall()


def main():
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_database(db)

        recipient = input("Получатель: ")
        text = input("Сообщение: ")

        try:
            save_message(db, recipient, text)
            print("Сообщение сохранено.")
        except ValueError as error:
            print(error)

        print("\nИстория сообщений:")

        for message_id, recipient, body in get_messages(db):
            print(f"{message_id}. Для {recipient}: {body}")

    finally:
        db.close()


def get_recipients(db):
    rows = db.execute("""
        SELECT DISTINCT recipient
        FROM messages
        ORDER BY recipient
    """).fetchall()

    return [row[0] for row in rows]



if __name__ == "__main__":
    main()