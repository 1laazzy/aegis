import sqlite3



# Учебное хранилище: переписка живёт только до закрытия соединения.
# Постоянное хранение требует отдельного решения для шифрования и ключей.
DB_PATH = ":memory:"


def initialize_database(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY,
            recipient TEXT NOT NULL,
            body TEXT NOT NULL
        )
    """)
    db.commit()


def save_message(db, recipient, text):
    recipient = recipient.strip()
    if not recipient or not text.strip():
        raise ValueError("Получатель и сообщение не могут быть пустыми.")
    if len(recipient) > 128 or len(text) > 4000:
        raise ValueError("Получатель: до 128 символов; сообщение: до 4000.")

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


def main():
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_database(db)

        recipient = input("Получатель: ")
        text = input("Сообщение: ")

        try:
            save_message(db, recipient, text)
            print("Сообщение сохранено в памяти до выхода из программы.")
        except ValueError as error:
            print(error)

    finally:
        db.close()


if __name__ == "__main__":
    main()
