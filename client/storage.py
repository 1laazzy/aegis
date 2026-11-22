import sqlite3
from pathlib import Path



DB_PATH = Path(__file__).resolve().parent / "client.db"


def get_network_history(db, account_id, chat_id):
    return db.execute(
        """
        SELECT sender_id, body, created_at, status
        FROM (
            SELECT id, sender_id, body, created_at, status
            FROM network_messages
            WHERE account_id = ? AND chat_id = ?
            ORDER BY id DESC
            LIMIT 100
        )
        ORDER BY id ASC
        """,
        (account_id, chat_id),
    ).fetchall()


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



def initialize_network_database(db):
    with db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS network_messages (
                id INTEGER PRIMARY KEY,
                account_id TEXT NOT NULL,
                chat_id INTEGER NOT NULL,
                sender_id TEXT NOT NULL,
                client_message_id TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (
                    account_id,
                    chat_id,
                    sender_id,
                    client_message_id
                )
            )
        """)
        columns = {
            row[1]
            for row in db.execute(
                "PRAGMA table_info(network_messages)"
            )
        }

        if "status" not in columns:
            db.execute("""
                ALTER TABLE network_messages
                ADD COLUMN status TEXT NOT NULL DEFAULT 'received'
            """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS network_dialogs (
                account_id TEXT NOT NULL,
                chat_id INTEGER NOT NULL,
                peer_id TEXT NOT NULL,
                PRIMARY KEY (account_id, chat_id),
                UNIQUE (account_id, peer_id)
            )
        """)

        columns = {row[1] for row in db.execute("PRAGMA table_info(network_dialogs)")}
        if "peer_name" not in columns:
            db.execute("ALTER TABLE network_dialogs ADD COLUMN peer_name TEXT NOT NULL DEFAULT ''")

        if "is_pinned" not in columns:
            db.execute("ALTER TABLE network_dialogs ADD COLUMN is_pinned INTEGER NOT NULL DEFAULT 0")


def set_dialog_pinned(db, account_id, chat_id, is_pinned):
    with db:
        cursor = db.execute(
            "UPDATE network_dialogs SET is_pinned = ? WHERE account_id = ? AND chat_id = ?",
            (int(is_pinned), account_id, chat_id),
        )
        if cursor.rowcount != 1:
            raise ValueError("Диалог не найден.")


def get_pinned_dialog_ids(db, account_id):
    return {row[0] for row in db.execute(
        "SELECT chat_id FROM network_dialogs WHERE account_id = ? AND is_pinned = 1",
        (account_id,),
    )}


def rename_network_dialog(db, account_id, chat_id, peer_name):
    peer_name = peer_name.strip()
    if not peer_name or len(peer_name) > 80 or any(ord(c) < 32 or ord(c) == 127 for c in peer_name):
        raise ValueError("Имя должно содержать от 1 до 80 символов без управляющих символов.")
    with db:
        cursor = db.execute(
            "UPDATE network_dialogs SET peer_name = ? WHERE account_id = ? AND chat_id = ?",
            (peer_name, account_id, chat_id),
        )
        if cursor.rowcount != 1:
            raise ValueError("Диалог не найден.")


def save_outgoing_message(
    db, account_id, chat_id, message_id, text
):
    with db:
        db.execute(
            """
            INSERT INTO network_messages (
                account_id,
                chat_id,
                sender_id,
                client_message_id,
                body,
                status
            )
            VALUES (?, ?, ?, ?, ?, 'pending')
            """,
            (
                account_id,
                chat_id,
                account_id,
                message_id,
                text,
            ),
        )


def update_outgoing_status(
    db, account_id, chat_id, message_id, status
):
    if status not in ("accepted", "delivered"):
        raise ValueError("Неизвестный статус.")

    with db:
        db.execute(
            """
            UPDATE network_messages
            SET status = ?
            WHERE account_id = ?
              AND chat_id = ?
              AND sender_id = ?
              AND client_message_id = ?
              AND status IN ('pending', 'accepted')
            """,
            (
                status,
                account_id,
                chat_id,
                account_id,
                message_id,
            ),
        )


def save_incoming_message(
    db,
    account_id,
    chat_id,
    sender_id,
    client_message_id,
    text,
):
    if sender_id == account_id:
        raise ValueError("Собственное эхо нельзя сохранять как входящее.")

    with db:
        cursor = db.execute(
            """
            INSERT INTO network_messages (
                account_id,
                chat_id,
                sender_id,
                client_message_id,
                body
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (
                account_id,
                chat_id,
                sender_id,
                client_message_id
            ) DO NOTHING
            """,
            (
                account_id,
                chat_id,
                sender_id,
                client_message_id,
                text,
            ),
        )

        inserted = cursor.rowcount == 1

        if not inserted:
            existing = db.execute(
                """
                SELECT body
                FROM network_messages
                WHERE account_id = ?
                  AND chat_id = ?
                  AND sender_id = ?
                  AND client_message_id = ?
                """,
                (
                    account_id,
                    chat_id,
                    sender_id,
                    client_message_id,
                ),
            ).fetchone()

            if existing is None or existing[0] != text:
                raise ValueError(
                    "Повтор сообщения содержит другой текст."
                )

    return inserted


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


def get_unconfirmed_messages(db, account_id, chat_id):
    return db.execute(
        """
        SELECT client_message_id, body
        FROM network_messages
        WHERE account_id = ?
          AND chat_id = ?
          AND sender_id = ?
          AND status IN ('pending', 'accepted')
        ORDER BY id
        LIMIT 100
        """,
        (account_id, chat_id, account_id),
    ).fetchall()


def search_network_messages(db, account_id, chat_id, query):
    query = query.strip()

    if not query:
        raise ValueError("Введи текст для поиска.")

    db.create_function(
        "casefold",
        1,
        str.casefold,
        deterministic=True,
    )

    return db.execute(
        """
        SELECT sender_id, body, created_at, status
        FROM (
            SELECT id, sender_id, body, created_at, status
            FROM network_messages
            WHERE account_id = ?
              AND chat_id = ?
              AND instr(casefold(body), ?) > 0
            ORDER BY id DESC
            LIMIT 100
        )
        ORDER BY id ASC
        """,
        (account_id, chat_id, query.casefold()),
    ).fetchall()


def save_network_dialog(db, account_id, chat_id, peer_id):
    with db:
        existing = db.execute(
            """
            SELECT peer_id
            FROM network_dialogs
            WHERE account_id = ? AND chat_id = ?
            """,
            (account_id, chat_id),
        ).fetchone()

        if existing is not None:
            if existing[0] != peer_id:
                raise ValueError("У диалога изменился собеседник.")
            return

        db.execute(
            """
            INSERT INTO network_dialogs (
                account_id, chat_id, peer_id
            )
            VALUES (?, ?, ?)
            """,
            (account_id, chat_id, peer_id),
        )


def get_network_dialogs(db, account_id):
    return db.execute(
        """
        SELECT d.chat_id, d.peer_id, d.peer_name
        FROM network_dialogs AS d
        LEFT JOIN network_messages AS m ON m.id = (
            SELECT id FROM network_messages
            WHERE account_id = d.account_id AND chat_id = d.chat_id
            ORDER BY created_at DESC, id DESC LIMIT 1
        )
        WHERE d.account_id = ?
        ORDER BY d.is_pinned DESC, m.created_at DESC, m.id DESC, d.chat_id DESC
        """,
        (account_id,),
    ).fetchall()


if __name__ == "__main__":
    main()