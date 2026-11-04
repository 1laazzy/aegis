import sqlite3

from storage import (
    DB_PATH,
    initialize_database,
    get_messages_for_recipient,
)


def main():
    recipient = input("Чью историю показать: ").strip()

    if not recipient:
        print("Введите получателя.")
        return

    db = sqlite3.connect(DB_PATH)

    try:
        initialize_database(db)

        messages = get_messages_for_recipient(db, recipient)

        if not messages:
            print("Сообщений для этого получателя пока нет.")
            return

        print(f"\nИстория сообщений для {recipient}:")

        for message_id, recipient, body in messages:
            print(f"{message_id}. {body}")

    finally:
        db.close()


if __name__ == "__main__":
    main()