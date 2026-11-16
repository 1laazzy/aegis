import asyncio
from getpass import getpass
import aiohttp
import sqlite3
from api import register, login, check_access
from storage import (
    DB_PATH,
    initialize_database,
    get_messages_for_recipient,
    get_recipients,
    save_message,
    search_messages,
)


def open_chat_by_name():
    recipient = input("Получатель: ").strip()

    if not recipient:
        print("Введи получателя.")
        return

    db = sqlite3.connect(DB_PATH)

    try:
        initialize_database(db)
        open_local_chat(db, recipient)
    finally:
        db.close()


def open_local_chat(db, recipient):
    print(f"\n=== Диалог с {recipient} ===")
    print("Сообщения сохраняются локально.")
    print("Для возврата в меню введи /back.")
    print("Для поиска введи /search слово.")

    messages = get_messages_for_recipient(db, recipient)

    if not messages:
        print("История пока пуста.")
    else:
        for message_id, _, body, created_at in messages:
            print(f"{message_id}. [{created_at} UTC] Вы: {body}")

    while True:
        text = input("\nВы: ").strip()

        if text == "/back":
            return

        if text == "/search" or text.startswith("/search "):
            query = text[len("/search"):].strip()

            if not query:
                print("Укажи текст для поиска: /search привет")
                continue

            try:
                results = search_messages(db, recipient, query)
            except sqlite3.Error as error:
                print("Не удалось выполнить поиск:", error)
                continue

            if not results:
                print("Ничего не найдено.")
            else:
                print(f"\nНайдено сообщений: {len(results)}")

                for message_id, _, body, created_at in results:
                    print(
                        f"{message_id}. [{created_at} UTC] Вы: {body}"
                    )

            continue

        if not text:
            print("Сообщение не может быть пустым.")
            continue

        try:
            save_message(db, recipient, text)
        except ValueError as error:
            print("Не удалось сохранить сообщение:", error)
        except sqlite3.Error as error:
            print("Ошибка базы данных:", error)
        else:
            print("Сохранено локально.")


def show_recipients():
    while True:
        db = sqlite3.connect(DB_PATH)

        try:
            initialize_database(db)
            recipients = get_recipients(db)

            print("\n=== Диалоги ===")

            if not recipients:
                print("Диалогов пока нет.")
            else:
                for number, recipient in enumerate(recipients, start=1):
                    print(f"{number}. {recipient}")

            print("\n/new — начать новый диалог")
            print("Enter — вернуться в главное меню")

            choice = input("Номер диалога или команда: ").strip()

            if not choice:
                return

            if choice == "/new":
                open_chat_by_name()
                continue

            try:
                number = int(choice)
            except ValueError:
                print("Введи номер диалога или /new.")
                continue

            if not 1 <= number <= len(recipients):
                print("Диалога с таким номером нет.")
                continue

            recipient = recipients[number - 1]
            open_local_chat(db, recipient)

        finally:
            db.close()


async def main():
    timeout = aiohttp.ClientTimeout(total=10)

    async with aiohttp.ClientSession(timeout=timeout) as session:
        while True:
            print("\n1 — регистрация")
            print("2 — вход")
            print("3 — диалоги")
            print("0 — выход")

            action = input("Выбери действие: ").strip()

            if action == "0":
                print("До встречи!")
                return

            if action not in ("1", "2", "3"):
                print("Выбери 1, 2, 3 или 0.")
                continue


            if action == "3":
                try:
                    show_recipients()
                except sqlite3.Error as error:
                    print("Не удалось открыть диалоги:", error)
                continue

            username = input("Логин: ").strip()
            password = getpass("Пароль: ")

            if not username or not password:
                print("Логин и пароль не могут быть пустыми.")
                continue

            try:
                if action == "1":
                    await register(session, username, password)

                elif action == "2":
                    token = await login(session, username, password)

                    if token is not None:
                        await check_access(session, token)

            except asyncio.TimeoutError:
                print("Сервер не ответил за 10 секунд.")

            except aiohttp.ClientError as error:
                print("Ошибка соединения:", error)      

            except ValueError:
                print("Сервер вернул некорректный JSON.")


if __name__ == "__main__":
    asyncio.run(main())
