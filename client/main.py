import asyncio
from getpass import getpass
import aiohttp
import sqlite3

from storage import (
    DB_PATH,
    initialize_database,
    get_messages_for_recipient,
)


SERVER_URL = "http://127.0.0.1:8000"


async def register(session, username, password):
    async with session.post(
        f"{SERVER_URL}/registration",
        json={
            "username_reg": username,
            "password_reg": password,
        },
    ) as response:
        if response.status == 201:
            print("Аккаунт создан. Теперь можно войти.")
            return True

        if response.status == 409:
            print("Этот логин уже занят.")
            return False

        print("Ошибка регистрации. HTTP-код:", response.status)
        print(await response.text())
        return False


async def login(session, username, password):
    async with session.post(
        f"{SERVER_URL}/login",
        data={
            "username": username,
            "password": password,
        },
    ) as response:
        if response.status == 401:
            print("Неверный логин или пароль.")
            return None

        if response.status != 200:
            print("Ошибка входа. HTTP-код:", response.status)
            print(await response.text())
            return None

        result = await response.json()
        token = result.get("access_token")

        if not isinstance(token, str) or not token:
            print("Сервер не вернул корректный токен.")
            return None

        print("Вход выполнен!")
        return token


async def check_access(session, token):
    async with session.get(
        f"{SERVER_URL}/protected",
        headers={
            "Authorization": f"Bearer {token}",
        },
    ) as response:
        if response.status != 200:
            print("Доступ отклонён. HTTP-код:", response.status)
            return False

        result = await response.json()
        print("Ответ сервера:", result.get("message", "Доступ разрешён"))
        return True


def show_local_history():
    recipient = input("Получатель: ").strip()

    if not recipient:
        print("Введи получателя.")
        return

    db = sqlite3.connect(DB_PATH)

    try:
        initialize_database(db)

        messages = get_messages_for_recipient(db, recipient)

        if not messages:
            print("Сообщений для этого получателя нет.")
            return

        print(f"\nИстория для {recipient}:")

        for message_id, recipient, body in messages:
            print(f"{message_id}. {body}")

    finally:
        db.close()

async def main():
    timeout = aiohttp.ClientTimeout(total=10)

    async with aiohttp.ClientSession(timeout=timeout) as session:
        while True:
            print("\n1 — регистрация")
            print("2 — вход")
            print("3 - локальная история")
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
                    show_local_history()
                except sqlite3.Error as error:
                    print("Не удалось прочитать историю:", error)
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