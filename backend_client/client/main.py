import asyncio
import os
import warnings
from getpass import GetPassWarning, getpass
from urllib.parse import urlsplit
import aiohttp


def validate_server_url(value):
    url = urlsplit(value)
    if (
        not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or url.path not in ("", "/")
    ):
        raise ValueError("Укажите адрес сервера без логина, пути и параметров.")
    if url.scheme != "https" and not (
        url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")
    ):
        raise ValueError("Для удалённого сервера требуется HTTPS.")
    # Проверяем также корректность порта.
    _ = url.port
    return value.rstrip("/")


SERVER_URL = validate_server_url(
    os.environ.get("AEGIS_SERVER_URL", "http://127.0.0.1:8000")
)


def read_password():
    # Если терминал не умеет скрывать ввод, не показываем пароль открыто.
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass("Пароль: ")


async def register(session, username, password):
    async with session.post(
        f"{SERVER_URL}/registration",
        json={
            "username_reg": username,
            "password_reg": password,
        },
        allow_redirects=False,
    ) as response:
        if response.status == 201:
            print("Аккаунт создан. Теперь можно войти.")
            return True

        if response.status == 409:
            print("Этот логин уже занят.")
            return False

        print("Ошибка регистрации. HTTP-код:", response.status)
        return False


async def login(session, username, password):
    async with session.post(
        f"{SERVER_URL}/login",
        data={
            "username": username,
            "password": password,
        },
        allow_redirects=False,
    ) as response:
        if response.status == 401:
            print("Неверный логин или пароль.")
            return None

        if response.status != 200:
            print("Ошибка входа. HTTP-код:", response.status)
            return None

        result = await response.json()
        token = result.get("access_token") if isinstance(result, dict) else None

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
        allow_redirects=False,
    ) as response:
        if response.status != 200:
            print("Доступ отклонён. HTTP-код:", response.status)
            return False

        print("Доступ разрешён.")
        return True


async def main():
    timeout = aiohttp.ClientTimeout(total=10)

    async with aiohttp.ClientSession(
        timeout=timeout,
        cookie_jar=aiohttp.DummyCookieJar(),
        trust_env=False,
    ) as session:
        while True:
            print("\n1 — регистрация")
            print("2 — вход")
            print("0 — выход")

            action = (await asyncio.to_thread(input, "Выбери действие: ")).strip()

            if action == "0":
                print("До встречи!")
                return

            if action not in ("1", "2"):
                print("Выбери 1, 2 или 0.")
                continue

            username = (await asyncio.to_thread(input, "Логин: ")).strip()
            password = await asyncio.to_thread(read_password)

            if not username or not password:
                print("Логин и пароль не могут быть пустыми.")
                password = None
                continue

            token = None
            try:
                if action == "1":
                    await register(session, username, password)

                elif action == "2":
                    token = await login(session, username, password)

                    if token is not None:
                        await check_access(session, token)

            except asyncio.TimeoutError:
                print("Сервер не ответил за 10 секунд.")

            except aiohttp.ClientError:
                print("Ошибка соединения с сервером.")

            except ValueError:
                print("Сервер вернул некорректный JSON.")
            finally:
                # Убираем ссылки; гарантированного стирания строк из RAM в Python нет.
                password = None
                token = None


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, EOFError):
        print("\nВыход.")
    except GetPassWarning:
        print("Терминал не поддерживает скрытый ввод. Используйте обычный терминал.")
