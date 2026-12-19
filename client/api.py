import asyncio
from uuid import UUID
import re
import os
from urllib.parse import urlsplit

from tailnet import LOOPBACK, endpoints, find_servers


def endpoint(name, default, scheme):
    value = os.getenv(name, default).rstrip("/")
    url = urlsplit(value)
    if value != default and (url.scheme != scheme or not url.hostname or url.username or url.query or url.fragment):
        raise SystemExit(f"Invalid {name}. Expected {scheme}://host:port")
    return value


DEFAULT_SERVER_URL, DEFAULT_WS_URL = endpoints(LOOPBACK)
SERVER_URL = endpoint("AEGIS_SERVER_URL", DEFAULT_SERVER_URL, "https")
WS_URL = endpoint("AEGIS_WS_URL", DEFAULT_WS_URL, "wss")


async def connect_to_server(session):
    global SERVER_URL, WS_URL
    if os.getenv("AEGIS_SERVER_URL") or os.getenv("AEGIS_WS_URL"):
        print(f"Сервер Aegis: {SERVER_URL}")
        return True

    local_only = os.getenv("AEGIS_LOCAL_ONLY") == "1"
    preferred = None if local_only else os.getenv("AEGIS_TAILSCALE_HOST")
    print("Жду локальный сервер Aegis…" if local_only else "Ищу сервер Aegis на компьютере и в Tailscale…")
    for attempt in range(6 if local_only else 1):
        if attempt:
            await asyncio.sleep(1)
        servers = await find_servers(session, preferred=preferred, local_only=local_only)
        if servers:
            break
    if not servers:
        print("Сервер Aegis не найден. Проверьте запуск сервера и подключение обоих устройств к Tailscale.")
        if preferred:
            print(f"Заданный узел: {preferred}")
        return False
    if len(servers) == 1:
        name, address = servers[0]
    else:
        for number, (name, address) in enumerate(servers, 1):
            print(f"{number} — {name} ({address})")
        try:
            selection = int(input("Выберите сервер по имени устройства хозяина: "))
            if not 1 <= selection <= len(servers):
                return False
        except ValueError:
            return False
        name, address = servers[selection - 1]
    SERVER_URL, WS_URL = endpoints(address)
    print(f"Сервер Aegis: {name} ({address})")
    return True


async def create_direct_chat(session, token, peer_id):
    async with session.post(
        f"{SERVER_URL}/direct-chats/{peer_id}",
        headers={"Authorization": f"Bearer {token}"},
        allow_redirects=False,
    ) as response:
        if response.status == 401:
            print("Авторизация истекла. Войди заново.")
            return None

        if response.status == 404:
            print("Пользователь не найден.")
            return None

        if response.status == 400:
            print("Нельзя создать диалог с самим собой.")
            return None

        if response.status != 200:
            print("Не удалось открыть диалог. HTTP-код:", response.status)
            return None

        result = await response.json()
        chat_id = result.get("chat_id")

        if type(chat_id) is not int or chat_id <= 0:
            print("Сервер вернул некорректный ID диалога.")
            return None

        return chat_id


async def register(session, username, password):
    async with session.post(
        f"{SERVER_URL}/registration",
        allow_redirects=False,
        json={
            "username_reg": username,
            "password_reg": password,
        },
    ) as response:
        if response.status == 201:
            print("Аккаунт создан. Выполняется вход.")
            return True

        if response.status == 409:
            print("Этот логин уже занят.")
            return False

        print("Логин 3–32 символа (латиница, цифры, _), пароль 8–128 символов.")
        return False


async def login(session, username, password):
    async with session.post(
        f"{SERVER_URL}/login",
        allow_redirects=False,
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
            return None

        result = await response.json()
        account_id = result.get("account_id")
        login = result.get("login")

        if not isinstance(account_id, str) or not account_id:
            print("Сервер не вернул ID аккаунта.")
            return None

        if not isinstance(login, str) or not login:
            print("Сервер не вернул логин аккаунта.")
            return None

        return {"account_id": account_id, "login": login}

async def find_peer(session, token, name):
    if not re.fullmatch(r"[a-zA-Z0-9_]{3,32}", name):
        return str(UUID(name))
    async with session.get(
        f"{SERVER_URL}/contacts", params={"login": name},
        headers={"Authorization": f"Bearer {token}"}, allow_redirects=False,
    ) as response:
        if response.status != 200:
            print("Логин не найден или срок входа истёк.")
            return None
        return str(UUID((await response.json())["account_id"]))


async def publish(session, token, bundle):
    async with session.put(
        f"{SERVER_URL}/keys/me", json=bundle,
        headers={"Authorization": f"Bearer {token}"}, allow_redirects=False,
    ) as response:
        if response.status == 409:
            print("Аккаунт привязан к другому ключу. Используйте исходную базу и профиль Windows.")
        elif response.status != 200:
            print("Ошибка публикации ключа. Проверьте версию сервера.", response.status)
        return response.status == 200


async def get_bundle(session, token, peer):
    async with session.get(
        f"{SERVER_URL}/keys/{UUID(peer)}",
        headers={"Authorization": f"Bearer {token}"}, allow_redirects=False,
    ) as response:
        if response.status == 404:
            print("Собеседнику нужно один раз войти с обновлённого клиента.")
            return None
        if response.status != 200:
            print("Ключ недоступен. Войдите заново.")
            return None
        return await response.json()
