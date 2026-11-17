SERVER_URL = "http://127.0.0.1:8000"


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
        account_id = result.get("account_id")
        login = result.get("login")

        if not isinstance(account_id, str) or not account_id:
            print("Сервер не вернул ID аккаунта.")
            return None

        if not isinstance(login, str) or not login:
            print("Сервер не вернул логин аккаунта.")
            return None

        return {"account_id": account_id, "login": login}