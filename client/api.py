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