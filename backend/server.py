import asyncio
import json
import os
import sqlite3
from collections import OrderedDict
from contextlib import asynccontextmanager, closing
from dataclasses import dataclass
from datetime import timedelta, datetime, timezone
from pathlib import Path
from uuid import uuid4
from time import monotonic
from typing import Literal

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from authx import AuthX, AuthXConfig
from authx.schema import TokenPayload
from pydantic import BaseModel, Field, field_validator, ValidationError, ConfigDict, TypeAdapter
from fastapi import FastAPI, Depends, HTTPException, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from websockets.asyncio.server import serve, ServerConnection
from websockets.exceptions import ConnectionClosed
from authx.schema import RequestToken
from authx.exceptions import AuthXException




DB_PATH = Path(__file__).resolve().parent / "aegis.db"

ph = PasswordHasher()


dummy_hash = ph.hash("unused-dummy-password")



class RegistrationRequest(BaseModel):
    username_reg: str = Field(
        min_length=3,
        max_length=32,
        pattern=r"^[A-Za-z0-9_]+$",
    )
    password_reg: str = Field(
        min_length=12,
        max_length=128,
    )

    @field_validator("password_reg")
    @classmethod
    def reject_blank_password(cls, value: str) -> str:
        if not value.strip():
            raise ValueError(
                "Пароль не может состоять только из пробелов"
            )
        return value

def get_db():
    db = sqlite3.connect(DB_PATH, timeout=2.0)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


@asynccontextmanager
async def lifespan(app: FastAPI):
    with closing(get_db()) as db:
        with db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    account_id TEXT NOT NULL UNIQUE,
                    login TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1
                        CHECK (is_active IN (0, 1))

                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS direct_chats (
                    id INTEGER PRIMARY KEY,
                    user_a TEXT NOT NULL REFERENCES users(account_id),
                    user_b TEXT NOT NULL REFERENCES users(account_id),

                    CHECK (user_a < user_b),
                    UNIQUE (user_a, user_b)
                )
            """)




    yield


aegis = FastAPI(lifespan=lifespan)

JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "")
if len(JWT_SECRET_KEY.encode("utf-8")) < 32:
    raise RuntimeError(
        "Задайте JWT_SECRET_KEY: случайный секрет длиной не менее 32 байт."
    )

config = AuthXConfig(
    JWT_SECRET_KEY=JWT_SECRET_KEY,
    JWT_ALGORITHM="HS256",
    JWT_TOKEN_LOCATION=["headers"],
    JWT_ACCESS_TOKEN_EXPIRES=timedelta(minutes=30),
)

auth = AuthX(config=config)
auth.handle_errors(aegis)


@aegis.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):

    return JSONResponse(
        status_code=422,
        content={"detail": "Некорректные данные запроса"},
    )


@aegis.middleware("http")
async def prevent_response_caching(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


def get_current_user(
    payload: TokenPayload = Depends(auth.access_token_required),
):
    with closing(get_db()) as db:
        user = db.execute(
            """
            SELECT account_id, login, is_active
            FROM users
            WHERE account_id = ?
            """,
            (payload.sub,),
        ).fetchone()

    if user is None or not user["is_active"]:
        raise HTTPException(
            status_code=401,
            detail="Требуется повторная авторизация",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user




@aegis.post("/registration", status_code=201)
def registration(data: RegistrationRequest):
    username = data.username_reg
    password = data.password_reg

    password_hash = ph.hash(password)

    with closing(get_db()) as db:
        try:
            with db:
                db.execute(
                    """
                    INSERT INTO users (account_id, login, password_hash)
                    VALUES (?, ?, ?)
                    """,
                    (str(uuid4()), username, password_hash),
                )
        except sqlite3.IntegrityError as exc:
            if (
                exc.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_UNIQUE
                and "users.login" in str(exc)
            ):
                raise HTTPException(
                    status_code=409,
                    detail="Логин уже занят",
                ) from None

            raise

    return {"message": "Пользователь зарегистрирован"}


@aegis.post("/login")
def login(
    username: str = Form(min_length=3, max_length=32),
    password: str = Form(min_length=1, max_length=128),
):
    username = username.strip()

    with closing(get_db()) as db:
        user = db.execute(
            """
            SELECT account_id, login, password_hash, is_active
            FROM users
            WHERE login = ?
            """,
            (username,),
        ).fetchone()
    stored_hash = user["password_hash"] if user is not None else dummy_hash

    try:
        ph.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        raise HTTPException(
            status_code=401,
            detail="Неверный логин или пароль",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    if user is None or not user["is_active"]:
        raise HTTPException(
            status_code=401,
            detail="Неверный логин или пароль",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if ph.check_needs_rehash(user["password_hash"]):
        new_hash = ph.hash(password)
        with closing(get_db()) as db:
            with db:
                db.execute(
                    """UPDATE users SET password_hash = ?
                       WHERE account_id = ? AND password_hash = ?""",
                    (new_hash, user["account_id"], user["password_hash"]),
                )

    token = auth.create_access_token(uid=user["account_id"])

    return {
        "access_token": token,
        "token_type": "bearer",
    }

@aegis.get("/protected")
def protected(user=Depends(get_current_user)):
    return {
        "message": "Доступ разрешён",
        "account_id": user["account_id"],
        "login": user["login"],
    }


@aegis.post("/direct-chats/{peer_id}")
def open_direct_chat(peer_id: str, user=Depends(get_current_user)):
    my_id = user["account_id"]
    if my_id == peer_id:
        raise HTTPException(
            status_code=400,
            detail="Выбери другого пользователя",
        )
    user_a, user_b = sorted((my_id, peer_id))
    with closing(get_db()) as db:
        with db:
            peer = db.execute(
                """
                SELECT account_id
                FROM users
                WHERE account_id = ? AND is_active = 1
                """,
                (peer_id,),
            ).fetchone()

            if peer is None:
                raise HTTPException(
                    status_code=404,
                    detail="Пользователь не найден",
                )

            db.execute(
                """
                INSERT INTO direct_chats (user_a, user_b)
                VALUES (?, ?)
                ON CONFLICT(user_a, user_b) DO NOTHING
                """,
                (user_a, user_b),
            )

            chat = db.execute(
                """
                SELECT id
                FROM direct_chats
                WHERE user_a = ? AND user_b = ?
                """,
                (user_a, user_b),
            ).fetchone()

    return {"chat_id": chat["id"]}



# вебсокет



# у аккаунта может быть несколько подключений
connections: dict[str, set[ServerConnection]] = {}

def add_connection(account_id, websocket):
    # создаём набор если аккаунта ещё нет, потом добавляем соединение
    connections.setdefault(account_id, set()).add(websocket)


def remove_connection(account_id, websocket):
    # берём соединения нужного аккаунта
    sockets = connections.get(account_id)

    # если аккаунта уже нет в словаре, удалять нечего
    if sockets is None:
        return

    # discard не ругается если это соединение уже убрали
    sockets.discard(websocket)

    # если подключений больше нет, убираем аккаунт из словаря
    if not sockets:
        connections.pop(account_id, None)

def verify_access_token(raw_token: str) -> TokenPayload:
    # здесь только упаковываем токен, проверки пока нет
    token = RequestToken(
        token=raw_token,  # сам JWT который прислал клиент
        location="headers",  # токен взяли из заголовка
        type="access",  # refresh токен для переписки не подойдёт
    )
    # проверяем подпись, срок и тип, возвращаем проверенный payload
    return auth.verify_token(token)


class IncomingMessage(BaseModel):
    # запрещаем лишние поля и автоматическое преобразование типов
    model_config = ConfigDict(extra="forbid", strict=True)
    type: Literal["message"] = "message"
    # Идентификатор задаёт клиент; он связывает отправку, ответ и пересылку.
    client_message_id: str = Field(
        min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$",
    )
    chat_id: int = Field(gt=0)  # номер уже созданного диалога
    text: str = Field(min_length=1, max_length=4000)  # длина сообщения

    @field_validator("text")  # применяем проверку к полю text
    @classmethod  # Pydantic передаёт сюда класс
    def reject_blank_text(cls, value):
        if not value.strip():  # одни пробелы сообщением не считаем
            raise ValueError("Сообщение не может быть пустым")
        return value  # сохраняем исходный текст вместе с его пробелами


class IncomingAck(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    type: Literal["ack"]
    delivery_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )


incoming_frame = TypeAdapter(IncomingMessage | IncomingAck)


@dataclass(frozen=True)
class Delivery:
    chat_id: int
    sender_id: str
    recipient_id: str
    client_message_id: str
    expires_at: float


class DeliveryReceipts:
    """Ограниченный реестр метаданных в RAM; текст сообщений сюда не попадает."""

    def __init__(self, ttl=300, capacity=4096, clock=monotonic):
        self.ttl, self.capacity, self.clock = ttl, capacity, clock
        self.records: OrderedDict[str, Delivery] = OrderedDict()

    def prune(self):
        now = self.clock()
        while self.records:
            first = next(iter(self.records))
            if self.records[first].expires_at > now:
                break
            self.records.popitem(last=False)

    def register(self, chat_id, sender_id, recipient_id, client_message_id):
        self.prune()
        while len(self.records) >= self.capacity:
            self.records.popitem(last=False)
        delivery_id = str(uuid4())
        self.records[delivery_id] = Delivery(
            chat_id, sender_id, recipient_id, client_message_id,
            self.clock() + self.ttl,
        )
        return delivery_id

    def find(self, delivery_id):
        self.prune()
        return self.records.get(delivery_id)


delivery_receipts = DeliveryReceipts()


def get_active_chat(chat_id, account_id):
    with closing(get_db()) as db:
        return db.execute(
            """
            SELECT c.user_a, c.user_b FROM direct_chats AS c
            JOIN users AS a ON a.account_id = c.user_a AND a.is_active = 1
            JOIN users AS b ON b.account_id = c.user_b AND b.is_active = 1
            WHERE c.id = ? AND (c.user_a = ? OR c.user_b = ?)
            """,
            (chat_id, account_id, account_id),
        ).fetchone()


async def handle_ack(account_id, websocket, ack):
    delivery = delivery_receipts.find(ack.delivery_id)
    chat = None if delivery is None else get_active_chat(delivery.chat_id, account_id)
    # ID неизвестен, истёк или принадлежит другому получателю — один ответ.
    if (
        delivery is None
        or delivery.recipient_id != account_id
        or chat is None
        or delivery.sender_id not in (chat["user_a"], chat["user_b"])
    ):
        await websocket.send(json.dumps({"error": "ack_unavailable"}))
        return
    outgoing = json.dumps({
        "type": "delivered",
        "delivery_id": ack.delivery_id,
        "chat_id": delivery.chat_id,
        "client_message_id": delivery.client_message_id,
        "sender_id": delivery.sender_id,
        "recipient_id": account_id,
    })
    # Все текущие устройства отправителя получают один и тот же статус.
    await asyncio.gather(*(
        send_to_connection(delivery.sender_id, socket, outgoing)
        for socket in tuple(connections.get(delivery.sender_id, ()))
    ))


async def send_to_connection(account_id, websocket, message):
    try:
        # медленный клиент не должен навсегда тормозить отправку
        await asyncio.wait_for(websocket.send(message), timeout=5)
    except (ConnectionClosed, TimeoutError):
        remove_connection(account_id, websocket)  # сюда больше не отправляем
        await websocket.close(code=1011, reason="Delivery connection closed")


async def handler(websocket):
    # если заголовка нет, берём пустую строку
    authorization = websocket.request.headers.get("Authorization", "")
    # отделяем Bearer от самого JWT
    scheme, _, raw_token = authorization.partition(" ")

    # без токена или с другой схемой авторизации не пускаем
    if scheme.lower() != "bearer" or not raw_token:
        await websocket.close(code=1008, reason="Authentication required")
        return

    try:
        payload = verify_access_token(raw_token)  # проверяем JWT через AuthX
        user = get_current_user(payload=payload)  # аккаунт существует и активен
    except (AuthXException, HTTPException):
        await websocket.close(code=1008, reason="Invalid authentication")
        return

    account_id = user["account_id"]  # отправителя берём из JWT, а не из сообщения
    if not isinstance(payload.exp, datetime):  # токен должен иметь срок действия
        await websocket.close(code=1008, reason="Token expiration required")
        return
    # считаем сколько секунд осталось до истечения токена
    remaining = payload.exp.timestamp() - datetime.now(timezone.utc).timestamp()
    add_connection(account_id, websocket)  # запоминаем подключение

    try:
        # по истечении JWT отключаем даже молчащего клиента
        async with asyncio.timeout(max(0, remaining)):
            async for raw_message in websocket:  # ждём сообщения пока клиент на связи
                try:
                    payload = verify_access_token(raw_token)  # повторно проверяем токен
                    get_current_user(payload=payload)  # аккаунт могли заблокировать
                except (AuthXException, HTTPException):
                    await websocket.close(code=1008, reason="Invalid authentication")
                    return

                try:
                    if not isinstance(raw_message, str):  # бинарные сообщения не принимаем
                        raise ValueError("Text JSON required")
                    message = incoming_frame.validate_json(raw_message)
                except (ValidationError, ValueError):
                    # подробности ошибки могут содержать текст сообщения, их не отправляем
                    await websocket.send(json.dumps({"error": "invalid_message"}))
                    continue  # пропускаем плохое сообщение, соединение оставляем

                if isinstance(message, IncomingAck):
                    await handle_ack(account_id, websocket, message)
                    continue  # ack не должен попасть в рассылку текстовых сообщений

                chat = get_active_chat(message.chat_id, account_id)
                if chat is None:
                    # чужой диалог и несуществующий не различаем в ответе
                    await websocket.send(json.dumps({
                        "error": "chat_unavailable",
                        "client_message_id": message.client_message_id,
                    }))
                    continue

                recipient_id = chat["user_b"] if account_id == chat["user_a"] else chat["user_a"]
                delivery_id = delivery_receipts.register(
                    message.chat_id, account_id, recipient_id, message.client_message_id,
                )
                # Принято сервером: это ещё не подтверждение доставки или сохранения.
                await websocket.send(json.dumps({
                    "type": "accepted",
                    "delivery_id": delivery_id,
                    "client_message_id": message.client_message_id,
                    "chat_id": message.chat_id,
                }))

                outgoing = json.dumps({  # собираем сообщение для участников
                    "type": "message",
                    "delivery_id": delivery_id,
                    "client_message_id": message.client_message_id,
                    "chat_id": message.chat_id,
                    "sender_id": account_id,  # подменить отправителя клиент не сможет
                    "text": message.text,
                }, ensure_ascii=False)  # русские буквы оставляем читаемыми
                targets = [  # снимок подключений двух участников перед отправкой
                    (member_id, socket)
                    for member_id in (chat["user_a"], chat["user_b"])
                    for socket in tuple(connections.get(member_id, ()))
                ]
                # отправляем всем их устройствам, включая устройство отправителя
                await asyncio.gather(*(
                    send_to_connection(member_id, socket, outgoing)
                    for member_id, socket in targets
                ))
    except TimeoutError:  # время действия JWT закончилось
        await websocket.close(code=1008, reason="Token expired")
    except ConnectionClosed:  # клиент отключился, это обычная ситуация
        pass
    finally:  # убираем подключение и при отключении, и при ошибке
        remove_connection(account_id, websocket)



async def main():
    # при прямом запуске сами создаём таблицы через lifespan приложения
    async with lifespan(aegis), serve(
        handler, "127.0.0.1", 8765,
        max_size=16 * 1024,
        max_queue=16,
        compression=None,
    ):
        print("WebSocket: ws://127.0.0.1:8765 (authenticated direct messages)")
        await asyncio.Future()  # держим сервер запущенным до остановки



if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nServer stopped")

