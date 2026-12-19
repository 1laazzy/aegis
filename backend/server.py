import sys
import base64
from hashlib import sha256
import secrets
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
import asyncio
import json
import os
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import timedelta, datetime, timezone
from pathlib import Path
from uuid import uuid4
from time import time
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




DATA_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
DB_PATH = DATA_DIR / "aegis.db"

ph = PasswordHasher()


dummy_hash = ph.hash("unused-dummy-password")



class RegistrationRequest(BaseModel):
    username_reg: str = Field(
        min_length=3,
        max_length=32,
        pattern=r"^[A-Za-z0-9_]+$",
    )
    password_reg: str = Field(
        min_length=8,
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
            db.execute("BEGIN IMMEDIATE")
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
            if "discoverable" not in {row["name"] for row in db.execute("PRAGMA table_info(users)")}:
                db.execute("ALTER TABLE users ADD COLUMN discoverable INTEGER NOT NULL DEFAULT 1 CHECK (discoverable IN (0, 1))")
            db.execute("""
                CREATE TABLE IF NOT EXISTS chat_invites (
                    owner_id TEXT PRIMARY KEY REFERENCES users(account_id),
                    token_hash TEXT NOT NULL UNIQUE,
                    expires_at INTEGER NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS public_keys (
                    account_id TEXT PRIMARY KEY REFERENCES users(account_id),
                    card TEXT NOT NULL,
                    signature TEXT NOT NULL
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

            db.execute("""
                CREATE TABLE IF NOT EXISTS message_queue (
                    delivery_id TEXT PRIMARY KEY,
                    chat_id INTEGER NOT NULL REFERENCES direct_chats(id),
                    sender_id TEXT NOT NULL REFERENCES users(account_id),
                    recipient_id TEXT NOT NULL REFERENCES users(account_id),
                    client_message_id TEXT NOT NULL,
                    wire TEXT,
                    wire_hash TEXT NOT NULL,
                    delivered_at INTEGER,
                    UNIQUE (chat_id, sender_id, client_message_id)
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS queue_recipient ON message_queue (recipient_id) WHERE wire IS NOT NULL")
            db.execute("CREATE INDEX IF NOT EXISTS queue_receipts ON message_queue (sender_id, delivered_at) WHERE delivered_at IS NOT NULL")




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


class KeyCard(BaseModel):
    model_config = ConfigDict(extra="forbid")
    card: str = Field(min_length=1624, max_length=1624)
    signature: str = Field(min_length=88, max_length=88)


@aegis.put("/keys/me")
def publish_keys(data: KeyCard, user=Depends(get_current_user)):
    account = user["account_id"]
    try:
        card = base64.b64decode(data.card, validate=True)
        signature = base64.b64decode(data.signature, validate=True)
        MLKEM768PublicKey.from_public_bytes(card[32:])
        Ed25519PublicKey.from_public_bytes(card[:32]).verify(
            signature, b"AegisCard1:" + account.encode() + card
        )
    except (ValueError, InvalidSignature):
        raise HTTPException(422, "Некорректный ключ или подпись") from None
    canonical = base64.b64encode(card).decode()
    with closing(get_db()) as db, db:
        db.execute(
            "INSERT INTO public_keys VALUES (?, ?, ?) ON CONFLICT(account_id) DO NOTHING",
            (account, canonical, data.signature),
        )
        saved = db.execute("SELECT card FROM public_keys WHERE account_id=?", (account,)).fetchone()
        if saved["card"] != canonical:
            raise HTTPException(409, "Аккаунт уже привязан к другому ключу")
    return {"ok": True}


@aegis.get("/keys/{peer_id}")
def peer_keys(peer_id: str, user=Depends(get_current_user)):
    pair = sorted((user["account_id"], peer_id))
    with closing(get_db()) as db:
        row = db.execute("""
            SELECT k.card, k.signature FROM public_keys k
            JOIN users u ON u.account_id=k.account_id
            WHERE k.account_id=? AND u.is_active=1
              AND EXISTS (SELECT 1 FROM direct_chats WHERE user_a=? AND user_b=?)
        """, (peer_id, *pair)).fetchone()
    if row is None:
        raise HTTPException(404, "Ключ недоступен")
    return dict(row)


@aegis.get("/contacts")
def find_contact(login: str, user=Depends(get_current_user)):
    with closing(get_db()) as db:
        row = db.execute(
            "SELECT account_id FROM users WHERE login=? AND is_active=1 AND discoverable=1", (login,)
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Пользователь не найден")
    return dict(row)


class RenameAccount(BaseModel):
    login: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=1, max_length=128)


@aegis.patch("/account/login")
def rename_account(data: RenameAccount, user=Depends(get_current_user)):
    account = user["account_id"]
    with closing(get_db()) as db, db:
        row = db.execute("SELECT password_hash FROM users WHERE account_id=?", (account,)).fetchone()
        try:
            ph.verify(row["password_hash"], data.password)
        except (VerificationError, InvalidHashError):
            raise HTTPException(403, "Неверный пароль") from None
        try:
            updated = db.execute(
                "UPDATE users SET login=? WHERE account_id=? AND is_active=1 AND password_hash=?",
                (data.login, account, row["password_hash"]),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Логин занят") from None
        if not updated.rowcount:
            raise HTTPException(401, "Войдите заново")
    return {"login": data.login, "account_id": account}


@aegis.get("/direct-chats")
def list_chats(user=Depends(get_current_user)):
    account = user["account_id"]
    with closing(get_db()) as db:
        rows = db.execute("""
            SELECT d.id AS chat_id, u.account_id AS peer_id, u.login
            FROM direct_chats d
            JOIN users u ON u.account_id = CASE WHEN d.user_a=? THEN d.user_b ELSE d.user_a END
            WHERE (d.user_a=? OR d.user_b=?) AND u.is_active=1
            ORDER BY d.id DESC
        """, (account, account, account)).fetchall()
    return [dict(row) for row in rows]


class PrivacySettings(BaseModel):
    discoverable: bool = Field(strict=True)


@aegis.get("/account/privacy")
def read_privacy(user=Depends(get_current_user)):
    with closing(get_db()) as db:
        row = db.execute("SELECT discoverable FROM users WHERE account_id=?", (user["account_id"],)).fetchone()
    return {"discoverable": bool(row["discoverable"])}


@aegis.patch("/account/privacy")
def update_privacy(data: PrivacySettings, user=Depends(get_current_user)):
    with closing(get_db()) as db, db:
        db.execute("UPDATE users SET discoverable=? WHERE account_id=?", (data.discoverable, user["account_id"]))
    return {"discoverable": data.discoverable}


def create_chat(db, user_a, user_b):
    db.execute(
        "INSERT INTO direct_chats (user_a, user_b) VALUES (?, ?) ON CONFLICT(user_a, user_b) DO NOTHING",
        (user_a, user_b),
    )
    return db.execute("SELECT id FROM direct_chats WHERE user_a=? AND user_b=?", (user_a, user_b)).fetchone()["id"]


@aegis.post("/invites", status_code=201)
def create_invite(user=Depends(get_current_user)):
    code = "aegis-" + secrets.token_urlsafe(24)
    expires_at = int(time()) + 86400
    with closing(get_db()) as db, db:
        db.execute(
            """INSERT INTO chat_invites (owner_id, token_hash, expires_at) VALUES (?, ?, ?)
               ON CONFLICT(owner_id) DO UPDATE SET token_hash=excluded.token_hash, expires_at=excluded.expires_at""",
            (user["account_id"], sha256(code.encode()).hexdigest(), expires_at),
        )
    return {"code": code, "expires_at": expires_at}


class InviteCode(BaseModel):
    code: str = Field(pattern=r"^aegis-[A-Za-z0-9_-]{32}$")


@aegis.post("/invites/redeem")
def redeem_invite(data: InviteCode, user=Depends(get_current_user)):
    account = user["account_id"]
    with closing(get_db()) as db, db:
        invite = db.execute(
            """DELETE FROM chat_invites WHERE token_hash=? AND expires_at>?
               AND owner_id<>? AND owner_id IN (SELECT account_id FROM users WHERE is_active=1)
               RETURNING owner_id""",
            (sha256(data.code.encode()).hexdigest(), int(time()), account),
        ).fetchone()
        if invite is None:
            raise HTTPException(404, "Приглашение недоступно")
        peer = db.execute("SELECT login FROM users WHERE account_id=?", (invite["owner_id"],)).fetchone()
        chat = create_chat(db, *sorted((account, invite["owner_id"])))
    return {"chat_id": chat, "peer_id": invite["owner_id"], "login": peer["login"]}


@aegis.post("/direct-chats/{peer_id}")
def open_direct_chat(peer_id: str, user=Depends(get_current_user)):
    account = user["account_id"]
    if account == peer_id:
        raise HTTPException(400, "Выбери другого пользователя")
    pair = sorted((account, peer_id))
    with closing(get_db()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        peer = db.execute(
            """SELECT 1 FROM users WHERE account_id=? AND is_active=1
               AND (discoverable=1 OR EXISTS (SELECT 1 FROM direct_chats WHERE user_a=? AND user_b=?))""",
            (peer_id, *pair),
        ).fetchone()
        if peer is None:
            raise HTTPException(404, "Пользователь не найден")
        return {"chat_id": create_chat(db, *pair)}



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

    @field_validator("text")
    @classmethod
    def validate_envelope(cls, value):
        prefix = "AEGIS1."
        if not value.startswith(prefix):
            raise ValueError("Требуется зашифрованный пакет")
        raw = base64.b64decode(value[len(prefix):], validate=True)
        if not 1181 <= len(raw) <= 2980:
            raise ValueError("Некорректный размер пакета")
        return value


class IncomingAck(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    type: Literal["ack"]
    delivery_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )


incoming_frame = TypeAdapter(IncomingMessage | IncomingAck)


QUEUE_LIMIT = 500
RECEIPT_RETENTION = 7 * 86400


def queue_message(message, sender, recipient):
    digest = sha256(message.text.encode()).hexdigest()
    with closing(get_db()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM message_queue WHERE delivered_at < ?", (int(time()) - RECEIPT_RETENTION,))
        row = db.execute(
            "SELECT * FROM message_queue WHERE chat_id=? AND sender_id=? AND client_message_id=?",
            (message.chat_id, sender, message.client_message_id),
        ).fetchone()
        if row is not None:
            return (row, None) if row["wire_hash"] == digest else (None, "message_id_conflict")
        pending = db.execute(
            "SELECT count(*) FROM message_queue WHERE recipient_id=? AND wire IS NOT NULL",
            (recipient,),
        ).fetchone()[0]
        if pending >= QUEUE_LIMIT:
            return None, "queue_full"
        delivery_id = str(uuid4())
        row = db.execute(
            """INSERT INTO message_queue (delivery_id, chat_id, sender_id, recipient_id,
                                          client_message_id, wire, wire_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *""",
            (delivery_id, message.chat_id, sender, recipient, message.client_message_id,
             message.text, digest),
        ).fetchone()
        return row, None


def delivery_frame(row, kind):
    result = {"type": kind, "delivery_id": row["delivery_id"], "chat_id": row["chat_id"],
              "client_message_id": row["client_message_id"]}
    if kind == "message":
        result.update(sender_id=row["sender_id"], text=row["wire"])
    elif kind == "delivered":
        result.update(sender_id=row["sender_id"], recipient_id=row["recipient_id"])
    return json.dumps(result, ensure_ascii=False)


async def replay_inbox(account, websocket):
    with closing(get_db()) as db:
        rows = db.execute(
            """SELECT q.* FROM message_queue q
               JOIN users s ON s.account_id=q.sender_id AND s.is_active=1
               WHERE q.recipient_id=? AND q.wire IS NOT NULL ORDER BY q.rowid""",
            (account,),
        ).fetchall()
        receipts = db.execute(
            """SELECT * FROM message_queue WHERE sender_id=? AND delivered_at>=?
               ORDER BY delivered_at DESC LIMIT 500""",
            (account, int(time()) - RECEIPT_RETENTION),
        ).fetchall()
    for row in receipts:
        await asyncio.wait_for(websocket.send(delivery_frame(row, "delivered")), timeout=5)
    for row in rows:
        await asyncio.wait_for(websocket.send(delivery_frame(row, "message")), timeout=5)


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
    with closing(get_db()) as db, db:
        delivery = db.execute(
            """UPDATE message_queue SET wire=NULL, delivered_at=COALESCE(delivered_at, ?)
               WHERE delivery_id=? AND recipient_id=?
                 AND EXISTS (SELECT 1 FROM users WHERE account_id=sender_id AND is_active=1)
               RETURNING *""",
            (int(time()), ack.delivery_id, account_id),
        ).fetchone()
    if delivery is None:
        await websocket.send(json.dumps({"error": "ack_unavailable"}))
        return
    outgoing = delivery_frame(delivery, "delivered")
    # Все текущие устройства отправителя получают один и тот же статус.
    await asyncio.gather(*(
        send_to_connection(delivery["sender_id"], socket, outgoing)
        for socket in tuple(connections.get(delivery["sender_id"], ()))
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
            await replay_inbox(account_id, websocket)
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
                row, error = queue_message(message, account_id, recipient_id)
                if error:
                    await websocket.send(json.dumps({"error": error, "chat_id": message.chat_id,
                                                     "client_message_id": message.client_message_id}))
                    continue
                await websocket.send(delivery_frame(row, "accepted"))
                if row["wire"] is None:
                    await websocket.send(delivery_frame(row, "delivered"))
                    continue
                outgoing = delivery_frame(row, "message")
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

