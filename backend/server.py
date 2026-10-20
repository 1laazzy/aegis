import asyncio
import os
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from authx import AuthX, AuthXConfig
from authx.schema import TokenPayload
from pydantic import BaseModel, Field, field_validator
from fastapi import FastAPI, Depends, HTTPException, Form, Request, WebSocket
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from websockets.asyncio.server import serve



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
    # Ошибки Pydantic могут содержать исходный пароль в поле input.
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



# Заготовки учёта WebSocket-подключений; пока не подключены к handler.


connections: dict[str, set[WebSocket]] = {}

def add_connection(account_id, websocket):
    connections.setdefault(account_id, set()).add(websocket)


def remove_connection(account_id, websocket):
    sockets = connections.get(account_id)

    if sockets is None:
        return

    sockets.discard(websocket)

    if not sockets:
        connections.pop(account_id, None)

async def handler(websocket):
    # До проверки JWT и участия в диалоге принимать переписку нельзя.
    await websocket.close(
        code=1008,
        reason="Messaging is not available yet",
    )


async def main():
    async with serve(
        handler, "127.0.0.1", 8765,
        max_size=16 * 1024,
        max_queue=16,
        compression=None,
    ):
        print("WebSocket prototype: connections are rejected until authentication is implemented")
        await asyncio.Future()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nServer stopped")
