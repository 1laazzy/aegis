import os
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import timedelta
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException, Form
from pydantic import BaseModel
from authx import AuthX, AuthXConfig
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError


DB_PATH = Path(__file__).resolve().parent / "aegis.db"

ph = PasswordHasher()

# Используется для проверки, когда логин не найден.
dummy_hash = ph.hash("unused-dummy-password")


# Поля JSON-запроса для регистрации.
class RegistrationRequest(BaseModel):
    username_reg: str
    password_reg: str


def get_db():
    return sqlite3.connect(DB_PATH)


@asynccontextmanager
async def lifespan(app: FastAPI):
    with closing(get_db()) as db:
        with db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    login TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL
                )
            """)

    yield


aegis = FastAPI(lifespan=lifespan)

config = AuthXConfig(
    JWT_SECRET_KEY=os.environ["JWT_SECRET_KEY"],
    JWT_TOKEN_LOCATION=["headers"],
    JWT_ACCESS_TOKEN_EXPIRES=timedelta(minutes=30),
)

auth = AuthX(config=config)
auth.handle_errors(aegis)


@aegis.post("/registration", status_code=201)
def registration(data: RegistrationRequest):
    username = data.username_reg.strip()
    password = data.password_reg

    if not username or not password:
        raise HTTPException(
            status_code=400,
            detail="Логин и пароль не могут быть пустыми",
        )

    password_hash = ph.hash(password)

    with closing(get_db()) as db:
        try:
            with db:
                db.execute(
                    """
                    INSERT INTO users (login, password_hash)
                    VALUES (?, ?)
                    """,
                    (username, password_hash),
                )
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=409,
                detail="Логин уже занят",
            )

    return {"message": "Пользователь зарегистрирован"}


@aegis.post("/login")
def login(
    username: str = Form(),
    password: str = Form(),
):
    username = username.strip()

    with closing(get_db()) as db:
        user = db.execute(
            """
            SELECT login, password_hash
            FROM users
            WHERE login = ?
            """,
            (username,),
        ).fetchone()

    stored_hash = user[1] if user is not None else dummy_hash

    try:
        ph.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        raise HTTPException(
            status_code=401,
            detail="Неверный логин или пароль",
        )

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Неверный логин или пароль",
        )

    token = auth.create_access_token(uid=user[0])

    return {
        "access_token": token,
        "token_type": "bearer",
    }


@aegis.get(
    "/protected",
    dependencies=[Depends(auth.access_token_required)],
)
def protected():
    return {"message": "Доступ разрешён"}