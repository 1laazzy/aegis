from uuid import uuid4
from authx.schema import TokenPayload
import os
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import timedelta
from pathlib import Path
from pydantic import BaseModel, Field, field_validator
from fastapi import FastAPI, Depends, HTTPException, Form
from pydantic import BaseModel
from authx import AuthX, AuthXConfig
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError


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
                CREATE UNIQUE INDEX IF NOT EXISTS users_account_id_unique
                ON users(account_id)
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


def get_current_user(
    payload: TokenPayload = Depends(auth.access_token_required),):
    with closing(get_db()) as db:
        user = db.execute(
            """
            SELECT account_id, login, is_active
            FROM users
            WHERE account_id = ?
            """,
            (payload.sub,),
        ).fetchone()

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Аккаунт не найден. Войдите заново",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="Аккаунт заблокирован",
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
    password: str = Form(min_length=3, max_length=128),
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
    stored_hash = (user["password_hash"] if user is not None else dummy_hash)

    try:
        ph.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        raise HTTPException(
            status_code=401,
            detail="Неверный логин или пароль",
        )

    if user is None or not user["is_active"]:
        raise HTTPException(
            status_code=401,
            detail="Неверный логин или пароль",
            headers={"WWW-Authenticate": "Bearer"},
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
        "login": user["login"],}