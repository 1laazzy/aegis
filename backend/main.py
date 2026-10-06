from fastapi import FastAPI, Depends, HTTPException, Form
from authx import AuthX, AuthXConfig

aegis = FastAPI()

users = {
    "lazy": "test",
    "w1scl": "12345",
    "admin": "qwerty",
    "root.eben52": "admin"
}


config = AuthXConfig(
    JWT_SECRET_KEY="12313",  
    JWT_TOKEN_LOCATION=["headers"]
)

auth = AuthX(config=config)
auth.handle_errors(aegis)

@aegis.post("/login")
def login(username: str= Form(),
    password: str = Form()
):
    user_exists = username in users
    password_matches = (
        user_exists
        and users[username] ==password
    )
    if not password_matches:
        raise HTTPException(
            status_code=401,
            detail="LOGIN_CHECK_FAILED"
        )

    token = auth.create_access_token(uid=username)
    return {"access_token": token, "token_type": "bearer"}

@aegis.post("/registration")
def regisration(username_reg: str= Form(),
    password_reg: str = Form()
):
    if not username_reg.strip() or not password_reg:
        raise HTTPException(status_code=400, detail="Password or login can't be empty")
    if username_reg in users:
        raise HTTPException(status_code=409,detail="Username is taken")
    users[username_reg] = password_reg
    return {"message": "User registered"}


@aegis.get("/protected", dependencies=[Depends(auth.access_token_required)])
def protected():
    return {"message": "Hello World"}
