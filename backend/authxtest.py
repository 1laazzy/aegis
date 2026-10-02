from fastapi import FastAPI, Depends, HTTPException
from authx import AuthX, AuthXConfig
aegis=FastAPI()
config=(
    JWT_SECRET_KEY="askjd33125HJSDAm1231"
    JWT_TOKEN_LOCATION=["headers"]
)


auth=AuthX(config=config)

auth.handle_errors(aegis)
@aegis.post("/login")
def login(username: str, password: str):
    if username == "test" and password == "test":
        token = auth.create_access_token(uid=username)
        return {"access_token": token}
    raise HTTPException(401, detail="Invalid credentials")

@aegis.get("/protected", dependencies=[Depends(auth.access_token_required)])
def protected():
    return {"message": "Hello World"}