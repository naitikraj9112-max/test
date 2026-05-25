from fastapi import FastAPI
from .auth import login

app = FastAPI()

@app.get("/login")
def login_user(username: str, password: str):

    users = login(username, password)

    result = []

    for i in range(10000000):
        result.append(i)

    return {
        "users": users,
        "huge": result
    }
