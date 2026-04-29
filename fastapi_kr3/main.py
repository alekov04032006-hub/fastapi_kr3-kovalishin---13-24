import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, Security, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from passlib.context import CryptContext
from pydantic import BaseModel
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from database import get_db_connection, init_db

# ─── Env ────────────────────────────────────────────────────────────────────
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

MODE = os.getenv("MODE", "DEV").upper()
if MODE not in ("DEV", "PROD"):
    raise ValueError(f"Invalid MODE='{MODE}'. Allowed values: DEV, PROD")

DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "secret")

JWT_SECRET = os.getenv("JWT_SECRET", "super-secret-key-change-in-prod")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 30

# ─── Passlib ────────────────────────────────────────────────────────────────
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ─── In-memory fake DB (tasks 6.x / 7.x) ───────────────────────────────────
# { username: UserInDB }
fake_users_db: dict = {}

# ─── Pydantic models ────────────────────────────────────────────────────────

class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str
    role: str = "user"   # admin | user | guest

class TodoCreate(BaseModel):
    title: str
    description: str

class TodoUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None

# ─── Rate limiter ────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)

# ─── FastAPI init ────────────────────────────────────────────────────────────
# Disable built-in docs; we'll serve them manually in DEV
app = FastAPI(
    title="KR3 FastAPI",
    docs_url=None,
    redoc_url=None,
    openapi_url=None if MODE == "PROD" else None,  # always None – served custom
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Initialise SQLite on startup
@app.on_event("startup")
def startup():
    init_db()

# ─── Helpers ─────────────────────────────────────────────────────────────────
security = HTTPBasic()

def _unauthorized(msg: str = "Invalid credentials") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=msg,
        headers={"WWW-Authenticate": "Basic"},
    )

# ─── Task 6.2 – auth dependency ──────────────────────────────────────────────
def auth_user(credentials: HTTPBasicCredentials = Depends(security)) -> UserInDB:
    username = credentials.username
    password = credentials.password

    # Find user using secrets.compare_digest to prevent timing attacks
    found: Optional[UserInDB] = None
    for stored_name, stored_user in fake_users_db.items():
        if secrets.compare_digest(stored_name.encode(), username.encode()):
            found = stored_user
            break

    if found is None:
        raise _unauthorized()

    if not pwd_context.verify(password, found.hashed_password):
        raise _unauthorized()

    return found

# ─── Task 6.1 / 6.2 – /login (Basic Auth) ────────────────────────────────────
@app.get("/login", tags=["Auth"])
def login(user: UserInDB = Depends(auth_user)):
    return {"message": f"Welcome, {user.username}!"}

# ─── Task 6.2 – /register ────────────────────────────────────────────────────
@app.post("/register", tags=["Auth"])
def register(user: User):
    if user.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")
    hashed = pwd_context.hash(user.password)
    fake_users_db[user.username] = UserInDB(
        username=user.username,
        hashed_password=hashed,
    )
    return {"message": f"User '{user.username}' registered successfully"}

# ─── Task 6.3 – docs protection (DEV) / hiding (PROD) ───────────────────────
def _verify_docs_credentials(credentials: HTTPBasicCredentials = Depends(security)):
    ok_user = secrets.compare_digest(credentials.username.encode(), DOCS_USER.encode())
    ok_pass = secrets.compare_digest(credentials.password.encode(), DOCS_PASSWORD.encode())
    if not (ok_user and ok_pass):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )

if MODE == "DEV":
    @app.get("/docs", include_in_schema=False)
    def custom_docs(credentials: HTTPBasicCredentials = Depends(security)):
        _verify_docs_credentials(credentials)
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False)
    def custom_openapi(credentials: HTTPBasicCredentials = Depends(security)):
        _verify_docs_credentials(credentials)
        return get_openapi(title=app.title, version="1.0.0", routes=app.routes)

else:  # PROD – return 404 for all doc endpoints
    @app.get("/docs", include_in_schema=False)
    @app.get("/openapi.json", include_in_schema=False)
    @app.get("/redoc", include_in_schema=False)
    def hidden_docs():
        raise HTTPException(status_code=404)

# ─── Task 6.4 – JWT /login  ──────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str

def _create_jwt(data: dict, expires_delta: timedelta = timedelta(minutes=JWT_EXPIRE_MINUTES)) -> str:
    payload = data.copy()
    payload["exp"] = datetime.now(timezone.utc) + expires_delta
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def _decode_jwt(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_current_user_jwt(request: Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = auth_header.split(" ", 1)[1]
    payload = _decode_jwt(token)
    return payload.get("sub", "")

@app.post("/jwt/login", tags=["JWT Auth"])
@limiter.limit("5/minute")
def jwt_login(request: Request, body: LoginRequest):
    found: Optional[UserInDB] = None
    for stored_name, stored_user in fake_users_db.items():
        if secrets.compare_digest(stored_name.encode(), body.username.encode()):
            found = stored_user
            break

    if found is None:
        raise HTTPException(status_code=404, detail="User not found")

    if not pwd_context.verify(body.password, found.hashed_password):
        raise HTTPException(status_code=401, detail="Authorization failed")

    token = _create_jwt({"sub": found.username, "role": found.role})
    return {"access_token": token, "token_type": "bearer"}

# ─── Task 6.4 / 6.5 – /protected_resource ───────────────────────────────────
@app.get("/protected_resource", tags=["JWT Auth"])
def protected_resource(username: str = Depends(get_current_user_jwt)):
    return {"message": "Access granted", "user": username}

# ─── Task 6.5 – /jwt/register with rate limiting ─────────────────────────────
class RegisterRequest(BaseModel):
    username: str
    password: str
    role: str = "user"

@app.post("/jwt/register", tags=["JWT Auth"], status_code=201)
@limiter.limit("1/minute")
def jwt_register(request: Request, body: RegisterRequest):
    if body.role not in ("admin", "user", "guest"):
        raise HTTPException(status_code=400, detail="Invalid role. Choose: admin, user, guest")
    if body.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")
    hashed = pwd_context.hash(body.password)
    fake_users_db[body.username] = UserInDB(
        username=body.username,
        hashed_password=hashed,
        role=body.role,
    )
    return {"message": "New user created"}

# ─── Task 7.1 – RBAC ─────────────────────────────────────────────────────────
ROLE_PERMISSIONS = {
    "admin": {"create", "read", "update", "delete"},
    "user":  {"read", "update"},
    "guest": {"read"},
}

def require_permission(permission: str):
    def dependency(username: str = Depends(get_current_user_jwt)):
        user = fake_users_db.get(username)
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        allowed = ROLE_PERMISSIONS.get(user.role, set())
        if permission not in allowed:
            raise HTTPException(status_code=403, detail=f"Role '{user.role}' lacks '{permission}' permission")
        return user
    return dependency

@app.get("/resources", tags=["RBAC"])
def read_resources(user: UserInDB = Depends(require_permission("read"))):
    return {"message": f"Hello {user.username}, here are the resources.", "role": user.role}

@app.post("/resources", tags=["RBAC"])
def create_resource(user: UserInDB = Depends(require_permission("create"))):
    return {"message": f"{user.username} created a resource."}

@app.put("/resources/{{resource_id}}", tags=["RBAC"])
def update_resource(resource_id: int, user: UserInDB = Depends(require_permission("update"))):
    return {"message": f"{user.username} updated resource {resource_id}."}

@app.delete("/resources/{{resource_id}}", tags=["RBAC"])
def delete_resource(resource_id: int, user: UserInDB = Depends(require_permission("delete"))):
    return {"message": f"{user.username} deleted resource {resource_id}."}

# ─── Task 8.1 – SQLite /register ─────────────────────────────────────────────
class UserSQLite(BaseModel):
    username: str
    password: str

@app.post("/sqlite/register", tags=["SQLite"])
def sqlite_register(user: UserSQLite):
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (user.username, user.password),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")
    finally:
        conn.close()
    return {"message": "User registered successfully!"}

# ─── Task 8.2 – CRUD Todo ────────────────────────────────────────────────────
@app.post("/todos", tags=["Todos"], status_code=201)
def create_todo(todo: TodoCreate):
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO todos (title, description, completed) VALUES (?, ?, ?)",
            (todo.title, todo.description, False),
        )
        conn.commit()
        todo_id = cursor.lastrowid
    finally:
        conn.close()
    return {"id": todo_id, "title": todo.title, "description": todo.description, "completed": False}

@app.get("/todos/{todo_id}", tags=["Todos"])
def get_todo(todo_id: int):
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Todo not found")
    return dict(row)

@app.get("/todos", tags=["Todos"])
def list_todos():
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM todos").fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]

@app.put("/todos/{todo_id}", tags=["Todos"])
def update_todo(todo_id: int, todo: TodoUpdate):
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Todo not found")
        current = dict(row)
        new_title       = todo.title       if todo.title       is not None else current["title"]
        new_description = todo.description if todo.description is not None else current["description"]
        new_completed   = todo.completed   if todo.completed   is not None else current["completed"]
        conn.execute(
            "UPDATE todos SET title=?, description=?, completed=? WHERE id=?",
            (new_title, new_description, new_completed, todo_id),
        )
        conn.commit()
    finally:
        conn.close()
    return {"id": todo_id, "title": new_title, "description": new_description, "completed": new_completed}

@app.delete("/todos/{todo_id}", tags=["Todos"])
def delete_todo(todo_id: int):
    conn = get_db_connection()
    try:
        result = conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
        conn.commit()
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Todo not found")
    finally:
        conn.close()
    return {"message": f"Todo {todo_id} deleted successfully"}
