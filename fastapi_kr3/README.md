# Контрольная работа №3 — FastAPI

Проект охватывает задания **6.1 → 6.2 → 6.3 → 6.4 → 6.5 → 7.1 → 8.1 → 8.2**.

## Установка и запуск

```bash
# 1. Клонируйте репозиторий и перейдите в папку
git clone <url> && cd fastapi_kr3

# 2. Создайте и активируйте виртуальное окружение
python -m venv .venv
source .venv/bin/activate        # Linux/macOS
.venv\Scripts\activate           # Windows

# 3. Установите зависимости
pip install -r requirements.txt

# 4. Создайте файл окружения
cp .env.example .env
# При необходимости отредактируйте .env

# 5. Запустите приложение
uvicorn main:app --reload
```

Приложение будет доступно на http://127.0.0.1:8000

---

## Переменные окружения (`.env`)

| Переменная     | Описание                                      | По умолчанию |
|----------------|-----------------------------------------------|--------------|
| `MODE`         | Режим: `DEV` или `PROD`                       | `DEV`        |
| `DOCS_USER`    | Логин для `/docs` (только DEV)                | `admin`      |
| `DOCS_PASSWORD`| Пароль для `/docs` (только DEV)               | `secret`     |
| `JWT_SECRET`   | Секрет для подписи JWT                        | `super-secret-key-change-in-prod` |

---

## Тестирование эндпоинтов

### 6.1 / 6.2 — Basic Auth

```bash
# Регистрация пользователя
curl -X POST http://localhost:8000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"pass123"}'

# Успешный логин
curl -u alice:pass123 http://localhost:8000/login

# Неверный пароль → 401
curl -u alice:wrongpass http://localhost:8000/login
```

### 6.3 — DEV/PROD документация

```bash
# DEV-режим: открыть /docs с паролем
curl -u admin:secret http://localhost:8000/docs

# PROD-режим: /docs возвращает 404
curl http://localhost:8000/docs
```

### 6.4 / 6.5 — JWT

```bash
# Регистрация с ролью
curl -X POST http://localhost:8000/jwt/register \
  -H "Content-Type: application/json" \
  -d '{"username":"bob","password":"qwerty","role":"admin"}'

# Логин → получить токен
TOKEN=$(curl -s -X POST http://localhost:8000/jwt/login \
  -H "Content-Type: application/json" \
  -d '{"username":"bob","password":"qwerty"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# Защищённый ресурс
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/protected_resource
```

### 7.1 — RBAC

```bash
# Чтение доступно всем аутентифицированным
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/resources

# Создание — только admin
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8000/resources

# Удаление — только admin
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:8000/resources/1
```

### 8.1 — SQLite /register

```bash
curl -X POST http://localhost:8000/sqlite/register \
  -H "Content-Type: application/json" \
  -d '{"username":"test_user","password":"12345"}'
```

### 8.2 — CRUD Todo

```bash
# Создать
curl -X POST http://localhost:8000/todos \
  -H "Content-Type: application/json" \
  -d '{"title":"Buy groceries","description":"Milk, eggs, bread"}'

# Получить по ID
curl http://localhost:8000/todos/1

# Список всех
curl http://localhost:8000/todos

# Обновить
curl -X PUT http://localhost:8000/todos/1 \
  -H "Content-Type: application/json" \
  -d '{"completed":true}'

# Удалить
curl -X DELETE http://localhost:8000/todos/1
```

---

## Структура проекта

```
.
├── main.py          # Все эндпоинты (6.1–8.2)
├── database.py      # Подключение к SQLite и init_db()
├── requirements.txt
├── .env.example
├── .env             # (не публикуется — в .gitignore)
└── README.md
```
