# bot_bd_message — бот-логгер сообщений (MAX Messenger)

Защищённый бот для мессенджера MAX, который логирует входящие сообщения в базу данных. Реализован с упором на безопасность: строгая валидация всех входных данных, асинхронная работа с БД и сопутствующий FastAPI-сервис.

## Файлы проекта

- `bot.py` — точка входа: бот на `maxapi` (MAX Messenger), приём событий, запись в БД, FastAPI-приложение (uvicorn).
- `database.py` — асинхронное подключение и сессии SQLAlchemy (async), объект `db`.
- `models.py` — модели данных (сообщения/пользователи).
- `validators.py` — набор валидаторов: `validate_id`, `validate_string`, `validate_username`, `validate_chat_type`, `validate_message_type`, `validate_mime_type`, `validate_file_size`, `validate_timestamp`, `validate_boolean`, `validate_message_id` и др.
- `security.py` — функции безопасности/защиты.
- `pars_name.py` — вспомогательный скрипт разбора/импорта имён (pandas + SQLAlchemy).
- `config.py` — конфигурация через `.env`.

## Технологии

maxapi, SQLAlchemy (async, `AsyncSession`), aiohttp, FastAPI + Uvicorn, python-dotenv, pandas.

## Запуск

```bash
pip install maxapi sqlalchemy[asyncio] aiohttp fastapi uvicorn python-dotenv pandas
# настройте .env (токен MAX, строка подключения к БД)
python bot.py
```

## Замечания

- Акцент проекта — безопасность: каждое поле события проходит валидацию перед сохранением.
- Конфигурацию и строку подключения к БД храните в `.env`.


## Зависимости

Зависимости проекта вынесены в `requirements.txt`. Установка:

```bash
pip install -r requirements.txt
```
