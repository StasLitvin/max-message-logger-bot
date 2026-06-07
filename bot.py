"""
Защищённый бот-логгер для MAX Messenger
"""
import asyncio
import os
from datetime import datetime, timezone
from maxapi import Bot, Dispatcher
from maxapi.types import MessageCreated, Command
from typing import Optional, List, Dict
from database import db
import aiohttp
import json
import uvicorn
from fastapi import FastAPI
import traceback
import time

from sqlalchemy import select, func, text
from sqlalchemy.ext.asyncio import AsyncSession

from validators import (
    validate_id, validate_string, validate_username,
    validate_chat_type, validate_message_type, validate_mime_type,
    validate_file_size, validate_timestamp, validate_boolean,
    validate_message_id,
    ValidationError, SecurityError, validate_url, validate_file_path, sanitize_filename
)

from security import RateLimiter, SecurityLogger, hash_token

try:
    from maxapi.exceptions import MaxAPIException
except ImportError:
    MaxAPIException = Exception

import config

app = FastAPI()

ADMIN_USER_ID = config.ADMIN_USER_ID
SYNC_INTERVAL = config.SYNC_INTERVAL
MAX_API_BASE_URL = config.MAX_API_BASE_URL
MAX_FILE_SIZE = config.MAX_FILE_SIZE

API_RETRY_MAX_ATTEMPTS = getattr(config, 'API_RETRY_MAX_ATTEMPTS', 10)
API_RETRY_INITIAL_DELAY = getattr(config, 'API_RETRY_INITIAL_DELAY', 2.0)
API_RETRY_MAX_DELAY = getattr(config, 'API_RETRY_MAX_DELAY', 120.0)
API_RETRY_BACKOFF_FACTOR = getattr(config, 'API_RETRY_BACKOFF_FACTOR', 2.0)

processed_chats = set()

rate_limiter = RateLimiter(
    max_requests=config.RATE_LIMIT_REQUESTS,
    window_seconds=config.RATE_LIMIT_WINDOW
)
security_logger = SecurityLogger()

try:
    from PIL import Image
except ImportError:
    print("ВНИМАНИЕ: Pillow не установлен. Конвертация WebP->JPG недоступна.")
    Image = None

bot = Bot(config.BOT_TOKEN)
dp = Dispatcher()

if config.DOWNLOAD_MEDIA:
    os.makedirs(config.MEDIA_FOLDER, mode=0o755, exist_ok=True)

async def db_fetch(query_str: str, params: dict = None) -> list:
    """Выполнить SELECT через SQLAlchemy session, вернуть список строк"""
    try:
        async with db.session() as session:
            result = await session.execute(text(query_str), params or {})
            return result.fetchall()
    except Exception as e:
        print(f"[db_fetch] Ошибка: {e}")
        traceback.print_exc()
        return []

async def db_fetchrow(query_str: str, params: dict = None):
    """Выполнить SELECT через SQLAlchemy session, вернуть одну строку"""
    try:
        async with db.session() as session:
            result = await session.execute(text(query_str), params or {})
            return result.fetchone()
    except Exception as e:
        print(f"[db_fetchrow] Ошибка: {e}")
        traceback.print_exc()
        return None

async def db_execute(query_str: str, params: dict = None):
    """Выполнить запрос через SQLAlchemy session"""
    try:
        async with db.session() as session:
            async with session.begin():
                await session.execute(text(query_str), params or {})
    except Exception as e:
        print(f"[db_execute] Ошибка: {e}")
        traceback.print_exc()

def admin_only(func):
    """Декоратор: команда доступна только админу"""

    async def wrapper(event: MessageCreated):
        try:
            sender = getattr(event.message, 'sender', None) or getattr(event, 'from_user', None)
            user_id = getattr(sender, 'user_id', None) if sender else None

            if not user_id:
                print("Не удалось определить user_id")
                return

            try:
                user_id = validate_id(user_id, "user_id")
            except ValidationError as e:
                print(f"Невалидный user_id: {e}")
                return

            if user_id != ADMIN_USER_ID:
                print(f"ДОСТУП ЗАПРЕЩЁН: user_id={user_id} пытался использовать команду")
                await security_logger.log_suspicious_activity(
                    user_id=user_id,
                    action="UNAUTHORIZED_COMMAND_ATTEMPT",
                    details=f"Command: {func.__name__}",
                    severity="WARNING"
                )
                return

            return await func(event)

        except Exception as e:
            print(f"Ошибка в admin_only: {e}")
            traceback.print_exc()

    return wrapper

def format_size(size_bytes: int) -> str:
    """Форматирование размера файла"""
    if size_bytes is None:
        return "неизвестен"
    if size_bytes < 1024:
        return f"{size_bytes} Б"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} КБ"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} МБ"
    else:
        return f"{size_bytes / (1024 * 1024 * 1024):.2f} ГБ"

def escape_ilike(value: str) -> str:
    """Экранирование спецсимволов для ILIKE"""
    return (
        value
        .replace('\\', '\\\\')
        .replace('%', '\\%')
        .replace('_', '\\_')
    )

async def convert_webp_to_jpg(file_path: str) -> str:
    """Конвертация WebP в JPG"""
    try:
        if not Image or not file_path or not file_path.endswith('.webp'):
            return file_path

        try:
            file_path = validate_file_path(file_path, config.MEDIA_FOLDER)
        except SecurityError as e:
            print(f"SECURITY: {e}")
            return file_path

        jpg_path = file_path.replace('.webp', '.jpg')

        with Image.open(file_path) as img:
            if img.mode in ('RGBA', 'LA', 'P'):
                rgb_img = Image.new('RGB', img.size, (255, 255, 255))
                if img.mode == 'RGBA':
                    rgb_img.paste(img, mask=img.split()[-1])
                else:
                    rgb_img.paste(img)
                rgb_img.save(jpg_path, 'JPEG', quality=95, optimize=True)
            else:
                img.convert('RGB').save(jpg_path, 'JPEG', quality=95, optimize=True)

        os.remove(file_path)
        print(f"Конвертировано: WebP -> {os.path.basename(jpg_path)}")
        return jpg_path

    except Exception as e:
        print(f"Ошибка конвертации: {e}")
        return file_path

async def download_file(
        file_url: str,
        file_token: str,
        file_type: str,
        file_size: int = None,
        mime_type: str = None
) -> str:
    """Безопасное скачивание медиафайла"""
    try:
        try:
            file_url = validate_url(file_url)
            if not file_url:
                return None
        except ValidationError as e:
            print(f"Невалидный URL: {e}")
            return None

        try:
            if file_size:
                file_size = validate_file_size(file_size, MAX_FILE_SIZE)
        except ValidationError as e:
            print(f"Файл слишком большой: {e}")
            return None

        try:
            if mime_type:
                mime_type = validate_mime_type(mime_type)
        except ValidationError as e:
            print(f"Невалидный MIME тип: {e}")
            mime_type = None

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        mime_to_ext = {
            'image/jpeg': 'jpg',
            'image/png': 'png',
            'image/gif': 'gif',
            'image/webp': 'webp',
            'application/pdf': 'pdf',
            'video/mp4': 'mp4',
            'audio/mpeg': 'mp3',
            'audio/ogg': 'ogg'
        }

        extension = mime_to_ext.get(mime_type, 'jpg' if file_type == 'photo' else 'bin')

        try:
            extension = sanitize_filename(f"file.{extension}").split('.')[-1]
        except ValidationError as e:
            print(f"Невалидное расширение: {e}")
            extension = 'bin'

        token_short = hash_token(file_token or file_url, length=10)
        file_type = sanitize_filename(file_type)[:20]

        filename = f"{file_type}_{timestamp}_{token_short}.{extension}"
        filename = sanitize_filename(filename)

        full_path = os.path.join(config.MEDIA_FOLDER, filename)

        try:
            full_path = validate_file_path(full_path, config.MEDIA_FOLDER)
        except SecurityError as e:
            print(f"SECURITY: {e}")
            return None

        timeout = aiohttp.ClientTimeout(total=300)

        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(file_url) as resp:
                if resp.status != 200:
                    print(f"Ошибка скачивания: HTTP {resp.status}")
                    return None

                content_length = resp.headers.get('Content-Length')
                if content_length:
                    try:
                        content_length = validate_file_size(int(content_length), MAX_FILE_SIZE)
                    except ValidationError as e:
                        print(f"{e}")
                        return None

                downloaded_size = 0
                with open(full_path, 'wb') as f:
                    async for chunk in resp.content.iter_chunked(8192):
                        downloaded_size += len(chunk)

                        if downloaded_size > MAX_FILE_SIZE:
                            print(f"Файл превысил максимальный размер")
                            os.remove(full_path)
                            return None

                        f.write(chunk)

                print(f"Скачано: {filename} ({format_size(downloaded_size)})")
                return full_path

    except asyncio.TimeoutError:
        print(f"Таймаут скачивания файла")
        return None
    except Exception as e:
        print(f"Ошибка скачивания: {e}")
        traceback.print_exc()
        return None

def parse_retry_after(headers) -> Optional[float]:
    """
    Извлечь значение Retry-After из заголовков ответа.
    Возвращает количество секунд или None.
    """
    retry_after = headers.get('Retry-After')
    if retry_after is None:
        return None
    try:
        return float(retry_after)
    except (ValueError, TypeError):
        return None

async def api_request_with_retry(
    method: str,
    url: str,
    headers: dict = None,
    params: dict = None,
    json_body: dict = None,
    timeout_seconds: int = 30,
    max_attempts: int = None,
    initial_delay: float = None,
    max_delay: float = None,
    backoff_factor: float = None,
    request_label: str = "API request"
) -> Optional[dict]:
    """
    Универсальная обёртка для HTTP-запросов с автоматическим retry при 429.

    Использует экспоненциальный backoff:
      delay = min(initial_delay * (backoff_factor ** attempt), max_delay)

    Если сервер вернул заголовок Retry-After — использует его значение.

    Возвращает dict {"status": int, "data": ..., "body": str} или None при полном провале.
    """
    max_attempts = max_attempts or API_RETRY_MAX_ATTEMPTS
    initial_delay = initial_delay or API_RETRY_INITIAL_DELAY
    max_delay = max_delay or API_RETRY_MAX_DELAY
    backoff_factor = backoff_factor or API_RETRY_BACKOFF_FACTOR

    timeout = aiohttp.ClientTimeout(total=timeout_seconds)

    for attempt in range(1, max_attempts + 1):
        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                request_kwargs = {
                    "headers": headers,
                    "params": params,
                }
                if json_body is not None:
                    request_kwargs["json"] = json_body

                http_method = method.upper()

                if http_method == "GET":
                    request_func = session.get
                elif http_method == "POST":
                    request_func = session.post
                elif http_method == "PUT":
                    request_func = session.put
                elif http_method == "DELETE":
                    request_func = session.delete
                elif http_method == "PATCH":
                    request_func = session.patch
                else:
                    print(f"[api_request_with_retry] Неизвестный метод: {method}")
                    return None

                async with request_func(url, **request_kwargs) as response:
                    status = response.status
                    body = await response.text()
                    resp_headers = response.headers

                    if status == 429:
                        retry_after = parse_retry_after(resp_headers)
                        delay = retry_after if retry_after else min(
                            initial_delay * (backoff_factor ** (attempt - 1)),
                            max_delay
                        )
                        print(
                            f"[429] {request_label} | "
                            f"Попытка {attempt}/{max_attempts} | "
                            f"Ожидание {delay:.1f}с | "
                            f"Ответ: {body[:200]}"
                        )
                        await asyncio.sleep(delay)
                        continue

                    try:
                        data = json.loads(body)
                    except (json.JSONDecodeError, ValueError):
                        data = body

                    return {"status": status, "data": data, "body": body}

        except asyncio.TimeoutError:
            delay = min(initial_delay * (backoff_factor ** (attempt - 1)), max_delay)
            print(
                f"[TIMEOUT] {request_label} | "
                f"Попытка {attempt}/{max_attempts} | "
                f"Ожидание {delay:.1f}с"
            )
            if attempt < max_attempts:
                await asyncio.sleep(delay)
                continue
            return None

        except aiohttp.ClientError as e:
            delay = min(initial_delay * (backoff_factor ** (attempt - 1)), max_delay)
            print(
                f"[CLIENT_ERROR] {request_label} | "
                f"Попытка {attempt}/{max_attempts} | "
                f"{e} | Ожидание {delay:.1f}с"
            )
            if attempt < max_attempts:
                await asyncio.sleep(delay)
                continue
            return None

        except Exception as e:
            print(f"[FATAL] {request_label} | {e}")
            traceback.print_exc()
            return None

    print(
        f"[EXHAUSTED] {request_label} | "
        f"Все {max_attempts} попыток исчерпаны"
    )
    return None

async def api_get_all_chats() -> list:
    """Получить список всех чатов через MAX API"""
    try:
        url = f"{MAX_API_BASE_URL}/chats"
        headers = {
            "Authorization": config.BOT_TOKEN,
            "Content-Type": "application/json"
        }

        result = await api_request_with_retry(
            method="GET",
            url=url,
            headers=headers,
            request_label="get_all_chats"
        )

        if not result:
            return []

        if result["status"] == 200:
            data = result["data"]
            chats = data.get('chats', data) if isinstance(data, dict) else data

            if not isinstance(chats, list):
                print(f"Неожиданный формат данных чатов")
                return []

            print(f"API: Получено {len(chats)} чатов")
            return chats
        else:
            print(f"API Ошибка получения чатов: {result['status']} - {result['body'][:200]}")
            return []

    except Exception as e:
        print(f"Исключение при получении чатов: {e}")
        traceback.print_exc()
        return []

async def api_get_chat_messages(chat_id: int, marker: str = None, count: int = 100) -> dict:
    """Получить сообщения чата через MAX API"""
    try:
        try:
            chat_id = validate_id(chat_id, "chat_id", allow_negative=True)
            count = min(count, 100)
            if count < 1:
                count = 1
        except ValidationError as e:
            print(f"Невалидные параметры: {e}")
            return None

        url = f"{MAX_API_BASE_URL}/messages"
        params = {
            "chat_id": chat_id,
            "count": count
        }

        if marker:
            marker = validate_string(marker, max_length=100, field_name="marker")
            if marker:
                params["from"] = marker

        headers = {
            "Authorization": config.BOT_TOKEN,
            "Content-Type": "application/json"
        }

        result = await api_request_with_retry(
            method="GET",
            url=url,
            headers=headers,
            params=params,
            request_label=f"get_chat_messages(chat={chat_id})"
        )

        if not result:
            return None

        if result["status"] == 200:
            return result["data"]
        else:
            print(f"API Ошибка получения сообщений: {result['status']} - {result['body'][:200]}")
            return None

    except Exception as e:
        print(f"Исключение при получении сообщений: {e}")
        traceback.print_exc()
        return None

async def api_get_chat_members(chat_id: int) -> list:
    """Получить участников чата через MAX API"""
    try:
        try:
            chat_id = validate_id(chat_id, "chat_id", allow_negative=True)
        except ValidationError as e:
            print(f"Невалидный chat_id: {e}")
            return []

        url = f"{MAX_API_BASE_URL}/chats/{chat_id}/members"
        headers = {
            "Authorization": config.BOT_TOKEN,
            "Content-Type": "application/json"
        }

        result = await api_request_with_retry(
            method="GET",
            url=url,
            headers=headers,
            request_label=f"get_chat_members(chat={chat_id})"
        )

        if not result:
            return []

        if result["status"] == 200:
            data = result["data"]
            members = data.get('members', data.get('users', data)) if isinstance(data, dict) else data

            if isinstance(members, list):
                print(f"API: Получено {len(members)} участников")
                return members
            return []
        else:
            print(f"API: Не удалось получить участников: {result['status']}")
            return []

    except Exception as e:
        print(f"Исключение при получении участников: {e}")
        return []

async def api_get_bot_membership(chat_id: int) -> Optional[dict]:
    """Получить информацию о членстве бота в чате через MAX API"""
    try:
        try:
            chat_id = validate_id(chat_id, "chat_id", allow_negative=True)
        except ValidationError as e:
            print(f"Невалидный chat_id: {e}")
            return None

        url = f"{MAX_API_BASE_URL}/chats/{chat_id}/members/me"
        headers = {
            "Authorization": config.BOT_TOKEN,
            "Content-Type": "application/json"
        }

        result = await api_request_with_retry(
            method="GET",
            url=url,
            headers=headers,
            request_label=f"get_bot_membership(chat={chat_id})"
        )

        if not result:
            return None

        status = result["status"]

        if status == 200:
            print(f"API: Получен статус бота в чате {chat_id}")
            return result["data"]
        elif status == 403:
            print(f"API: Бот не является участником чата {chat_id}")
            return None
        elif status == 404:
            print(f"API: Чат {chat_id} не найден")
            return None
        else:
            print(f"API Ошибка получения статуса бота: {status} - {result['body'][:200]}")
            return None

    except Exception as e:
        print(f"Исключение при получении статуса бота: {e}")
        traceback.print_exc()
        return None

async def api_send_message(
    chat_id: int = None,
    user_id: int = None,
    text: str = None,
    attachments: List[dict] = None,
    notify: bool = True,
    format: str = None,
    disable_link_preview: bool = None,
    link: dict = None
) -> Optional[dict]:
    """Отправить сообщение в чат или пользователю через MAX API"""
    try:
        if not chat_id and not user_id:
            print("Не указан ни chat_id, ни user_id")
            return None

        try:
            if chat_id:
                chat_id = validate_id(chat_id, "chat_id", allow_negative=True)
            if user_id:
                user_id = validate_id(user_id, "user_id", allow_negative=True)
            if text:
                text = validate_string(text, max_length=4000, field_name="text")
        except ValidationError as e:
            print(f"Невалидные параметры: {e}")
            return None

        if not text and not attachments:
            print("Нет ни текста, ни вложений для отправки")
            return None

        url = f"{MAX_API_BASE_URL}/messages"

        params = {}
        if chat_id:
            params["chat_id"] = chat_id
        if user_id:
            params["user_id"] = user_id
        if disable_link_preview is not None:
            params["disable_link_preview"] = str(disable_link_preview).lower()

        headers = {
            "Authorization": config.BOT_TOKEN,
            "Content-Type": "application/json"
        }

        body = {}
        if text:
            body["text"] = text
        if attachments:
            body["attachments"] = attachments
        if not notify:
            body["notify"] = False
        if format and format in ("markdown", "html"):
            body["format"] = format
        if link and isinstance(link, dict):
            body["link"] = link

        target_label = f"chat={chat_id}" if chat_id else f"user={user_id}"

        result = await api_request_with_retry(
            method="POST",
            url=url,
            headers=headers,
            params=params,
            json_body=body,
            request_label=f"send_message({target_label})"
        )

        if not result:
            return None

        if result["status"] == 200:
            target = f"чат {chat_id}" if chat_id else f"пользователь {user_id}"
            print(f"API: Сообщение отправлено -> {target}")
            return result["data"]
        else:
            print(f"API Ошибка отправки: {result['status']} - {result['body'][:300]}")
            return None

    except Exception as e:
        print(f"Исключение при отправке сообщения: {e}")
        traceback.print_exc()
        return None

async def sync_chats_from_api() -> int:
    """
    Синхронизировать все чаты из API в локальную БД.
    Возвращает количество сохранённых чатов.
    """
    try:
        api_chats = await api_get_all_chats()
        saved = 0

        for chat_data in api_chats:
            if not isinstance(chat_data, dict):
                continue

            try:
                chat_id = chat_data.get('chat_id') or chat_data.get('id')
                if not chat_id:
                    continue

                chat_id = validate_id(int(chat_id), "chat_id", allow_negative=True)
                chat_title = validate_string(
                    chat_data.get('title') or chat_data.get('name', 'Без названия'),
                    max_length=255,
                    field_name="chat_title"
                )
                chat_type = validate_chat_type(chat_data.get('type', 'unknown'))

                await db.save_chat(
                    chat_id=chat_id,
                    chat_title=chat_title,
                    chat_type=chat_type
                )
                saved += 1

            except (ValidationError, ValueError, TypeError) as e:
                print(f"[sync_chats_from_api] Ошибка: {e}")
                continue

        print(f"[sync_chats_from_api] Сохранено {saved} чатов из API")
        return saved

    except Exception as e:
        print(f"[sync_chats_from_api] Критическая ошибка: {e}")
        traceback.print_exc()
        return 0

async def find_chat_by_query(query: str) -> Optional[List[dict]]:
    """
    Поиск чата по ID или названию.
    Использует db.get_all_chats() (SQLAlchemy ORM).
    Если не найдено — синхронизирует из API и ищет снова.
    """
    try:
        if not query or not query.strip():
            print(f"[find_chat] Пустой запрос")
            return []

        query = query.strip()
        print(f"[find_chat] Поиск: '{query}'")

        numeric_id = None
        try:
            numeric_id = int(query)
        except (ValueError, TypeError):
            pass

        if numeric_id is not None:
            print(f"[find_chat] Поиск по ID: {numeric_id}")

            all_chats = await db.get_all_chats()
            for chat in all_chats:
                if chat.chat_id == numeric_id:
                    print(f"[find_chat] Найден в БД по ID: {chat.chat_title}")
                    return [{
                        'chat_id': chat.chat_id,
                        'chat_title': chat.chat_title,
                        'chat_type': chat.chat_type
                    }]

            print(f"[find_chat] Не найден в БД, синхронизируем из API...")
            await sync_chats_from_api()

            all_chats = await db.get_all_chats()
            for chat in all_chats:
                if chat.chat_id == numeric_id:
                    print(f"[find_chat] Найден после синхронизации по ID: {chat.chat_title}")
                    return [{
                        'chat_id': chat.chat_id,
                        'chat_title': chat.chat_title,
                        'chat_type': chat.chat_type
                    }]

            api_chats = await api_get_all_chats()
            for chat_data in api_chats:
                if not isinstance(chat_data, dict):
                    continue
                cid = chat_data.get('chat_id') or chat_data.get('id')
                if cid and int(cid) == numeric_id:
                    title = chat_data.get('title') or chat_data.get('name', 'Без названия')
                    ctype = chat_data.get('type', 'unknown')
                    print(f"[find_chat] Найден напрямую в API по ID: {title}")
                    return [{
                        'chat_id': int(cid),
                        'chat_title': title,
                        'chat_type': ctype
                    }]

            print(f"[find_chat] Чат с ID {numeric_id} не найден нигде")
            return []

        try:
            query_safe = validate_string(query, max_length=255, field_name="search_query")
        except ValidationError:
            query_safe = None

        if not query_safe:

            query_safe = query.replace("'", "").replace(";", "").replace("--", "").strip()
            if not query_safe:
                return []

        query_lower = query_safe.lower()
        print(f"[find_chat] Поиск по названию: '{query_safe}'")

        results = []
        all_chats = await db.get_all_chats()

        for chat in all_chats:
            chat_title = chat.chat_title or ''
            if query_lower in chat_title.lower():
                results.append({
                    'chat_id': chat.chat_id,
                    'chat_title': chat.chat_title,
                    'chat_type': chat.chat_type
                })

        if results:
            print(f"[find_chat] Найдено в БД: {len(results)} чатов")
            return results[:10]

        print(f"[find_chat] Не найдено в БД, синхронизируем из API...")
        await sync_chats_from_api()

        all_chats = await db.get_all_chats()
        for chat in all_chats:
            chat_title = chat.chat_title or ''
            if query_lower in chat_title.lower():
                results.append({
                    'chat_id': chat.chat_id,
                    'chat_title': chat.chat_title,
                    'chat_type': chat.chat_type
                })

        if results:
            print(f"[find_chat] Найдено после синхронизации: {len(results)} чатов")
            return results[:10]

        print(f"[find_chat] Поиск напрямую в API...")
        api_chats = await api_get_all_chats()

        for chat_data in api_chats:
            if not isinstance(chat_data, dict):
                continue

            chat_title = chat_data.get('title') or chat_data.get('name', '')
            chat_id = chat_data.get('chat_id') or chat_data.get('id')

            if not chat_title or not chat_id:
                continue

            if query_lower in chat_title.lower():
                results.append({
                    'chat_id': int(chat_id),
                    'chat_title': chat_title,
                    'chat_type': chat_data.get('type', 'unknown')
                })

        if results:
            print(f"[find_chat] Найдено в API: {len(results)} чатов")
        else:
            print(f"[find_chat] '{query_safe}' не найден нигде")
            if api_chats:
                print(f"[find_chat] Доступные чаты ({len(api_chats)}):")
                for cd in api_chats[:15]:
                    if isinstance(cd, dict):
                        t = cd.get('title') or cd.get('name', '?')
                        cid = cd.get('chat_id') or cd.get('id', '?')
                        print(f"   - '{t}' (ID: {cid})")

        return results[:10]

    except Exception as e:
        print(f"[find_chat] Критическая ошибка: {e}")
        traceback.print_exc()
        return []

async def process_bot_membership(chat_id: int, membership_data: dict) -> bool:
    """Обработка и сохранение данных о членстве бота в чате"""
    try:
        if not membership_data or not isinstance(membership_data, dict):
            return False

        bot_user_id = membership_data.get('user_id')
        bot_username = membership_data.get('username')
        is_owner = membership_data.get('is_owner', False)
        is_admin = membership_data.get('is_admin', False)
        permissions = membership_data.get('permissions', [])
        alias = membership_data.get('alias')

        join_time = None
        join_time_raw = membership_data.get('join_time')
        if join_time_raw:
            try:
                join_time = datetime.fromtimestamp(join_time_raw / 1000, tz=timezone.utc).replace(tzinfo=None)
            except (ValueError, OSError) as e:
                print(f"Ошибка конвертации join_time: {e}")

        last_access_time = None
        last_access_raw = membership_data.get('last_access_time')
        if last_access_raw:
            try:
                last_access_time = datetime.fromtimestamp(last_access_raw / 1000, tz=timezone.utc).replace(tzinfo=None)
            except (ValueError, OSError) as e:
                print(f"Ошибка конвертации last_access_time: {e}")

        await db.save_bot_chat_status(
            chat_id=chat_id,
            bot_user_id=bot_user_id,
            bot_username=bot_username,
            is_owner=is_owner,
            is_admin=is_admin,
            join_time=join_time,
            last_access_time=last_access_time,
            permissions=permissions,
            alias=alias
        )

        return True

    except Exception as e:
        print(f"Ошибка обработки статуса бота: {e}")
        traceback.print_exc()
        return False

async def sync_bot_status_in_chat(chat_id: int) -> Optional[dict]:
    """Синхронизация статуса бота в конкретном чате"""
    try:
        try:
            chat_id = validate_id(chat_id, "chat_id", allow_negative=True)
        except ValidationError as e:
            print(f"Невалидный chat_id: {e}")
            return None

        membership_data = await api_get_bot_membership(chat_id)

        if membership_data:
            success = await process_bot_membership(chat_id, membership_data)

            if success:
                return {
                    'chat_id': chat_id,
                    'is_admin': membership_data.get('is_admin', False),
                    'is_owner': membership_data.get('is_owner', False),
                    'permissions': membership_data.get('permissions', []),
                    'success': True
                }

        return {
            'chat_id': chat_id,
            'success': False,
            'error': 'Не удалось получить данные'
        }

    except Exception as e:
        print(f"Ошибка sync_bot_status_in_chat: {e}")
        return {
            'chat_id': chat_id,
            'success': False,
            'error': str(e)
        }

async def sync_all_bot_statuses() -> dict:
    """Синхронизация статусов бота во всех известных чатах"""
    try:
        all_chats = await db.get_all_chats()

        total_checked = 0
        successful = 0
        admin_count = 0
        owner_count = 0
        errors = 0

        print(f"\nПроверка статуса бота в {len(all_chats)} чатах...")

        for chat in all_chats:
            try:
                chat_id = validate_id(chat.chat_id, "chat_id", allow_negative=True)
            except ValidationError:
                continue

            total_checked += 1

            membership_data = await api_get_bot_membership(chat_id)

            if membership_data:
                success = await process_bot_membership(chat_id, membership_data)

                if success:
                    successful += 1

                    if membership_data.get('is_owner'):
                        owner_count += 1
                    elif membership_data.get('is_admin'):
                        admin_count += 1

                    print(
                        f"   {chat.chat_title}: admin={membership_data.get('is_admin')}, "
                        f"owner={membership_data.get('is_owner')}")
                else:
                    errors += 1
            else:
                errors += 1
                print(f"   {chat.chat_title}: не удалось получить статус")

            await asyncio.sleep(0.3)

        result = {
            'total_checked': total_checked,
            'successful': successful,
            'admin_count': admin_count,
            'owner_count': owner_count,
            'errors': errors
        }

        print(
            f"\nСтатусы бота обновлены: проверено {total_checked}, успешно {successful}, "
            f"админ в {admin_count}, владелец {owner_count}")

        return result

    except Exception as e:
        print(f"Ошибка sync_all_bot_statuses: {e}")
        traceback.print_exc()
        return {
            'total_checked': 0,
            'successful': 0,
            'admin_count': 0,
            'owner_count': 0,
            'errors': 0
        }

async def process_api_message(msg_data: dict, chat_id: int) -> bool:
    """Безопасная обработка сообщения из API"""
    try:
        try:
            chat_id = validate_id(chat_id, "chat_id", allow_negative=True)
        except ValidationError as e:
            print(f"Невалидный chat_id: {e}")
            return False

        body = msg_data.get('body', {})
        if not isinstance(body, dict):
            return False

        message_id = body.get('mid')
        if not message_id:
            return False

        try:
            message_id = validate_message_id(message_id, allow_none=False)
        except ValidationError as e:
            print(f"Невалидный message_id: {e}")
            return False

        existing = await db.get_message(chat_id, message_id)
        if existing:
            return False

        text_content = body.get('text')
        try:
            text_content = validate_string(
                text_content,
                max_length=4096,
                field_name="text",
                allow_none=True
            )
        except ValidationError:
            text_content = None

        timestamp = msg_data.get('timestamp')
        try:
            message_date = validate_timestamp(timestamp)
            if not message_date:
                message_date = datetime.now(timezone.utc).replace(tzinfo=None)
        except ValidationError:
            message_date = datetime.now(timezone.utc).replace(tzinfo=None)

        sender = msg_data.get('sender', {})
        if not isinstance(sender, dict):
            sender = {}

        user_id = None
        username = None
        first_name = None
        last_name = None
        is_bot = False

        try:
            if sender.get('user_id'):
                user_id = validate_id(sender.get('user_id'), "user_id", allow_negative=True)
            username = validate_username(sender.get('username'))
            first_name = validate_string(sender.get('first_name'), max_length=100, field_name="first_name")
            last_name = validate_string(sender.get('last_name'), max_length=100, field_name="last_name")
            is_bot = validate_boolean(sender.get('is_bot'))
        except ValidationError:
            pass

        if user_id:
            try:
                await db.save_user(
                    user_id=user_id,
                    username=username,
                    first_name=first_name,
                    last_name=last_name,
                    is_bot=is_bot
                )
                await db.add_chat_member(chat_id=chat_id, user_id=user_id)
            except Exception as e:
                print(f"Ошибка сохранения пользователя: {e}")

        message_type = "text"
        file_token = None
        file_path = None
        file_size = None
        mime_type = None
        caption = None

        attachments = body.get('attachments', [])
        if isinstance(attachments, list) and len(attachments) > 0:
            attachment = attachments[0]

            if isinstance(attachment, dict):
                attachment_type = attachment.get('type')
                payload = attachment.get('payload', {})

                if isinstance(payload, dict):
                    file_url = payload.get('url')
                    file_token = payload.get('token')
                    file_size_raw = payload.get('size') or payload.get('file_size')
                    mime_type_raw = payload.get('mime_type')
                    caption_raw = payload.get('caption')

                    try:
                        if file_size_raw:
                            file_size = validate_file_size(file_size_raw, MAX_FILE_SIZE)
                        if mime_type_raw:
                            mime_type = validate_mime_type(mime_type_raw)
                        if caption_raw:
                            caption = validate_string(caption_raw, max_length=1024, field_name="caption")
                        if file_token:
                            file_token = validate_string(file_token, max_length=500, field_name="file_token")
                    except ValidationError:
                        pass

                    type_mapping = {
                        'image': 'photo',
                        'photo': 'photo',
                        'file': 'document',
                        'video': 'video',
                        'audio': 'audio',
                        'voice': 'voice',
                        'sticker': 'sticker'
                    }

                    message_type = type_mapping.get(attachment_type, 'text')

                    if config.DOWNLOAD_MEDIA and file_url and message_type == 'photo':
                        file_path = await download_file(
                            file_url, file_token, "photo", file_size, mime_type
                        )
                        if file_path:
                            file_path = await convert_webp_to_jpg(file_path)

        message_type = validate_message_type(message_type)

        reply_to_message_id = None
        forward_from_user_id = None

        link = msg_data.get('link', {})
        if isinstance(link, dict) and link.get('type') == 'forward':
            forward_message = link.get('message', {})
            if isinstance(forward_message, dict):
                forward_body = forward_message.get('body', {})
                if isinstance(forward_body, dict):
                    fwd_mid = forward_body.get('mid')
                    if fwd_mid:
                        try:
                            reply_to_message_id = validate_message_id(fwd_mid, allow_none=True)
                        except ValidationError:
                            pass

                forward_sender = forward_message.get('sender', {})
                if isinstance(forward_sender, dict):
                    fwd_user_id = forward_sender.get('user_id')
                    if fwd_user_id:
                        try:
                            forward_from_user_id = validate_id(fwd_user_id, "forward_user_id", allow_negative=True)
                        except ValidationError:
                            pass

        try:
            await db.save_message(
                chat_id=chat_id,
                user_id=user_id,
                message_id=message_id,
                message_date=message_date,
                message_type=message_type,
                text=text_content,
                caption=caption,
                file_id=file_token,
                file_path=file_path,
                file_size=file_size,
                mime_type=mime_type,
                reply_to_message_id=reply_to_message_id,
                forward_from_user_id=forward_from_user_id
            )
            return True

        except Exception as e:
            print(f"Ошибка сохранения сообщения: {e}")
            traceback.print_exc()
            return False

    except Exception as e:
        print(f"Критическая ошибка обработки сообщения: {e}")
        traceback.print_exc()
        return False

async def sync_chat_history_api(chat_id: int) -> dict:
    """Синхронизация истории чата через прямой API"""
    try:
        try:
            chat_id = validate_id(chat_id, "chat_id", allow_negative=True)
        except ValidationError as e:
            return {
                'chat_id': chat_id, 'total_loaded': 0,
                'new_messages': 0, 'pages': 0,
                'success': False, 'error': str(e)
            }

        print(f"Загрузка истории чата {chat_id}...")

        total_loaded = 0
        new_messages = 0
        page = 1
        marker = None

        while True:
            result = await api_get_chat_messages(chat_id, marker=marker, count=100)

            if not result:
                break

            messages = result.get('messages', result.get('items', []))

            if not isinstance(messages, list) or not messages:
                break

            print(f"   Страница {page}: {len(messages)} сообщений")

            for msg in messages:
                if not isinstance(msg, dict):
                    continue

                is_new = await process_api_message(msg, chat_id)
                if is_new:
                    new_messages += 1
                total_loaded += 1

            marker = result.get('marker') or result.get('next')
            if not marker:
                break

            page += 1
            await asyncio.sleep(0.3)

        print(f"История: обработано {total_loaded}, новых {new_messages}")

        return {
            'chat_id': chat_id, 'total_loaded': total_loaded,
            'new_messages': new_messages, 'pages': page, 'success': True
        }

    except Exception as e:
        print(f"Ошибка загрузки истории: {e}")
        traceback.print_exc()
        return {
            'chat_id': chat_id, 'total_loaded': 0,
            'new_messages': 0, 'pages': 0,
            'success': False, 'error': str(e)
        }

async def sync_all_chats_members_api() -> dict:
    """Синхронизация участников всех чатов через API"""
    try:
        all_chats = await db.get_all_chats()
        total_members = 0
        successful_chats = 0

        for chat in all_chats:
            try:
                chat_id = validate_id(chat.chat_id, "chat_id", allow_negative=True)
            except ValidationError:
                continue

            members = await api_get_chat_members(chat_id)

            if members:
                for member in members:
                    if not isinstance(member, dict):
                        continue

                    try:
                        uid = member.get('user_id') or member.get('id')
                        if not uid:
                            continue

                        uid = validate_id(uid, "user_id", allow_negative=True)
                        uname = validate_username(member.get('username'))
                        fname = validate_string(member.get('first_name'), max_length=100)
                        lname = validate_string(member.get('last_name'), max_length=100)
                        ibot = validate_boolean(member.get('is_bot'))

                        await db.save_user(user_id=uid, username=uname,
                                           first_name=fname, last_name=lname, is_bot=ibot)
                        await db.add_chat_member(chat_id=chat_id, user_id=uid)
                        total_members += 1

                    except ValidationError:
                        continue

                successful_chats += 1

            await asyncio.sleep(0.5)

        return {'successful_chats': successful_chats, 'total_members': total_members}

    except Exception as e:
        print(f"Ошибка синхронизации участников: {e}")
        return {'successful_chats': 0, 'total_members': 0}

async def sync_new_messages_api() -> dict:
    """Синхронизация новых сообщений из всех чатов"""
    try:
        all_chats = await db.get_all_chats()
        total_new = 0

        for chat in all_chats:
            try:
                chat_id = validate_id(chat.chat_id, "chat_id", allow_negative=True)
            except ValidationError:
                continue

            result = await api_get_chat_messages(chat_id, count=50)

            if result:
                messages = result.get('messages', result.get('items', []))

                if isinstance(messages, list):
                    for msg in messages:
                        if isinstance(msg, dict):
                            is_new = await process_api_message(msg, chat_id)
                            if is_new:
                                total_new += 1

            await asyncio.sleep(0.3)

        return {'total_new': total_new}

    except Exception as e:
        print(f"Ошибка синхронизации новых сообщений: {e}")
        return {'total_new': 0}

async def hourly_sync_task():
    """Фоновая задача: синхронизация каждый час"""
    global processed_chats

    try:
        existing_chats = await db.get_all_chats()
        processed_chats = {chat.chat_id for chat in existing_chats}
        print(f"Загружено {len(processed_chats)} чатов из БД")
    except Exception as e:
        print(f"Ошибка загрузки чатов из БД: {e}")

    while True:
        try:
            await asyncio.sleep(SYNC_INTERVAL)

            print("\n" + "=" * 70)
            print(f"АВТОСИНХРОНИЗАЦИЯ: {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}")
            print("=" * 70)

            print("\n1. Получение списка чатов...")
            api_chats = await api_get_all_chats()

            new_chats_count = 0
            updated_chats_count = 0

            for chat_data in api_chats:
                if not isinstance(chat_data, dict):
                    continue

                try:
                    chat_id = chat_data.get('chat_id') or chat_data.get('id')
                    if not chat_id:
                        continue

                    chat_id = validate_id(chat_id, "chat_id", allow_negative=True)

                    chat_title = validate_string(
                        chat_data.get('title') or chat_data.get('name', 'Без названия'),
                        max_length=255,
                        field_name="chat_title"
                    )

                    chat_type = validate_chat_type(chat_data.get('type', 'unknown'))

                    await db.save_chat(
                        chat_id=chat_id,
                        chat_title=chat_title,
                        chat_type=chat_type
                    )

                    if chat_id not in processed_chats:
                        print(f"\nНовый чат: '{chat_title}' (ID: {chat_id})")

                        print(f"   Загрузка полной истории...")
                        history_result = await sync_chat_history_api(chat_id)

                        if history_result['success']:
                            print(f"   История загружена: {history_result['new_messages']} новых")

                        print(f"   Проверка статуса бота...")
                        await sync_bot_status_in_chat(chat_id)

                        processed_chats.add(chat_id)
                        new_chats_count += 1
                    else:
                        updated_chats_count += 1

                except (ValidationError, Exception) as e:
                    print(f"Ошибка обработки чата: {e}")
                    continue

            print(f"\nЧатов: новых {new_chats_count}, обновлено {updated_chats_count}")

            print("\n2. Синхронизация участников...")
            members_result = await sync_all_chats_members_api()
            print(f"Участников: {members_result['total_members']} из {members_result['successful_chats']} чатов")

            print("\n3. Проверка новых сообщений...")
            messages_result = await sync_new_messages_api()
            print(f"Новых сообщений: {messages_result['total_new']}")

            print("\n4. Проверка статусов бота...")
            bot_status_result = await sync_all_bot_statuses()
            print(f"Статусы бота: проверено {bot_status_result['total_checked']}, "
                  f"админ в {bot_status_result['admin_count']} чатах")

            print("\n" + "=" * 70)
            print(f"СИНХРОНИЗАЦИЯ ЗАВЕРШЕНА. Следующая через {SYNC_INTERVAL // 60} минут")
            print("=" * 70 + "\n")

        except asyncio.CancelledError:
            print("Задача синхронизации отменена")
            break
        except Exception as e:
            print(f"\nОШИБКА автосинхронизации: {e}")
            traceback.print_exc()

async def log_message(event: MessageCreated):
    """Логирование нового сообщения в реальном времени"""
    try:
        message = event.message
        body = getattr(message, 'body', None)
        message_id = None
        text_content = None

        if body:
            message_id = getattr(body, 'mid', None)
            text_content = getattr(body, 'text', None)

        if message_id is None:
            message_id = hash_token(f"{time.time()}", length=16)

        try:
            message_id = validate_message_id(message_id, allow_none=False)
        except ValidationError:
            message_id = hash_token(f"{time.time()}", length=16)

        event_chat = getattr(event, 'chat', None)
        chat_id = None
        chat_title = 'Unknown'
        chat_type = 'unknown'

        if event_chat:
            chat_id_raw = getattr(event_chat, 'chat_id', None)
            chat_title_raw = getattr(event_chat, 'title', None)
            chat_type_enum = getattr(event_chat, 'type', None)

            try:
                if chat_id_raw:
                    chat_id = validate_id(chat_id_raw, "chat_id", allow_negative=True)
                if chat_title_raw:
                    chat_title = validate_string(chat_title_raw, max_length=255, field_name="chat_title")
                if chat_type_enum:
                    if hasattr(chat_type_enum, 'value'):
                        chat_type = validate_chat_type(chat_type_enum.value)
                    else:
                        chat_type = validate_chat_type(str(chat_type_enum))
            except ValidationError:
                pass

        if chat_id is None:
            return

        global processed_chats
        if chat_id not in processed_chats:
            print(f"\nНовый чат через события: '{chat_title}' (ID: {chat_id})")
            asyncio.create_task(sync_chat_history_api(chat_id))
            processed_chats.add(chat_id)

        await db.save_chat(chat_id=chat_id, chat_title=chat_title, chat_type=chat_type)

        sender = getattr(message, 'sender', None)
        user_id = None
        username = None
        first_name = None
        last_name = None

        if sender:
            try:
                uid_raw = getattr(sender, 'user_id', None)
                if uid_raw:
                    user_id = validate_id(uid_raw, "user_id", allow_negative=True)
                username = validate_username(getattr(sender, 'username', None))
                first_name = validate_string(getattr(sender, 'first_name', None), max_length=100, field_name="first_name")
                last_name = validate_string(getattr(sender, 'last_name', None), max_length=100, field_name="last_name")

                if user_id and not await rate_limiter.is_allowed(user_id):
                    print(f"Rate limit для user {user_id}")
                    await security_logger.log_rate_limit(user_id)
                    return

                if user_id:
                    await db.save_user(user_id=user_id, username=username,
                                       first_name=first_name, last_name=last_name, is_bot=False)
                    await db.add_chat_member(chat_id=chat_id, user_id=user_id)

            except ValidationError:
                pass

        print(f"Сообщение от {first_name or 'Неизвестен'} -> '{chat_title}'")

        try:
            text_content = validate_string(text_content, max_length=4096, field_name="text", allow_none=True)
        except ValidationError:
            text_content = None

        timestamp = getattr(message, 'timestamp', None)
        try:
            message_date = validate_timestamp(timestamp)
            if not message_date:
                message_date = datetime.now(timezone.utc).replace(tzinfo=None)
        except ValidationError:
            message_date = datetime.now(timezone.utc).replace(tzinfo=None)

        message_type = "text"
        file_token = None
        file_path = None
        file_size = None
        mime_type = None

        attachments = getattr(body, 'attachments', []) if body else []

        if attachments and isinstance(attachments, list):
            try:
                attachment = attachments[0]
                attachment_type = getattr(attachment, 'type', None)
                payload = getattr(attachment, 'payload', None)

                if payload:
                    file_url = getattr(payload, 'url', None)
                    file_token = getattr(payload, 'token', None)
                    file_size_raw = getattr(payload, 'size', None)
                    mime_type_raw = getattr(payload, 'mime_type', None)

                    try:
                        if file_size_raw:
                            file_size = validate_file_size(file_size_raw, MAX_FILE_SIZE)
                        if mime_type_raw:
                            mime_type = validate_mime_type(mime_type_raw)
                        if file_token:
                            file_token = validate_string(file_token, max_length=500)
                    except ValidationError:
                        pass

                    if attachment_type in ['image', 'photo']:
                        message_type = "photo"
                        if config.DOWNLOAD_MEDIA and file_url:
                            file_path = await download_file(
                                file_url, file_token, "photo", file_size, mime_type
                            )
                            if file_path:
                                file_path = await convert_webp_to_jpg(file_path)

            except Exception as e:
                print(f"Ошибка обработки вложения: {e}")

        message_type = validate_message_type(message_type)

        try:
            await db.save_message(
                chat_id=chat_id, user_id=user_id, message_id=message_id,
                message_date=message_date, message_type=message_type,
                text=text_content, caption=None, file_id=file_token,
                file_path=file_path, file_size=file_size, mime_type=mime_type,
                reply_to_message_id=None, forward_from_user_id=None
            )
        except Exception as e:
            print(f"Ошибка сохранения сообщения: {e}")

    except Exception as e:
        print(f"Критическая ошибка log_message: {e}")
        traceback.print_exc()

def parse_quoted_name(content: str):
    """
    Извлекает название в кавычках и остаток текста.
    Поддерживает: "...", «...», \u201c...\u201d, \u201e...\u201c
    """
    if not content:
        return None, None

    quote_pairs = {
        '"':      '"',
        '\u00ab': '\u00bb',
        '\u201c': '\u201d',
        '\u201e': '\u201c',
        '\u2018': '\u2019',
        '\u201a': '\u2018',
    }

    open_quote = content[0]

    if open_quote not in quote_pairs:
        return None, None

    close_quote = quote_pairs[open_quote]
    closing = content.find(close_quote, 1)

    if closing == -1:
        all_close_quotes = set(quote_pairs.values()) | {'"'}
        for q in all_close_quotes:
            closing = content.find(q, 1)
            if closing != -1:
                break

    if closing == -1:
        return None, None

    chat_query = content[1:closing].strip()
    message_text = content[closing + 1:].strip()

    return chat_query, message_text

def parse_multi_targets(content: str):
    """
    Парсит строку вида:
      "Чат А","Чат Б",123456,user:789 Текст сообщения
      111,222,333 Текст
      "Название" Текст

    Возвращает:
      targets      : list[str]  — список идентификаторов (строки)
      message_text : str | None — остаток после целей

    Поддерживаемые форматы одной цели:
      - числовой ID:            123456  или  -123456
      - отправка пользователю:  user:789012
      - название в кавычках:    "Рабочий чат", «Канал», \u201cКанал\u201d
    """
    if not content:
        return [], None

    quote_open  = {'"', '\u00ab', '\u201c', '\u201e', '\u2018', '\u201a'}
    quote_pairs = {
        '"':      '"',
        '\u00ab': '\u00bb',
        '\u201c': '\u201d',
        '\u201e': '\u201c',
        '\u2018': '\u2019',
        '\u201a': '\u2018',
    }
    all_close = set(quote_pairs.values()) | {'"'}

    targets = []
    i = 0
    n = len(content)

    while i < n:

        while i < n and content[i] == ' ':
            i += 1
        if i >= n:
            break

        ch = content[i]

        if ch in quote_open:
            close_q = quote_pairs[ch]
            j = content.find(close_q, i + 1)
            if j == -1:

                for cq in all_close:
                    j = content.find(cq, i + 1)
                    if j != -1:
                        break
            if j == -1:

                break

            target = content[i + 1:j].strip()
            if target:
                targets.append(target)
            i = j + 1

            while i < n and content[i] in (',', ' '):
                if content[i] == ',':
                    i += 1
                    break
                else:

                    rest = content[i:].lstrip()
                    if rest and (
                        rest[0] in quote_open
                        or rest[0].isdigit()
                        or (rest[0] == '-' and len(rest) > 1 and rest[1].isdigit())
                        or rest.startswith('user:')
                    ):
                        i += 1
                        continue
                    else:
                        i += 1
                        break
            continue

        if content[i:].startswith('user:'):
            j = i + 5
            while j < n and content[j] not in (',', ' '):
                j += 1
            target = content[i:j].strip()
            if target:
                targets.append(target)
            i = j
            if i < n and content[i] == ',':
                i += 1
            elif i < n and content[i] == ' ':
                rest = content[i:].lstrip()
                if rest and (
                    rest[0] in quote_open
                    or rest[0].isdigit()
                    or (rest[0] == '-' and len(rest) > 1 and rest[1].isdigit())
                    or rest.startswith('user:')
                ):
                    i += 1
                else:
                    i += 1
                    break
            continue

        if ch.isdigit() or (ch == '-' and i + 1 < n and content[i + 1].isdigit()):
            j = i + (1 if ch == '-' else 0)
            while j < n and content[j].isdigit():
                j += 1

            if j < n and content[j] not in (',', ' '):
                break
            target = content[i:j].strip()
            if target:
                targets.append(target)
            i = j
            if i < n and content[i] == ',':
                i += 1
            elif i < n and content[i] == ' ':
                rest = content[i:].lstrip()
                if rest and (
                    rest[0] in quote_open
                    or rest[0].isdigit()
                    or (rest[0] == '-' and len(rest) > 1 and rest[1].isdigit())
                    or rest.startswith('user:')
                ):
                    i += 1
                else:
                    i += 1
                    break
            continue

        break

    message_text = content[i:].strip()
    return targets, message_text if message_text else None

async def _send_to_single_target(
    target: str,
    message_text: str,
    notify: bool = True,
    msg_format: str = None,
    disable_preview: bool = None
) -> dict:
    """
    Отправить сообщение в одну цель.

    target может быть:
      - "user:789012"      личное сообщение
      - "123456"           числовой chat_id
      - "Название чата"    поиск по названию

    Возвращает dict:
      {
        'target':  str,          # оригинальная строка цели
        'label':   str,          # читаемое имя для отчёта
        'success': bool,
        'error':   str | None
      }
    """
    target = target.strip()

    if target.startswith('user:'):
        uid_str = target[5:].strip()
        try:
            uid = validate_id(int(uid_str), "user_id", allow_negative=True)
        except (ValueError, ValidationError) as e:
            return {
                'target':  target,
                'label':   target,
                'success': False,
                'error':   f"Невалидный user_id: {e}"
            }

        result = await api_send_message(
            user_id=uid,
            text=message_text,
            notify=notify,
            format=msg_format,
            disable_link_preview=disable_preview
        )
        return {
            'target':  target,
            'label':   f"user:{uid}",
            'success': bool(result),
            'error':   None if result else "Ошибка API (пользователь не начинал диалог?)"
        }

    if target.lstrip('-').isdigit():
        try:
            chat_id = validate_id(int(target), "chat_id", allow_negative=True)
        except (ValueError, ValidationError) as e:
            return {
                'target':  target,
                'label':   target,
                'success': False,
                'error':   f"Невалидный chat_id: {e}"
            }

        result = await api_send_message(
            chat_id=chat_id,
            text=message_text,
            notify=notify,
            format=msg_format,
            disable_link_preview=disable_preview
        )
        return {
            'target':  target,
            'label':   f"chat:{chat_id}",
            'success': bool(result),
            'error':   None if result else "Ошибка API (бот не участник или нет прав?)"
        }

    found_chats = await find_chat_by_query(target)

    if not found_chats:
        return {
            'target':  target,
            'label':   f'"{target}"',
            'success': False,
            'error':   "Чат не найден"
        }

    if len(found_chats) > 1:
        names = ', '.join(c['chat_title'] for c in found_chats[:5])
        return {
            'target':  target,
            'label':   f'"{target}"',
            'success': False,
            'error':   (
                f"Найдено {len(found_chats)} чатов: {names}. "
                f"Уточните точный ID."
            )
        }

    chat = found_chats[0]
    result = await api_send_message(
        chat_id=chat['chat_id'],
        text=message_text,
        notify=notify,
        format=msg_format,
        disable_link_preview=disable_preview
    )
    return {
        'target':  target,
        'label':   f"{chat['chat_title']} ({chat['chat_id']})",
        'success': bool(result),
        'error':   None if result else "Ошибка API"
    }

@dp.message_created(Command('start'))
@admin_only
async def cmd_start(event: MessageCreated):
    """Приветствие"""
    try:
        await event.message.answer(
            "Привет! Я защищённый бот-логгер для MAX Messenger\n\n"
            "Автоматические функции:\n"
            "- История чата загружается при первом обнаружении\n"
            "- Каждый час: обновление чатов, участников, сообщений\n"
            "- Отслеживание изменений в реальном времени\n\n"
            "Используйте /help для списка команд"
        )
    except Exception as e:
        print(f"Ошибка команды start: {e}")

@dp.message_created(Command('send'))
@admin_only
async def cmd_send(event: MessageCreated):
    """
    Отправить сообщение в одну или несколько целей одновременно.

    Синтаксис:
      /send <цель> <текст>
      /send <цель1>,<цель2>,<цель3> <текст>

    Форматы цели:
      123456                 — числовой chat_id
      "Название чата"        — поиск по названию
      user:789012            — личное сообщение пользователю

    Флаги (ставятся ПЕРЕД целями):
      --md / --markdown      — Markdown-форматирование
      --html                 — HTML-форматирование
      --silent / --quiet     — без уведомления
      --nopreview            — без превью ссылок

    Примеры:
      /send 111 Привет!
      /send 111,222,333 Всем привет!
      /send "Рабочий","Общий" Доброе утро!
      /send "Чат А",555,user:789 Привет!
      /send --md 111,222 **Важно!**
      /send --silent "Логи",333 Тихое сообщение
    """
    try:
        body     = getattr(event.message, 'body', None)
        raw_text = getattr(body, 'text', '') if body else ''

        if not raw_text:
            await event.message.answer(
                "Использование:\n\n"
                "Одна цель:\n"
                "  /send 123456 Текст\n"
                '  /send "Название" Текст\n'
                "  /send user:789 Текст\n\n"
                "Несколько целей (через запятую):\n"
                "  /send 111,222,333 Текст\n"
                '  /send "Чат А","Чат Б" Текст\n'
                '  /send "Рабочий",555,user:789 Текст\n\n'
                "Флаги (перед целями):\n"
                "  --md       Markdown\n"
                "  --html     HTML\n"
                "  --silent   без уведомления\n"
                "  --nopreview без превью\n\n"
                "/chats — список всех чатов"
            )
            return

        content = raw_text.strip()
        if content.lower().startswith('/send'):
            content = content[5:].strip()

        if not content:
            await event.message.answer(
                "Укажите цель и текст.\n\n"
                "Пример: /send 123456 Привет!"
            )
            return

        msg_format      = None
        notify          = True
        disable_preview = None

        while True:
            low = content.lower()
            if low.startswith(('--md ', '--markdown ')):
                msg_format = "markdown"
                content = content.split(None, 1)[1] if ' ' in content else ''
            elif low.startswith('--html '):
                msg_format = "html"
                content = content.split(None, 1)[1] if ' ' in content else ''
            elif low.startswith(('--silent ', '--quiet ')):
                notify = False
                content = content.split(None, 1)[1] if ' ' in content else ''
            elif low.startswith('--nopreview '):
                disable_preview = True
                content = content.split(None, 1)[1] if ' ' in content else ''
            else:
                break

        if not content:
            await event.message.answer("После флагов укажите цель и текст.")
            return

        targets, message_text = parse_multi_targets(content)

        if not targets:
            await event.message.answer(
                "Не удалось распознать цель.\n\n"
                "Примеры:\n"
                "  /send 123456 Текст\n"
                '  /send "Название" Текст\n'
                "  /send 111,222 Текст"
            )
            return

        if not message_text or not message_text.strip():
            await event.message.answer(
                "Не указан текст сообщения.\n\n"
                "После цели напишите текст:\n"
                "  /send 123456 Ваш текст здесь"
            )
            return

        try:
            message_text = validate_string(
                message_text.strip(), max_length=4000, field_name="message_text"
            )
        except ValidationError as e:
            await event.message.answer(f"Ошибка валидации текста: {e}")
            return

        seen = set()
        unique_targets = []
        for t in targets:
            key = t.strip().lower()
            if key not in seen:
                seen.add(key)
                unique_targets.append(t.strip())

        text_preview = message_text[:80] + ('...' if len(message_text) > 80 else '')

        if len(unique_targets) == 1:
            await event.message.answer(
                f"Отправка в 1 цель: {unique_targets[0]}\n"
                f"Текст: {text_preview}"
            )
        else:
            targets_preview = "\n".join(f"  • {t}" for t in unique_targets)
            await event.message.answer(
                f"Рассылка в {len(unique_targets)} цели:\n"
                f"{targets_preview}\n\n"
                f"Текст: {text_preview}"
            )

        tasks = [
            _send_to_single_target(
                target=t,
                message_text=message_text,
                notify=notify,
                msg_format=msg_format,
                disable_preview=disable_preview
            )
            for t in unique_targets
        ]

        raw_results = await asyncio.gather(*tasks, return_exceptions=True)

        ok_list   = []
        fail_list = []

        for t, res in zip(unique_targets, raw_results):
            if isinstance(res, Exception):
                fail_list.append((t, str(res)))
            elif isinstance(res, dict) and res.get('success'):
                ok_list.append(res['label'])
            else:
                label = res.get('label', t) if isinstance(res, dict) else t
                error = res.get('error', 'Неизвестная ошибка') if isinstance(res, dict) else str(res)
                fail_list.append((label, error))

        total = len(unique_targets)
        if total % 10 == 1 and total % 100 != 11:
            cel_word = "цель"
        elif total % 10 in (2, 3, 4) and total % 100 not in (12, 13, 14):
            cel_word = "цели"
        else:
            cel_word = "целей"

        report_lines = [f"Итог рассылки ({total} {cel_word}):\n"]

        if ok_list:
            report_lines.append(f"Успешно ({len(ok_list)}):")
            for label in ok_list:
                report_lines.append(f"  • {label}")

        if fail_list:
            report_lines.append(f"\nОшибки ({len(fail_list)}):")
            for label, err in fail_list:
                report_lines.append(f"  • {label}: {err}")

        flags_used = []
        if msg_format:
            flags_used.append(f"формат={msg_format}")
        if not notify:
            flags_used.append("без уведомления")
        if disable_preview:
            flags_used.append("без превью")

        if flags_used:
            report_lines.append(f"\nФлаги: {', '.join(flags_used)}")

        report_lines.append(
            f"\nТекст: {message_text[:100]}{'...' if len(message_text) > 100 else ''}"
        )

        report = "\n".join(report_lines)
        if len(report) > 3900:
            report = report[:3900] + "\n...(обрезано)"

        await event.message.answer(report)

    except Exception as e:
        await event.message.answer(f"Ошибка команды /send: {e}")
        traceback.print_exc()

@dp.message_created(Command('searchchat'))
@admin_only
async def cmd_search_chat(event: MessageCreated):
    """Отладочный поиск чата"""
    try:
        body = getattr(event.message, 'body', None)
        raw_text = getattr(body, 'text', '') if body else ''

        content = raw_text.strip()
        if content.lower().startswith('/searchchat'):
            content = content[11:].strip()

        if not content:
            await event.message.answer(
                "Использование: /searchchat <ID или название>\n\n"
                "Примеры:\n"
                "/searchchat 123456\n"
                "/searchchat Логирование\n"
                "/searchchat Логирование тест"
            )
            return

        await event.message.answer(f"Поиск: '{content}'...\nПроверяю БД и API...")

        find_results = await find_chat_by_query(content)

        all_db_chats = await db.get_all_chats()

        api_chats = await api_get_all_chats()

        response = f"Результаты поиска: '{content}'\n\n"

        response += f"1. find_chat_by_query():\n"
        if find_results:
            for chat in find_results:
                response += f"   '{chat['chat_title']}' (ID: {chat['chat_id']})\n"
        else:
            response += f"   Ничего не найдено\n"

        response += f"\n2. Чаты в БД ({len(all_db_chats)}):\n"
        content_lower = content.lower()
        db_matches = 0
        for chat in all_db_chats[:20]:
            title = chat.chat_title or ''
            is_match = content_lower in title.lower()
            marker = "" if is_match else "  "
            if is_match:
                db_matches += 1
            response += f"   {marker} [{chat.chat_type or '?'}] '{title}' (ID: {chat.chat_id})\n"
        if len(all_db_chats) > 20:
            response += f"   ...и ещё {len(all_db_chats) - 20}\n"
        response += f"   Совпадений: {db_matches}\n"

        response += f"\n3. Чаты из API ({len(api_chats)}):\n"
        api_matches = 0
        for cd in api_chats[:20]:
            if not isinstance(cd, dict):
                continue
            title = cd.get('title') or cd.get('name', '?')
            cid = cd.get('chat_id') or cd.get('id', '?')
            is_match = content_lower in title.lower()
            marker = "" if is_match else "  "
            if is_match:
                api_matches += 1
            response += f"   {marker} '{title}' (ID: {cid})\n"
        if len(api_chats) > 20:
            response += f"   ...и ещё {len(api_chats) - 20}\n"
        response += f"   Совпадений: {api_matches}\n"

        if len(response) > 3900:
            response = response[:3900] + "\n...(обрезано)"

        await event.message.answer(response)

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('chats'))
@admin_only
async def cmd_chats(event: MessageCreated):
    """Список всех известных чатов"""
    try:
        await sync_chats_from_api()
        all_chats = await db.get_all_chats()

        if not all_chats:
            await event.message.answer("Нет чатов в базе данных\n\nПопробуйте /syncnow")
            return

        txt = f"Все чаты (всего: {len(all_chats)})\n\n"

        for idx, chat in enumerate(all_chats[:30], 1):
            chat_type_label = {
                'chat': 'чат', 'dialog': 'диалог',
                'channel': 'канал', 'group': 'группа',
            }.get(chat.chat_type, chat.chat_type or '?')

            msg_count = await db.get_stats(chat.chat_id)

            txt += (
                f"{idx}. [{chat_type_label}] {chat.chat_title}\n"
                f"   ID: {chat.chat_id} | Сообщений: {msg_count}\n"
            )

        if len(all_chats) > 30:
            txt += f"\n...и ещё {len(all_chats) - 30} чатов"

        txt += (
            f"\n\nОтправка сообщения:\n"
            f"/send <ID> текст\n"
            f"/send <ID1>,<ID2> текст\n"
            f'/send "название" текст\n'
            f'/send "Чат А","Чат Б" текст\n'
            f"/send user:<ID> текст"
        )

        await event.message.answer(txt)

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('forcehistory'))
@admin_only
async def cmd_force_history(event: MessageCreated):
    """Принудительная загрузка истории текущего чата"""
    try:
        chat_id_raw = event.chat.chat_id
        chat_title = event.chat.title or 'Чат'

        try:
            chat_id = validate_id(chat_id_raw, "chat_id", allow_negative=True)
            chat_title = validate_string(chat_title, max_length=255, field_name="chat_title")
        except ValidationError as e:
            await event.message.answer(f"Ошибка валидации: {e}")
            return

        await event.message.answer(f"Загрузка истории '{chat_title}'...")

        result = await sync_chat_history_api(chat_id)

        if result['success']:
            await event.message.answer(
                f"История загружена\n\n"
                f"Страниц: {result['pages']}\n"
                f"Обработано: {result['total_loaded']}\n"
                f"Новых: {result['new_messages']}"
            )
        else:
            await event.message.answer(f"Ошибка: {result.get('error', 'Неизвестно')}")

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('botstatus'))
@admin_only
async def cmd_bot_status(event: MessageCreated):
    """Статус бота в текущем чате"""
    try:
        chat_id_raw = event.chat.chat_id
        chat_title = event.chat.title or 'Чат'

        try:
            chat_id = validate_id(chat_id_raw, "chat_id", allow_negative=True)
            chat_title = validate_string(chat_title, max_length=255, field_name="chat_title")
        except ValidationError as e:
            await event.message.answer(f"Ошибка валидации: {e}")
            return

        await event.message.answer(f"Проверка статуса бота в '{chat_title}'...")

        membership_data = await api_get_bot_membership(chat_id)

        if membership_data:
            await process_bot_membership(chat_id, membership_data)

            is_owner = membership_data.get('is_owner', False)
            is_admin = membership_data.get('is_admin', False)
            permissions = membership_data.get('permissions', [])
            alias = membership_data.get('alias', '')
            bot_username = membership_data.get('username', 'неизвестен')

            if is_owner:
                status_text = "Владелец"
            elif is_admin:
                status_text = "Администратор"
            else:
                status_text = "Участник"

            join_time_text = "неизвестно"
            join_time_raw = membership_data.get('join_time')
            if join_time_raw:
                try:
                    join_dt = datetime.fromtimestamp(join_time_raw / 1000, tz=timezone.utc)
                    join_time_text = join_dt.strftime("%d.%m.%Y %H:%M")
                except Exception:
                    pass

            permissions_text = (
                "\n".join([f"  - {p}" for p in permissions])
                if permissions else "  - Стандартные"
            )

            response = (
                f"Статус бота\n\n"
                f"Чат: {chat_title}\n"
                f"ID: {chat_id}\n"
                f"Бот: @{bot_username}\n\n"
                f"Статус: {status_text}\n"
                f"Владелец: {'Да' if is_owner else 'Нет'}\n"
                f"Админ: {'Да' if is_admin else 'Нет'}\n"
            )
            if alias:
                response += f"Подпись: {alias}\n"
            response += f"Вступление: {join_time_text}\n\nПрава:\n{permissions_text}"

            await event.message.answer(response)
        else:
            await event.message.answer(
                f"Не удалось получить статус бота\n\n"
                f"Возможно бот не участник чата или чат недоступен"
            )

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('botstatusall'))
@admin_only
async def cmd_bot_status_all(event: MessageCreated):
    """Статус бота во всех чатах"""
    try:
        await event.message.answer("Проверка статуса бота во всех чатах...")

        await sync_all_bot_statuses()

        all_statuses = await db.get_all_bot_statuses()

        if not all_statuses:
            await event.message.answer("Нет данных о статусах бота")
            return

        owner_chats  = []
        admin_chats  = []
        member_chats = []

        for status in all_statuses:
            chat = status.chat
            chat_info = {
                'title': chat.chat_title if chat else f"ID: {status.chat_id}",
                'chat_id': status.chat_id,
                'permissions_count': len(json.loads(status.permissions)) if status.permissions else 0
            }

            if status.is_owner:
                owner_chats.append(chat_info)
            elif status.is_admin:
                admin_chats.append(chat_info)
            else:
                member_chats.append(chat_info)

        response = (
            f"Статус бота\n\n"
            f"Всего: {len(all_statuses)}\n"
            f"Владелец: {len(owner_chats)}\n"
            f"Админ: {len(admin_chats)}\n"
            f"Участник: {len(member_chats)}\n\n"
        )

        if owner_chats:
            response += "Владелец:\n"
            for c in owner_chats[:5]:
                response += f"  - {c['title']}\n"
            response += "\n"

        if admin_chats:
            response += "Админ:\n"
            for c in admin_chats[:10]:
                response += f"  - {c['title']} ({c['permissions_count']} прав)\n"
            response += "\n"

        if member_chats:
            response += f"Участник: {len(member_chats)} чатов\n"

        await event.message.answer(response)

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('syncbotstatus'))
@admin_only
async def cmd_sync_bot_status(event: MessageCreated):
    """Принудительная синхронизация статусов бота"""
    try:
        await event.message.answer("Синхронизация статусов бота...")

        result = await sync_all_bot_statuses()

        await event.message.answer(
            f"Готово\n\n"
            f"Проверено: {result['total_checked']}\n"
            f"Успешно: {result['successful']}\n"
            f"Владелец: {result['owner_count']}\n"
            f"Админ: {result['admin_count']}\n"
            f"Ошибок: {result['errors']}"
        )

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('adminchats'))
@admin_only
async def cmd_admin_chats(event: MessageCreated):
    """Список чатов где бот админ"""
    try:
        admin_statuses = await db.get_bot_admin_chats()

        if not admin_statuses:
            await event.message.answer(
                "Бот не админ ни в одном чате\n\n/syncbotstatus для обновления"
            )
            return

        response = f"Чаты где бот админ ({len(admin_statuses)}):\n\n"

        for idx, status in enumerate(admin_statuses[:20], 1):
            chat = status.chat
            chat_title = chat.chat_title if chat else f"ID: {status.chat_id}"

            permissions = []
            if status.permissions:
                try:
                    permissions = json.loads(status.permissions)
                except Exception:
                    pass

            key_perms = []
            perm_map = {
                'read_all_messages': 'чтение',
                'add_remove_members': 'участники',
                'pin_message':        'закреп',
                'delete_message':     'удаление'
            }
            for p, label in perm_map.items():
                if p in permissions:
                    key_perms.append(label)

            perms_str = f" [{', '.join(key_perms)}]" if key_perms else ""
            join_str  = (
                f" ({status.join_time.strftime('%d.%m.%Y')})"
                if status.join_time else ""
            )

            response += f"{idx}. {chat_title}{join_str}{perms_str}\n"

        if len(admin_statuses) > 20:
            response += f"\n...и ещё {len(admin_statuses) - 20}"

        await event.message.answer(response)

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('syncnow'))
@admin_only
async def cmd_sync_now(event: MessageCreated):
    """Принудительная синхронизация всех данных"""
    try:
        await event.message.answer("Запуск полной синхронизации...")

        synced = await sync_chats_from_api()

        api_chats = await api_get_all_chats()
        new_chats = 0

        for chat_data in api_chats:
            if not isinstance(chat_data, dict):
                continue

            try:
                chat_id = chat_data.get('chat_id') or chat_data.get('id')
                if not chat_id:
                    continue

                chat_id = validate_id(chat_id, "chat_id", allow_negative=True)

                if chat_id not in processed_chats:
                    await sync_chat_history_api(chat_id)
                    processed_chats.add(chat_id)
                    new_chats += 1

            except ValidationError:
                continue

        members_result  = await sync_all_chats_members_api()
        messages_result = await sync_new_messages_api()

        await event.message.answer(
            f"Синхронизация завершена\n\n"
            f"Чатов из API: {synced}\n"
            f"Новых (с историей): {new_chats}\n"
            f"Участников: {members_result['total_members']}\n"
            f"Новых сообщений: {messages_result['total_new']}"
        )

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('stats'))
@admin_only
async def cmd_stats(event: MessageCreated):
    """Статистика"""
    try:
        chat_id_raw = event.chat.chat_id

        try:
            chat_id = validate_id(chat_id_raw, "chat_id", allow_negative=True)
        except ValidationError as e:
            await event.message.answer(f"Ошибка: {e}")
            return

        total      = await db.get_stats()
        chat_total = await db.get_stats(chat_id)
        chat_stats = await db.get_chat_stats(chat_id)

        types_text = "\n".join([
            f"  - {k}: {v}" for k, v in chat_stats['message_types'].items()
        ])

        await event.message.answer(
            f"Статистика\n\n"
            f"Глобально: {total}\n\n"
            f"Этот чат:\n"
            f"Сообщений: {chat_total}\n"
            f"Участников: {chat_stats['member_count']}\n\n"
            f"Типы:\n{types_text}"
        )

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('members'))
@admin_only
async def cmd_members(event: MessageCreated):
    """Список участников"""
    try:
        chat_id_raw = event.chat.chat_id

        try:
            chat_id = validate_id(chat_id_raw, "chat_id", allow_negative=True)
        except ValidationError as e:
            await event.message.answer(f"Ошибка: {e}")
            return

        members = await db.get_chat_members(chat_id)

        if not members:
            await event.message.answer("Участники не найдены")
            return

        txt = f"Участники ({len(members)}):\n\n"

        for idx, member in enumerate(members[:20], 1):
            user = member.user
            name_parts = []
            if user.first_name:
                name_parts.append(user.first_name)
            if user.last_name:
                name_parts.append(user.last_name)
            name  = " ".join(name_parts) or "Без имени"
            uname = f"@{user.username}" if user.username else f"ID: {user.user_id}"
            txt += f"{idx}. {name} ({uname})\n"

        if len(members) > 20:
            txt += f"\n...и ещё {len(members) - 20}"

        await event.message.answer(txt)

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('chatinfo'))
@admin_only
async def cmd_chat_info(event: MessageCreated):
    """Информация о чате"""
    try:
        chat_id_raw = event.chat.chat_id
        chat_title  = event.chat.title or 'Без названия'

        try:
            chat_id    = validate_id(chat_id_raw, "chat_id", allow_negative=True)
            chat_title = validate_string(chat_title, max_length=255)
        except ValidationError as e:
            await event.message.answer(f"Ошибка: {e}")
            return

        stats          = await db.get_chat_stats(chat_id)
        total_messages = await db.get_stats(chat_id)

        in_processed = "Да" if chat_id in processed_chats else "Нет"
        remaining    = await rate_limiter.get_remaining(ADMIN_USER_ID)

        await event.message.answer(
            f"Информация о чате\n\n"
            f"Название: {chat_title}\n"
            f"ID: {chat_id}\n"
            f"Участников: {stats['member_count']}\n"
            f"Сообщений: {total_messages}\n"
            f"История загружена: {in_processed}\n\n"
            f"Rate limit: {remaining} запросов доступно\n"
            f"Синхронизация каждые {SYNC_INTERVAL // 60} мин"
        )

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('help'))
@admin_only
async def cmd_help(event: MessageCreated):
    """Справка"""
    try:
        await event.message.answer(
            "Справка\n\n"
            "Основные:\n"
            "/start       — приветствие\n"
            "/stats       — статистика\n"
            "/members     — участники чата\n"
            "/chatinfo    — информация о чате\n"
            "/chats       — список всех чатов\n"
            "/send        — отправить сообщение\n"
            "/searchchat  — поиск чата (отладка)\n\n"
            "Синхронизация:\n"
            "/syncnow      — полная синхронизация\n"
            "/forcehistory — загрузка истории\n\n"
            "Статус бота:\n"
            "/botstatus    — в текущем чате\n"
            "/botstatusall — во всех чатах\n"
            "/syncbotstatus — обновить статусы\n"
            "/adminchats   — где бот админ\n\n"
            "Диагностика:\n"
            "/debug    — последние сообщения из БД\n"
            "/security — статус безопасности\n\n"
            "Отправка (одна или несколько целей):\n"
            "/send <ID> текст\n"
            "/send <ID1>,<ID2>,<ID3> текст\n"
            '/send "название" текст\n'
            '/send "Чат А","Чат Б" текст\n'
            "/send user:<ID> текст\n"
            "/send --md <цели> текст\n"
            "/send --html <цели> текст\n"
            "/send --silent <цели> текст\n"
            "/send --nopreview <цели> текст"
        )
    except Exception as e:
        print(f"Ошибка help: {e}")

@dp.message_created(Command('debug'))
@admin_only
async def cmd_debug(event: MessageCreated):
    """Диагностика"""
    try:
        chat_id_raw = event.chat.chat_id

        try:
            chat_id = validate_id(chat_id_raw, "chat_id", allow_negative=True)
        except ValidationError as e:
            await event.message.answer(f"Ошибка: {e}")
            return

        messages = await db_fetch(
            "SELECT message_id, text, message_date, message_type "
            "FROM messages WHERE chat_id = :chat_id "
            "ORDER BY message_date DESC LIMIT 5",
            {"chat_id": chat_id}
        )

        txt  = f"Диагностика\n\nChat ID: {chat_id}\n"
        txt += f"DB Engine: {'' if db.engine else ''}\n"
        txt += f"DB Session: {'' if db.session else ''}\n"
        txt += f"Retry: {API_RETRY_MAX_ATTEMPTS} попыток, "
        txt += f"задержка {API_RETRY_INITIAL_DELAY}-{API_RETRY_MAX_DELAY}с\n\n"

        if not messages:
            txt += "В БД нет сообщений для этого чата\n"
        else:
            txt += f"Последние {len(messages)} сообщений:\n\n"
            for msg in messages:
                msg_text = msg[1][:50] if msg[1] else 'Нет текста'
                txt += (
                    f"- ID: {msg[0]}\n"
                    f"  Тип: {msg[3]}\n"
                    f"  Текст: {msg_text}...\n"
                    f"  Дата: {msg[2]}\n\n"
                )

        await event.message.answer(txt)

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_created(Command('security'))
@admin_only
async def cmd_security(event: MessageCreated):
    """Статус безопасности"""
    try:
        sender  = event.message.sender
        user_id = validate_id(sender.user_id, "user_id")

        remaining = await rate_limiter.get_remaining(user_id)

        try:
            security_stats = await db_fetch(
                "SELECT severity, COUNT(*) as cnt "
                "FROM security_log "
                "WHERE created_at > NOW() - INTERVAL '24 hours' "
                "GROUP BY severity ORDER BY severity"
            )

            security_text = "\n".join([
                f"  - {row[0]}: {row[1]}" for row in security_stats
            ])

            if not security_text:
                security_text = "  - Инцидентов нет"

        except Exception:
            security_text = "  - Логирование недоступно"

        await event.message.answer(
            f"Безопасность\n\n"
            f"Rate Limit: {config.RATE_LIMIT_REQUESTS} req/{config.RATE_LIMIT_WINDOW}s\n"
            f"Доступно: {remaining}\n\n"
            f"API Retry: до {API_RETRY_MAX_ATTEMPTS} попыток\n"
            f"Задержка: {API_RETRY_INITIAL_DELAY}с {API_RETRY_MAX_DELAY}с "
            f"(x{API_RETRY_BACKOFF_FACTOR})\n\n"
            f"Валидация: включена\n"
            f"Макс. файл: {format_size(MAX_FILE_SIZE)}\n\n"
            f"Инциденты за 24ч:\n{security_text}\n\n"
            f"Админ: {ADMIN_USER_ID}"
        )

    except Exception as e:
        await event.message.answer(f"Ошибка: {e}")
        traceback.print_exc()

@dp.message_edited()
async def on_message_edited(event):
    """Обработка редактирования"""
    try:
        message   = event.message
        body      = getattr(message, 'body', None)
        message_id = getattr(body, 'mid', None) if body else None

        if not message_id:
            return

        try:
            chat_id    = validate_id(event.chat.chat_id, "chat_id", allow_negative=True)
            message_id = validate_message_id(message_id, allow_none=False)
        except ValidationError:
            return

        new_text = getattr(body, 'text', None) if body else None

        try:
            new_text = validate_string(new_text, max_length=4096, field_name="text", allow_none=True)
        except ValidationError:
            new_text = None

        old_message = await db.get_message(chat_id, message_id)

        if old_message:
            await db.save_message_edit(
                chat_id=chat_id,
                message_id=message_id,
                old_text=old_message.text,
                old_caption=old_message.caption
            )

            await db.update_message(
                chat_id=chat_id,
                message_id=message_id,
                text=new_text
            )

            print(f"Сообщение {message_id} отредактировано")

    except Exception as e:
        print(f"Ошибка on_message_edited: {e}")
        traceback.print_exc()

@dp.message_created()
async def handle_all_messages(event: MessageCreated):
    """Обработка всех новых сообщений"""
    await log_message(event)

async def main():
    """Основная функция запуска"""
    try:
        print("\n" + "=" * 70)
        print("ЗАПУСК ЗАЩИЩЁННОГО БОТА-ЛОГГЕРА ДЛЯ MAX MESSENGER")
        print("=" * 70)

        await db.connect()
        print("PostgreSQL подключен")

        await db.create_tables()
        print("Таблицы готовы (включая security_log)")

        global security_logger
        security_logger = SecurityLogger(db)

        count = await db.get_stats()
        print(f"БД работает (записей: {count})")

        print("\nНачальная синхронизация чатов из API...")
        synced = await sync_chats_from_api()
        print(f"Синхронизировано {synced} чатов")

        print("\n" + "=" * 70)
        print("НАСТРОЙКИ:")
        print(f"Администратор: {ADMIN_USER_ID}")
        print(f"Интервал синхронизации: {SYNC_INTERVAL // 60} минут")
        print(f"MAX API: {MAX_API_BASE_URL}")
        print(f"Токен: {config.BOT_TOKEN[:15]}...")
        print(f"Папка медиа: {config.MEDIA_FOLDER}")
        print(f"Скачивание медиа: {'Вкл' if config.DOWNLOAD_MEDIA else 'Выкл'}")
        print(f"Rate limit: {config.RATE_LIMIT_REQUESTS} req/{config.RATE_LIMIT_WINDOW}s")
        print(f"Макс. файл: {format_size(MAX_FILE_SIZE)}")
        print(f"API Retry: до {API_RETRY_MAX_ATTEMPTS} попыток, "
              f"задержка {API_RETRY_INITIAL_DELAY}с {API_RETRY_MAX_DELAY}с "
              f"(x{API_RETRY_BACKOFF_FACTOR})")
        print(f"DB Engine: {type(db.engine).__name__}")
        print(f"DB Session: {type(db.session).__name__}")
        print("=" * 70 + "\n")

        try:
            await bot.delete_webhook()
            print("Webhook удалён\n")
        except Exception as e:
            print(f"Ошибка удаления webhook: {e}\n")

        print("Запуск задач...")

        sync_task    = asyncio.create_task(hourly_sync_task())
        polling_task = asyncio.create_task(dp.start_polling(bot))

        print("=" * 70)
        print("БОТ РАБОТАЕТ!")
        print("=" * 70 + "\n")

        await asyncio.gather(sync_task, polling_task)

    except KeyboardInterrupt:
        print("\nОстановка...")
    except Exception as e:
        print(f"\nКРИТИЧЕСКАЯ ОШИБКА: {e}")
        traceback.print_exc()
    finally:
        print("\nЗавершение...")
        await db.disconnect()
        print("Бот остановлен\n")

async def run_server():
    """Запуск FastAPI"""
    config_server = uvicorn.Config(app, host="127.0.0.1", port=9000, log_level="info")
    server = uvicorn.Server(config_server)
    await server.serve()

async def combined():
    """Комбинированный запуск"""
    await asyncio.gather(main(), run_server())

if __name__ == "__main__":
    try:
        asyncio.run(combined())
    except KeyboardInterrupt:
        print("\nПрограмма завершена")
    except Exception as e:
        print(f"\nФатальная ошибка: {e}")
        traceback.print_exc()
