"""
Модуль валидации и санитизации входных данных (ФИНАЛЬНАЯ ВЕРСИЯ)
"""
import re
import os
from typing import Optional, Any
from datetime import datetime

class ValidationError(Exception):
    """Ошибка валидации данных"""
    pass

class SecurityError(Exception):
    """Ошибка безопасности"""
    pass

def validate_id(value: Any, name: str = "ID", allow_none: bool = False, allow_negative: bool = True) -> Optional[int]:
    """
    Валидация числового ID

    Args:
        value: Значение для проверки
        name: Название поля
        allow_none: Разрешить None
        allow_negative: Разрешить отрицательные значения (для chat_id групп)

    Returns:
        Валидированный ID или None
    """
    if value is None:
        if allow_none:
            return None
        raise ValidationError(f"{name} не может быть пустым")

    try:
        id_value = int(value)

        MIN_BIGINT = -9223372036854775808
        MAX_BIGINT = 9223372036854775807

        if id_value < MIN_BIGINT or id_value > MAX_BIGINT:
            raise ValidationError(
                f"{name} вне диапазона PostgreSQL BIGINT: {id_value}"
            )

        if not allow_negative and id_value < 0:
            raise ValidationError(
                f"{name} не может быть отрицательным: {id_value} "
                f"(используйте allow_negative=True)"
            )

        return id_value

    except ValueError:
        raise ValidationError(
            f"Некорректный {name}: '{value}' не является числом"
        )
    except TypeError:
        raise ValidationError(
            f"Некорректный тип для {name}: {type(value).__name__}"
        )

def validate_message_id(value: Any, allow_none: bool = False) -> Optional[str]:
    """
    Специальная валидация для message_id (строковый формат)

    Примеры валидных ID:
    - "mid.000000000777c38f019b269b6a5a448c"
    - "123456789"
    - "msg_abc123"
    """
    if value is None:
        if allow_none:
            return None
        raise ValidationError("message_id не может быть пустым")

    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:
            raise ValidationError(
                f"message_id должен быть строкой, получено: {type(value).__name__}"
            )

    value = value.strip()

    if not value:
        raise ValidationError("message_id не может быть пустым")

    value = value.replace('\x00', '')

    if len(value) > 100:
        raise ValidationError(
            f"message_id слишком длинный: {len(value)} символов (макс 100)"
        )

    if not re.match(r'^[a-zA-Z0-9\.\-_]+$', value):
        raise ValidationError(
            f"message_id содержит недопустимые символы: {value}"
        )

    return value

def validate_string(
    value: Any,
    max_length: int = 1000,
    min_length: int = 0,
    field_name: str = "поле",
    allow_none: bool = True,
    strip: bool = True,
    allow_empty: bool = True
) -> Optional[str]:
    """
    Валидация строкового значения
    """
    if value is None:
        if allow_none:
            return None
        raise ValidationError(f"{field_name} не может быть пустым")

    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:
            raise ValidationError(
                f"{field_name} должно быть строкой, получено: {type(value).__name__}"
            )

    value = value.replace('\x00', '')

    value = ''.join(
        char for char in value
        if char.isprintable() or char in '\n\r\t'
    )

    if strip:
        value = value.strip()

    if not allow_empty and len(value) == 0:
        raise ValidationError(f"{field_name} не может быть пустым")

    if len(value) < min_length:
        raise ValidationError(
            f"{field_name} слишком короткое "
            f"(минимум {min_length} символов, получено {len(value)})"
        )

    if len(value) > max_length:
        value = value[:max_length]

    return value if value else None

def validate_username(username: Any) -> Optional[str]:
    """
    Валидация username
    """
    if username is None:
        return None

    username = validate_string(
        username,
        max_length=100,
        field_name="username",
        allow_empty=False
    )

    if username is None:
        return None

    if not re.match(r'^[\w\-\.]{1,100}$', username, re.UNICODE):
        raise ValidationError(f"Недопустимый username: {username}")

    return username

def validate_chat_type(chat_type: Any) -> str:
    """
    Валидация типа чата (whitelist)
    """
    ALLOWED_TYPES = {
        'channel', 'group', 'dialog', 'private',
        'unknown', 'supergroup'
    }

    if chat_type is None:
        return 'unknown'

    chat_type = str(chat_type).lower().strip()

    if chat_type not in ALLOWED_TYPES:
        return 'unknown'

    return chat_type

def validate_message_type(message_type: Any) -> str:
    """
    Валидация типа сообщения (whitelist)
    """
    ALLOWED_TYPES = {
        'text', 'photo', 'video', 'audio', 'voice',
        'document', 'sticker', 'location', 'contact',
        'animation', 'video_note', 'image', 'file'
    }

    if message_type is None:
        return 'text'

    message_type = str(message_type).lower().strip()

    if message_type not in ALLOWED_TYPES:
        return 'text'

    return message_type

def validate_mime_type(mime_type: Any) -> Optional[str]:
    """
    Валидация MIME типа
    """
    if mime_type is None:
        return None

    mime_type = validate_string(
        mime_type,
        max_length=100,
        field_name="mime_type"
    )

    if mime_type is None:
        return None

    if not re.match(r'^[\w\-]+/[\w\-\+\.]+$', mime_type):
        raise ValidationError(f"Недопустимый MIME тип: {mime_type}")

    return mime_type

def validate_file_size(
    size: Any,
    max_size: int = 4 * 1024 * 1024 * 1024
) -> Optional[int]:
    """
    Валидация размера файла
    """
    if size is None:
        return None

    try:
        size = int(size)

        if size < 0:
            raise ValidationError(
                f"Размер файла не может быть отрицательным: {size}"
            )

        if size > max_size:
            raise ValidationError(
                f"Файл слишком большой: {size} байт (максимум {max_size})"
            )

        return size

    except (TypeError, ValueError):
        raise ValidationError(f"Некорректный размер файла: {size}")

def sanitize_filename(filename: str) -> str:
    """
    Очистка имени файла от опасных символов
    """
    if not filename:
        raise ValidationError("Имя файла пустое")

    filename = os.path.basename(filename)

    safe_name = re.sub(r'[^\w\s\-\.]', '', filename, flags=re.UNICODE)
    safe_name = safe_name.strip().replace(' ', '_')

    if safe_name.startswith('.') or safe_name in ('', '.', '..'):
        raise ValidationError(f"Недопустимое имя файла: {filename}")

    if len(safe_name) > 200:
        name, ext = os.path.splitext(safe_name)
        safe_name = name[:200-len(ext)] + ext

    return safe_name

def validate_file_path(file_path: str, allowed_directory: str) -> str:
    """
    Проверка пути к файлу (Directory Traversal защита)
    """
    if not file_path:
        raise ValidationError("Путь к файлу пустой")

    real_path = os.path.realpath(os.path.abspath(file_path))
    allowed_path = os.path.realpath(os.path.abspath(allowed_directory))

    if not real_path.startswith(allowed_path + os.sep):
        raise SecurityError(
            f"Попытка записи за пределы разрешённой директории: {file_path}"
        )

    return real_path

def validate_url(url: Any) -> Optional[str]:
    """
    Базовая валидация URL
    """
    if url is None:
        return None

    url = validate_string(url, max_length=2000, field_name="URL")

    if url is None:
        return None

    if not url.startswith(('https://', 'http://')):
        raise ValidationError(f"Недопустимый протокол URL: {url}")

    if not re.match(r'^https?://[\w\-\.]+(:\d+)?(/[\w\-\./?%&=]*)?$', url):
        raise ValidationError(f"Недопустимый формат URL: {url}")

    return url

def validate_timestamp(timestamp: Any) -> Optional[datetime]:
    """
    Валидация и конвертация timestamp в datetime
    """
    if timestamp is None:
        return None

    try:
        timestamp = int(timestamp)

        if timestamp > 10000000000:
            timestamp = timestamp / 1000

        if timestamp < 946684800 or timestamp > 4102444800:
            raise ValidationError(
                f"Timestamp вне разумного диапазона: {timestamp}"
            )

        dt = datetime.fromtimestamp(timestamp)

        if dt.tzinfo is not None:
            from datetime import timezone
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)

        return dt

    except (TypeError, ValueError, OSError) as e:
        raise ValidationError(f"Некорректный timestamp: {timestamp} ({e})")

def validate_boolean(value: Any) -> bool:
    """
    Валидация булевого значения
    """
    if value is None:
        return False

    if isinstance(value, bool):
        return value

    if isinstance(value, str):
        return value.lower() in ('true', '1', 'yes', 'on')

    if isinstance(value, int):
        return value != 0

    return bool(value)

ALLOWED_SORT_COLUMNS = {
    'message_id', 'user_id', 'chat_id', 'message_date',
    'created_at', 'username', 'first_name', 'last_name'
}

def validate_sort_column(column: str) -> str:
    """
    Валидация имени колонки для сортировки (whitelist)
    """
    if column not in ALLOWED_SORT_COLUMNS:
        raise ValidationError(
            f"Недопустимая колонка для сортировки: {column}"
        )
    return column

def validate_sort_order(order: str) -> str:
    """
    Валидация направления сортировки (whitelist)
    """
    order = order.upper()
    if order not in ('ASC', 'DESC'):
        raise ValidationError(
            f"Недопустимое направление сортировки: {order}"
        )
    return order
