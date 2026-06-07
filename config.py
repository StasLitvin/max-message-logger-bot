"""
Конфигурация бота с валидацией
"""
import os
from dotenv import load_dotenv

load_dotenv()

BOT_TOKEN = os.getenv('BOT_TOKEN')
if not BOT_TOKEN:
    raise ValueError("BOT_TOKEN не установлен в переменных окружения")

DB_HOST = os.getenv('DB_HOST', 'localhost')
DB_PORT = int(os.getenv('DB_PORT', 5432))
DB_NAME = os.getenv('DB_NAME', 'max_logger')
DB_USER = os.getenv('DB_USER', 'postgres')
DB_PASSWORD = os.getenv('DB_PASSWORD', '')

DOWNLOAD_MEDIA = os.getenv('DOWNLOAD_MEDIA', 'true').lower() == 'true'
MEDIA_FOLDER = os.getenv('MEDIA_FOLDER', 'media')

if DOWNLOAD_MEDIA:
    os.makedirs(MEDIA_FOLDER, mode=0o755, exist_ok=True)

MAX_FILE_SIZE = int(os.getenv('MAX_FILE_SIZE', 4 * 1024 * 1024 * 1024))
RATE_LIMIT_REQUESTS = int(os.getenv('RATE_LIMIT_REQUESTS', 20))
RATE_LIMIT_WINDOW = int(os.getenv('RATE_LIMIT_WINDOW', 60))

ADMIN_USER_ID = int(os.getenv('ADMIN_USER_ID', 120432646))

SYNC_INTERVAL = int(os.getenv('SYNC_INTERVAL', 3600))
MAX_API_BASE_URL = "https://platform-api.max.ru"
