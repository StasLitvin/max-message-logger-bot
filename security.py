"""
Дополнительные меры безопасности
"""
import asyncio
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List
import hashlib

class RateLimiter:
    """
    Rate Limiter для защиты от флуда
    """

    def __init__(self, max_requests: int = 20, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window = timedelta(seconds=window_seconds)
        self.requests: Dict[int, List[datetime]] = defaultdict(list)
        self._lock = asyncio.Lock()

    async def is_allowed(self, user_id: int) -> bool:
        """
        Проверка, разрешён ли запрос для пользователя
        """
        async with self._lock:
            now = datetime.now()

            self.requests[user_id] = [
                req_time for req_time in self.requests[user_id]
                if now - req_time < self.window
            ]

            if len(self.requests[user_id]) >= self.max_requests:
                return False

            self.requests[user_id].append(now)
            return True

    async def get_remaining(self, user_id: int) -> int:
        """
        Получить количество оставшихся запросов
        """
        async with self._lock:
            now = datetime.now()
            self.requests[user_id] = [
                req_time for req_time in self.requests[user_id]
                if now - req_time < self.window
            ]
            return max(0, self.max_requests - len(self.requests[user_id]))

class SecurityLogger:
    """
    Логгер подозрительной активности
    """

    def __init__(self, db=None):
        self.db = db

    async def log_suspicious_activity(
            self,
            user_id: int,
            action: str,
            details: str,
            severity: str = "WARNING"
    ):
        """
        Логирование подозрительной активности
        """
        print(f"SECURITY [{severity}]: User {user_id} | {action} | {details}")

        if self.db:
            try:
                await self.db.pool.execute("""
                    INSERT INTO security_log (user_id, action, details, severity, created_at)
                    VALUES ($1, $2, $3, $4, NOW())
                    ON CONFLICT DO NOTHING
                """, user_id, action, details, severity)
            except Exception as e:
                print(f"Ошибка записи в security_log: {e}")

    async def log_validation_error(self, user_id: int, field: str, value: str, error: str):
        """
        Логирование ошибки валидации
        """
        await self.log_suspicious_activity(
            user_id=user_id,
            action="VALIDATION_ERROR",
            details=f"Field: {field}, Value: {value[:100]}, Error: {error}",
            severity="INFO"
        )

    async def log_rate_limit(self, user_id: int):
        """
        Логирование превышения rate limit
        """
        await self.log_suspicious_activity(
            user_id=user_id,
            action="RATE_LIMIT_EXCEEDED",
            details="Too many requests",
            severity="WARNING"
        )

def hash_token(token: str, length: int = 10) -> str:
    """
    Безопасное хеширование токена для использования в именах файлов
    """
    if not token:
        return hashlib.md5(str(datetime.now().timestamp()).encode()).hexdigest()[:length]

    return hashlib.sha256(token.encode()).hexdigest()[:length]
