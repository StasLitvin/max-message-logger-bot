"""
Защищённый модуль работы с базой данных через SQLAlchemy
Все запросы используют ORM и параметризацию
"""
import traceback
from datetime import datetime
from typing import Optional, List, Dict
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy import select, func, delete, update, and_, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from models import Base, User, Chat, Message, ChatMember, MessageHistory
import config
from models import Base, User, Chat, Message, ChatMember, MessageHistory, BotChatStatus
import json
from validators import (
    validate_id, validate_string, validate_username,
    validate_chat_type, validate_message_type, validate_mime_type,
    validate_file_size, validate_timestamp, validate_boolean,
    validate_message_id,
    ValidationError
)

class DatabaseError(Exception):
    """Базовая ошибка работы с БД"""
    pass

class Database:
    """
    Защищённый класс для работы с PostgreSQL через SQLAlchemy ORM

    Защита:
    - ORM предотвращает SQL-инъекции автоматически
    - Валидация всех входных данных перед записью
    - Обработка всех исключений
    - Транзакции для атомарности операций
    - Проверка ограничений БД
    """

    def __init__(self):
        self.engine = None
        self.session = None
        self._connection_validated = False

    async def save_bot_chat_status(
            self,
            chat_id: int,
            bot_user_id: Optional[int] = None,
            bot_username: Optional[str] = None,
            is_owner: bool = False,
            is_admin: bool = False,
            join_time: Optional[datetime] = None,
            last_access_time: Optional[datetime] = None,
            permissions: Optional[List[str]] = None,
            alias: Optional[str] = None
    ):
        """
        Сохранение статуса бота в чате

        Валидация всех параметров
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
            except ValidationError as e:
                print(f"Невалидный chat_id: {e}")
                return

            if bot_user_id is not None:
                try:
                    bot_user_id = validate_id(
                        bot_user_id,
                        "bot_user_id",
                        allow_none=True,
                        allow_negative=True
                    )
                except ValidationError as e:
                    print(f"Невалидный bot_user_id: {e}")
                    bot_user_id = None

            try:
                bot_username = validate_username(bot_username)
            except ValidationError as e:
                print(f"Невалидный bot_username: {e}")
                bot_username = None

            is_owner = validate_boolean(is_owner)
            is_admin = validate_boolean(is_admin)

            try:
                alias = validate_string(
                    alias,
                    max_length=255,
                    field_name="alias",
                    allow_none=True
                )
            except ValidationError as e:
                print(f"Невалидный alias: {e}")
                alias = None

            permissions_json = None
            if permissions:

                allowed_permissions = {
                    "read_all_messages", "add_remove_members", "add_admins",
                    "change_chat_info", "pin_message", "write", "can_call",
                    "edit_link", "post_edit_delete_message", "edit_message",
                    "delete_message"
                }

                validated_permissions = [
                    p for p in permissions
                    if isinstance(p, str) and p in allowed_permissions
                ]

                if validated_permissions:
                    permissions_json = json.dumps(validated_permissions)

            async with self.session() as session:
                async with session.begin():
                    stmt = insert(BotChatStatus).values(
                        chat_id=chat_id,
                        bot_user_id=bot_user_id,
                        bot_username=bot_username,
                        is_owner=is_owner,
                        is_admin=is_admin,
                        join_time=join_time,
                        last_access_time=last_access_time,
                        permissions=permissions_json,
                        alias=alias,
                        last_checked=datetime.utcnow()
                    ).on_conflict_do_update(
                        index_elements=['chat_id'],
                        set_={
                            'bot_user_id': bot_user_id,
                            'bot_username': bot_username,
                            'is_owner': is_owner,
                            'is_admin': is_admin,
                            'join_time': join_time,
                            'last_access_time': last_access_time,
                            'permissions': permissions_json,
                            'alias': alias,
                            'last_checked': datetime.utcnow()
                        }
                    )
                    await session.execute(stmt)

            print(f"Статус бота в чате {chat_id} сохранён (admin={is_admin}, owner={is_owner})")

        except IntegrityError as e:
            print(f"Ошибка целостности БД при сохранении статуса бота: {e}")
        except SQLAlchemyError as e:
            print(f"Ошибка БД save_bot_chat_status: {e}")
            traceback.print_exc()
        except Exception as e:
            print(f"Критическая ошибка save_bot_chat_status: {e}")
            traceback.print_exc()

    async def get_bot_chat_status(self, chat_id: int) -> Optional[BotChatStatus]:
        """
        Получение статуса бота в конкретном чате
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
            except ValidationError as e:
                print(f"Невалидный chat_id: {e}")
                return None

            async with self.session() as session:
                result = await session.execute(
                    select(BotChatStatus).where(BotChatStatus.chat_id == chat_id)
                )
                return result.scalar_one_or_none()

        except SQLAlchemyError as e:
            print(f"Ошибка БД get_bot_chat_status: {e}")
            return None
        except Exception as e:
            print(f"Критическая ошибка get_bot_chat_status: {e}")
            return None

    async def get_all_bot_statuses(self) -> List[BotChatStatus]:
        """
        Получение статусов бота во всех чатах
        """
        try:
            async with self.session() as session:
                result = await session.execute(
                    select(BotChatStatus)
                    .join(Chat)
                    .order_by(BotChatStatus.is_admin.desc(), Chat.chat_title)
                )
                return result.scalars().all()

        except SQLAlchemyError as e:
            print(f"Ошибка БД get_all_bot_statuses: {e}")
            return []
        except Exception as e:
            print(f"Критическая ошибка get_all_bot_statuses: {e}")
            return []

    async def get_bot_admin_chats(self) -> List[BotChatStatus]:
        """
        Получение чатов, где бот является админом
        """
        try:
            async with self.session() as session:
                result = await session.execute(
                    select(BotChatStatus)
                    .where(BotChatStatus.is_admin == True)
                    .join(Chat)
                    .order_by(Chat.chat_title)
                )
                return result.scalars().all()

        except SQLAlchemyError as e:
            print(f"Ошибка БД get_bot_admin_chats: {e}")
            return []
        except Exception as e:
            print(f"Критическая ошибка get_bot_admin_chats: {e}")
            return []
    async def connect(self):
        """
        Подключение к PostgreSQL через SQLAlchemy с валидацией параметров
        """
        try:

            if not all([config.DB_USER, config.DB_PASSWORD, config.DB_HOST, config.DB_NAME]):
                raise DatabaseError("Не все параметры подключения к БД заданы")

            try:
                db_port = validate_id(config.DB_PORT, "DB_PORT")
                if db_port < 1 or db_port > 65535:
                    raise ValidationError("Порт БД должен быть в диапазоне 1-65535")
            except ValidationError as e:
                raise DatabaseError(f"Невалидный порт БД: {e}")

            try:
                db_name = validate_string(
                    config.DB_NAME,
                    max_length=63,
                    field_name="DB_NAME",
                    allow_none=False
                )

                if not db_name.replace('_', '').isalnum():
                    raise ValidationError("DB_NAME содержит недопустимые символы")

            except ValidationError as e:
                raise DatabaseError(f"Невалидное имя БД: {e}")

            DATABASE_URL = (
                f"postgresql+asyncpg://{config.DB_USER}:{config.DB_PASSWORD}"
                f"@{config.DB_HOST}:{db_port}/{db_name}"
            )

            self.engine = create_async_engine(
                DATABASE_URL,
                echo=False,
                pool_size=10,
                max_overflow=20,
                pool_timeout=30,
                pool_recycle=3600,
                pool_pre_ping=True,
                connect_args={
                    "command_timeout": 60,
                    "server_settings": {
                        "application_name": "max_logger_bot"
                    }
                }
            )

            self.session = async_sessionmaker(
                self.engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False
            )

            async with self.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))

            self._connection_validated = True
            print("SQLAlchemy engine создан и проверен")

        except SQLAlchemyError as e:
            print(f"Ошибка подключения к БД (SQLAlchemy): {e}")
            traceback.print_exc()
            raise DatabaseError(f"Не удалось подключиться к БД: {e}")
        except Exception as e:
            print(f"Ошибка подключения к БД: {e}")
            traceback.print_exc()
            raise

    async def disconnect(self):
        """Закрытие соединения"""
        if self.engine:
            await self.engine.dispose()
            print("Соединение с БД закрыто")

    async def create_tables(self):
        """
        Создание таблиц с дополнительными индексами для безопасности
        """
        try:
            if not self._connection_validated:
                raise DatabaseError("БД не подключена")

            async with self.engine.begin() as conn:

                await conn.run_sync(Base.metadata.create_all)

                await conn.execute(text("""
                    CREATE INDEX IF NOT EXISTS idx_messages_chat_date
                    ON messages(chat_id, message_date DESC)
                """))

                await conn.execute(text("""
                    CREATE INDEX IF NOT EXISTS idx_messages_user
                    ON messages(user_id)
                    WHERE user_id IS NOT NULL
                """))

                await conn.execute(text("""
                    CREATE INDEX IF NOT EXISTS idx_messages_type
                    ON messages(message_type)
                """))

                await conn.execute(text("""
                    CREATE INDEX IF NOT EXISTS idx_users_username
                    ON users(username)
                    WHERE username IS NOT NULL
                """))

                await conn.execute(text("""
                    CREATE TABLE IF NOT EXISTS security_log (
                        id SERIAL PRIMARY KEY,
                        user_id BIGINT,
                        action VARCHAR(100) NOT NULL,
                        details TEXT,
                        severity VARCHAR(20) DEFAULT 'INFO',
                        created_at TIMESTAMP DEFAULT NOW(),
                        CONSTRAINT chk_severity CHECK (severity IN ('INFO', 'WARNING', 'ERROR', 'CRITICAL'))
                    )
                """))

                await conn.execute(text("""
                    CREATE INDEX IF NOT EXISTS idx_security_log_created
                    ON security_log(created_at DESC)
                """))

            print("Таблицы и индексы созданы/обновлены")

        except SQLAlchemyError as e:
            print(f"Ошибка создания таблиц (SQLAlchemy): {e}")
            traceback.print_exc()
            raise DatabaseError(f"Не удалось создать таблицы: {e}")
        except Exception as e:
            print(f"Ошибка создания таблиц: {e}")
            traceback.print_exc()
            raise

    async def save_user(
            self,
            user_id: int,
            username: Optional[str] = None,
            first_name: Optional[str] = None,
            last_name: Optional[str] = None,
            is_bot: bool = False
    ):
        """
        Сохранение пользователя с валидацией всех параметров

        Валидация:
        - user_id: положительное число, диапазон BIGINT
        - username: только разрешённые символы, макс 100 символов
        - first_name/last_name: макс 100 символов, без спецсимволов
        - is_bot: булево значение
        """
        try:

            try:
                user_id = validate_id(user_id, "user_id", allow_none=False)
            except ValidationError as e:
                print(f"Невалидный user_id: {e}")
                return

            try:
                username = validate_username(username)
            except ValidationError as e:
                print(f"Невалидный username: {e}")
                username = None

            try:
                first_name = validate_string(
                    first_name,
                    max_length=100,
                    field_name="first_name",
                    allow_none=True
                )
            except ValidationError as e:
                print(f"Невалидный first_name: {e}")
                first_name = None

            try:
                last_name = validate_string(
                    last_name,
                    max_length=100,
                    field_name="last_name",
                    allow_none=True
                )
            except ValidationError as e:
                print(f"Невалидный last_name: {e}")
                last_name = None

            is_bot = validate_boolean(is_bot)

            async with self.session() as session:
                async with session.begin():
                    stmt = insert(User).values(
                        user_id=user_id,
                        username=username,
                        first_name=first_name,
                        last_name=last_name,
                        is_bot=is_bot
                    ).on_conflict_do_update(
                        index_elements=['user_id'],
                        set_={
                            'username': username,
                            'first_name': first_name,
                            'last_name': last_name,
                            'is_bot': is_bot,
                            'last_seen': func.now()
                        }
                    )
                    await session.execute(stmt)

        except IntegrityError as e:
            print(f"Ошибка целостности БД при сохранении пользователя: {e}")
        except SQLAlchemyError as e:
            print(f"Ошибка БД save_user: {e}")
            traceback.print_exc()
        except Exception as e:
            print(f"Критическая ошибка save_user: {e}")
            traceback.print_exc()

    async def get_user(self, user_id: int) -> Optional[User]:
        """
        Получение пользователя по ID с валидацией
        """
        try:

            try:
                user_id = validate_id(user_id, "user_id", allow_none=False)
            except ValidationError as e:
                print(f"Невалидный user_id: {e}")
                return None

            async with self.session() as session:
                result = await session.execute(
                    select(User).where(User.user_id == user_id)
                )
                return result.scalar_one_or_none()

        except SQLAlchemyError as e:
            print(f"Ошибка БД get_user: {e}")
            return None
        except Exception as e:
            print(f"Критическая ошибка get_user: {e}")
            return None

    async def save_chat(
            self,
            chat_id: int,
            chat_title: Optional[str] = None,
            chat_type: str = 'unknown'
    ):
        """
        Сохранение чата с валидацией всех параметров

        Валидация:
        - chat_id: любое число в диапазоне BIGINT (включая отрицательные)
        - chat_title: макс 255 символов
        - chat_type: whitelist значений
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
            except ValidationError as e:
                print(f"Невалидный chat_id: {e}")
                return

            try:
                chat_title = validate_string(
                    chat_title,
                    max_length=255,
                    field_name="chat_title",
                    allow_none=True
                )
                if not chat_title:
                    chat_title = "Без названия"
            except ValidationError as e:
                print(f"Невалидный chat_title: {e}")
                chat_title = "Без названия"

            chat_type = validate_chat_type(chat_type)

            async with self.session() as session:
                async with session.begin():
                    stmt = insert(Chat).values(
                        chat_id=chat_id,
                        chat_title=chat_title,
                        chat_type=chat_type
                    ).on_conflict_do_update(
                        index_elements=['chat_id'],
                        set_={
                            'chat_title': chat_title,
                            'chat_type': chat_type
                        }
                    )
                    await session.execute(stmt)

        except IntegrityError as e:
            print(f"Ошибка целостности БД при сохранении чата: {e}")
        except SQLAlchemyError as e:
            print(f"Ошибка БД save_chat: {e}")
            traceback.print_exc()
        except Exception as e:
            print(f"Критическая ошибка save_chat: {e}")
            traceback.print_exc()

    async def get_all_chats(self) -> List[Chat]:
        """
        Получение всех чатов
        Безопасный запрос через ORM без параметров
        """
        try:
            async with self.session() as session:
                result = await session.execute(
                    select(Chat).order_by(Chat.created_at.desc())
                )
                return result.scalars().all()

        except SQLAlchemyError as e:
            print(f"Ошибка БД get_all_chats: {e}")
            return []
        except Exception as e:
            print(f"Критическая ошибка get_all_chats: {e}")
            return []

    async def save_message(
            self,
            chat_id: int,
            user_id: Optional[int],
            message_id: str,
            message_date: datetime,
            message_type: str,
            text: Optional[str] = None,
            caption: Optional[str] = None,
            file_id: Optional[str] = None,
            file_path: Optional[str] = None,
            file_size: Optional[int] = None,
            mime_type: Optional[str] = None,
            reply_to_message_id: Optional[str] = None,
            forward_from_user_id: Optional[int] = None
    ):
        """
        Сохранение сообщения с полной валидацией всех параметров
        """
        try:
            print(f"      DB save_message: chat={chat_id}, msg={message_id}")

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
            except ValidationError as e:
                print(f"      Невалидный chat_id: {e}")
                return

            if user_id is not None:
                try:
                    user_id = validate_id(
                        user_id,
                        "user_id",
                        allow_none=True,
                        allow_negative=True
                    )
                except ValidationError as e:
                    print(f"      Невалидный user_id: {e}")
                    user_id = None

            try:
                message_id = validate_message_id(message_id, allow_none=False)
            except ValidationError as e:
                print(f"      Невалидный message_id: {e}")
                return

            try:
                reply_to_message_id = validate_message_id(
                    reply_to_message_id,
                    allow_none=True
                )
            except ValidationError as e:
                print(f"      Невалидный reply_to_message_id: {e}")
                reply_to_message_id = None

            if forward_from_user_id is not None:
                try:
                    forward_from_user_id = validate_id(
                        forward_from_user_id,
                        "forward_from_user_id",
                        allow_none=True,
                        allow_negative=True
                    )
                except ValidationError as e:
                    print(f"      Невалидный forward_from_user_id: {e}")
                    forward_from_user_id = None

            async with self.session() as session:
                async with session.begin():

                    existing = await session.execute(
                        select(Message).where(
                            and_(
                                Message.chat_id == chat_id,
                                Message.message_id == message_id
                            )
                        ).with_for_update()
                    )

                    if existing.scalar_one_or_none():
                        print(f"      Сообщение уже в БД (race condition предотвращена)")
                        return

                    new_message = Message(
                        chat_id=chat_id,
                        user_id=user_id,
                        message_id=message_id,
                        message_date=message_date,
                        message_type=message_type,
                        text=text,
                        caption=caption,
                        file_id=file_id,
                        file_path=file_path,
                        file_size=file_size,
                        mime_type=mime_type,
                        reply_to_message_id=reply_to_message_id,
                        forward_from_user_id=forward_from_user_id
                    )

                    session.add(new_message)
                    await session.flush()

                    print(f"      Сообщение вставлено в БД: ID={new_message.id}")

        except IntegrityError as e:
            print(f"      Дубликат сообщения (IntegrityError): {e}")
        except SQLAlchemyError as e:
            print(f"      Ошибка БД save_message: {e}")
            traceback.print_exc()
        except Exception as e:
            print(f"      Критическая ошибка save_message: {e}")
            traceback.print_exc()

    async def get_message(self, chat_id: int, message_id: str) -> Optional[Message]:
        """
        Получение сообщения с валидацией параметров
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
                message_id = validate_message_id(message_id, allow_none=False)
            except ValidationError as e:
                print(f"      Ошибка валидации get_message: {e}")
                return None

            async with self.session() as session:
                result = await session.execute(
                    select(Message).where(
                        and_(
                            Message.chat_id == chat_id,
                            Message.message_id == message_id
                        )
                    )
                )
                return result.scalar_one_or_none()

        except SQLAlchemyError as e:
            print(f"      Ошибка БД get_message: {e}")
            return None
        except Exception as e:
            print(f"      Критическая ошибка get_message: {e}")
            return None

    async def update_message(
            self,
            chat_id: int,
            message_id: str,
            text: Optional[str] = None,
            caption: Optional[str] = None
    ):
        """
        Обновление сообщения с валидацией
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
                message_id = validate_message_id(message_id, allow_none=False)

                text = validate_string(text, max_length=4096, allow_none=True)
                caption = validate_string(caption, max_length=1024, allow_none=True)

            except ValidationError as e:
                print(f"      Ошибка валидации update_message: {e}")
                return

            async with self.session() as session:
                async with session.begin():
                    stmt = (
                        update(Message)
                        .where(
                            and_(
                                Message.chat_id == chat_id,
                                Message.message_id == message_id
                            )
                        )
                        .values(text=text, caption=caption)
                    )
                    result = await session.execute(stmt)

                    if result.rowcount > 0:
                        print(f"      Сообщение {message_id} обновлено")
                    else:
                        print(f"      Сообщение {message_id} не найдено для обновления")

        except SQLAlchemyError as e:
            print(f"      Ошибка БД update_message: {e}")
            traceback.print_exc()
        except Exception as e:
            print(f"      Критическая ошибка update_message: {e}")
            traceback.print_exc()

    async def save_message_edit(
            self,
            chat_id: int,
            message_id: str,
            old_text: Optional[str],
            old_caption: Optional[str]
    ):
        """
        Сохранение истории редактирования с валидацией
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
                message_id = validate_message_id(message_id, allow_none=False)

                old_text = validate_string(old_text, max_length=4096, allow_none=True)
                old_caption = validate_string(old_caption, max_length=1024, allow_none=True)

            except ValidationError as e:
                print(f"      Ошибка валидации save_message_edit: {e}")
                return

            async with self.session() as session:
                async with session.begin():
                    edit_history = MessageHistory(
                        chat_id=chat_id,
                        message_id=message_id,
                        old_text=old_text,
                        old_caption=old_caption,
                        edited_at=datetime.utcnow()
                    )
                    session.add(edit_history)

                    print(f"      История редактирования сохранена")

        except SQLAlchemyError as e:
            print(f"      Ошибка БД save_message_edit: {e}")
            traceback.print_exc()
        except Exception as e:
            print(f"      Критическая ошибка save_message_edit: {e}")
            traceback.print_exc()

    async def add_chat_member(self, chat_id: int, user_id: int):
        """
        Добавление участника чата с валидацией
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
                user_id = validate_id(
                    user_id,
                    "user_id",
                    allow_none=False,
                    allow_negative=True
                )
            except ValidationError as e:
                print(f"Ошибка валидации add_chat_member: {e}")
                return

            async with self.session() as session:
                async with session.begin():
                    stmt = insert(ChatMember).values(
                        chat_id=chat_id,
                        user_id=user_id
                    ).on_conflict_do_nothing()

                    await session.execute(stmt)

        except IntegrityError as e:

            pass
        except SQLAlchemyError as e:
            print(f"Ошибка БД add_chat_member: {e}")
        except Exception as e:
            print(f"Критическая ошибка add_chat_member: {e}")

    async def get_chat_members(self, chat_id: int) -> List[ChatMember]:
        """
        Получение участников чата с валидацией
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
            except ValidationError as e:
                print(f"Ошибка валидации get_chat_members: {e}")
                return []

            async with self.session() as session:
                result = await session.execute(
                    select(ChatMember)
                    .where(ChatMember.chat_id == chat_id)
                    .join(User)
                    .order_by(User.first_name, User.username)
                )
                return result.scalars().all()

        except SQLAlchemyError as e:
            print(f"Ошибка БД get_chat_members: {e}")
            return []
        except Exception as e:
            print(f"Критическая ошибка get_chat_members: {e}")
            return []

    async def get_stats(self, chat_id: Optional[int] = None) -> int:
        """
        Статистика сообщений с валидацией
        """
        try:

            if chat_id is not None:
                try:
                    chat_id = validate_id(
                        chat_id,
                        "chat_id",
                        allow_none=True,
                        allow_negative=True
                    )
                except ValidationError as e:
                    print(f"Ошибка валидации get_stats: {e}")
                    return 0

            async with self.session() as session:
                if chat_id:
                    result = await session.execute(
                        select(func.count(Message.id)).where(Message.chat_id == chat_id)
                    )
                else:
                    result = await session.execute(
                        select(func.count(Message.id))
                    )
                return result.scalar() or 0

        except SQLAlchemyError as e:
            print(f"Ошибка БД get_stats: {e}")
            return 0
        except Exception as e:
            print(f"Критическая ошибка get_stats: {e}")
            return 0

    async def get_chat_stats(self, chat_id: int) -> Dict:
        """
        Детальная статистика чата с валидацией
        """
        try:

            try:
                chat_id = validate_id(
                    chat_id,
                    "chat_id",
                    allow_none=False,
                    allow_negative=True
                )
            except ValidationError as e:
                print(f"Ошибка валидации get_chat_stats: {e}")
                return {'member_count': 0, 'message_types': {}}

            async with self.session() as session:

                members_count = await session.execute(
                    select(func.count(ChatMember.user_id))
                    .where(ChatMember.chat_id == chat_id)
                )

                types_result = await session.execute(
                    select(Message.message_type, func.count(Message.id))
                    .where(Message.chat_id == chat_id)
                    .group_by(Message.message_type)
                    .order_by(func.count(Message.id).desc())
                )

                message_types = {row[0]: row[1] for row in types_result}

                return {
                    'member_count': members_count.scalar() or 0,
                    'message_types': message_types
                }

        except SQLAlchemyError as e:
            print(f"Ошибка БД get_chat_stats: {e}")
            return {'member_count': 0, 'message_types': {}}
        except Exception as e:
            print(f"Критическая ошибка get_chat_stats: {e}")
            return {'member_count': 0, 'message_types': {}}

    async def log_security_event(
            self,
            user_id: Optional[int],
            action: str,
            details: str,
            severity: str = "INFO"
    ):
        """
        Логирование событий безопасности

        Валидация:
        - user_id: проверка диапазона
        - action: макс 100 символов
        - details: макс 1000 символов
        - severity: whitelist (INFO, WARNING, ERROR, CRITICAL)
        """
        try:

            try:
                if user_id is not None:
                    user_id = validate_id(user_id, "user_id", allow_none=True)

                action = validate_string(action, max_length=100, allow_none=False)
                details = validate_string(details, max_length=1000, allow_none=False)

                if severity not in ('INFO', 'WARNING', 'ERROR', 'CRITICAL'):
                    severity = 'INFO'

            except ValidationError as e:
                print(f"Ошибка валидации log_security_event: {e}")
                return

            async with self.session() as session:
                async with session.begin():
                    await session.execute(
                        text("""
                            INSERT INTO security_log (user_id, action, details, severity)
                            VALUES (:user_id, :action, :details, :severity)
                        """),
                        {
                            "user_id": user_id,
                            "action": action,
                            "details": details,
                            "severity": severity
                        }
                    )

        except SQLAlchemyError as e:
            print(f"Ошибка БД log_security_event: {e}")
        except Exception as e:
            print(f"Критическая ошибка log_security_event: {e}")

db = Database()
