from sqlalchemy import Column, BigInteger, String, DateTime, Boolean, Integer, Text, ForeignKey, Index
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
from datetime import datetime

Base = declarative_base()

class User(Base):
    __tablename__ = 'users'

    user_id = Column(BigInteger, primary_key=True)
    username = Column(String(255), nullable=True)
    first_name = Column(String(255), nullable=True)
    last_name = Column(String(255), nullable=True)
    is_bot = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    messages = relationship("Message", back_populates="user")
    chat_members = relationship("ChatMember", back_populates="user")

    def __repr__(self):
        return f"<User {self.user_id}: {self.first_name or 'Unknown'}>"

class Chat(Base):
    __tablename__ = 'chats'

    chat_id = Column(BigInteger, primary_key=True)
    chat_title = Column(String(255), nullable=True)
    chat_type = Column(String(50), default='unknown')
    created_at = Column(DateTime, default=datetime.utcnow)

    messages = relationship("Message", back_populates="chat")
    chat_members = relationship("ChatMember", back_populates="chat")

    def __repr__(self):
        return f"<Chat {self.chat_id}: {self.chat_title}>"

class Message(Base):
    __tablename__ = 'messages'

    id = Column(Integer, primary_key=True, autoincrement=True)
    chat_id = Column(BigInteger, ForeignKey('chats.chat_id', ondelete='CASCADE'), nullable=False)
    user_id = Column(BigInteger, ForeignKey('users.user_id', ondelete='SET NULL'), nullable=True)
    message_id = Column(String(255), nullable=False)
    message_date = Column(DateTime, nullable=False)
    message_type = Column(String(50), default='text')
    text = Column(Text, nullable=True)
    caption = Column(Text, nullable=True)
    file_id = Column(String(500), nullable=True)
    file_path = Column(String(500), nullable=True)
    file_size = Column(BigInteger, nullable=True)
    mime_type = Column(String(100), nullable=True)
    reply_to_message_id = Column(String(255), nullable=True)
    forward_from_user_id = Column(BigInteger, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    chat = relationship("Chat", back_populates="messages")
    user = relationship("User", back_populates="messages")

    __table_args__ = (
        Index('idx_chat_message', 'chat_id', 'message_id', unique=True),
        Index('idx_message_date', 'message_date'),
        Index('idx_user_id', 'user_id'),
    )

    def __repr__(self):
        return f"<Message {self.message_id} in chat {self.chat_id}>"

class ChatMember(Base):
    __tablename__ = 'chat_members'

    id = Column(Integer, primary_key=True, autoincrement=True)
    chat_id = Column(BigInteger, ForeignKey('chats.chat_id', ondelete='CASCADE'), nullable=False)
    user_id = Column(BigInteger, ForeignKey('users.user_id', ondelete='CASCADE'), nullable=False)
    joined_at = Column(DateTime, default=datetime.utcnow)

    chat = relationship("Chat", back_populates="chat_members")
    user = relationship("User", back_populates="chat_members")

    __table_args__ = (
        Index('idx_chat_user', 'chat_id', 'user_id', unique=True),
    )

    def __repr__(self):
        return f"<ChatMember chat={self.chat_id} user={self.user_id}>"

class BotChatStatus(Base):
    """Статус бота в чате"""
    __tablename__ = 'bot_chat_status'

    id = Column(Integer, primary_key=True, autoincrement=True)
    chat_id = Column(BigInteger, ForeignKey('chats.chat_id', ondelete='CASCADE'), unique=True, nullable=False)

    bot_user_id = Column(BigInteger, nullable=True)
    bot_username = Column(String(100), nullable=True)

    is_owner = Column(Boolean, default=False)
    is_admin = Column(Boolean, default=False)
    join_time = Column(DateTime, nullable=True)
    last_access_time = Column(DateTime, nullable=True)

    permissions = Column(Text, nullable=True)

    alias = Column(String(255), nullable=True)

    last_checked = Column(DateTime, default=datetime.utcnow)
    created_at = Column(DateTime, default=datetime.utcnow)

    chat = relationship("Chat", backref="bot_status")

    __table_args__ = (
        Index('idx_bot_status_chat', 'chat_id'),
        Index('idx_bot_status_admin', 'is_admin'),
    )
class MessageHistory(Base):
    __tablename__ = 'message_history'

    id = Column(Integer, primary_key=True, autoincrement=True)
    chat_id = Column(BigInteger, nullable=False)
    message_id = Column(String(255), nullable=False)
    old_text = Column(Text, nullable=True)
    old_caption = Column(Text, nullable=True)
    edited_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_history_message', 'chat_id', 'message_id'),
    )

    def __repr__(self):
        return f"<MessageHistory {self.message_id} edited at {self.edited_at}>"
