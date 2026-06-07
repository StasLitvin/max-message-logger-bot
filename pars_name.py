import pandas as pd
from sqlalchemy import create_engine, Column, Integer, String, MetaData, Table
from sqlalchemy.orm import sessionmaker, declarative_base
from dotenv import load_dotenv
import os

load_dotenv()

Base = declarative_base()

class ChatGroup(Base):
    __tablename__ = 'chat_groups'

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_name = Column(String, nullable=True)
    inn = Column(String, nullable=True)
    kpp = Column(String, nullable=True)
    subdivision = Column(String, nullable=True)
    course = Column(Integer, nullable=True)
    group_number = Column(String, nullable=True)
    chat_name = Column(String, nullable=True)
    admin_phone = Column(String, nullable=True)
    link = Column(String, nullable=True)
    members_count = Column(Integer, nullable=True)

def load_excel_to_db(excel_file_path: str):
    """
    Загружает данные из Excel файла в PostgreSQL базу данных

    Args:
        excel_file_path: путь к Excel файлу
    """

    DATABASE_URL = (
        f"postgresql://{os.getenv('DB_USER')}:{os.getenv('DB_PASSWORD')}"
        f"@{os.getenv('DB_HOST')}:{os.getenv('DB_PORT')}/{os.getenv('DB_NAME')}"
    )

    engine = create_engine(DATABASE_URL, echo=True)

    Base.metadata.create_all(engine)

    Session = sessionmaker(bind=engine)
    session = Session()

    try:

        df = pd.read_excel(excel_file_path, sheet_name='Sheet1')

        print("=" * 80)
        print("Информация о файле Excel:")
        print(f"Количество строк: {len(df)}")
        print(f"Количество столбцов: {len(df.columns)}")
        print("\nНазвания столбцов:")
        for i, col in enumerate(df.columns):
            print(f"{i}: {col}")
        print("\nПервые 3 строки данных:")
        print(df.head(3))
        print("=" * 80)

        if len(df.columns) >= 10:
            column_mapping = {
                df.columns[0]: 'organization_name',
                df.columns[1]: 'inn',
                df.columns[2]: 'kpp',
                df.columns[3]: 'subdivision',
                df.columns[4]: 'course',
                df.columns[5]: 'group_number',
                df.columns[6]: 'chat_name',
                df.columns[7]: 'admin_phone',
                df.columns[8]: 'link',
                df.columns[9]: 'members_count'
            }
        else:
            raise ValueError(f"Недостаточно столбцов в файле. Ожидается 10, найдено {len(df.columns)}")

        df.rename(columns=column_mapping, inplace=True)

        if 'course' in df.columns:
            df['course'] = pd.to_numeric(df['course'], errors='coerce')
        if 'members_count' in df.columns:
            df['members_count'] = pd.to_numeric(df['members_count'], errors='coerce')

        if 'admin_phone' in df.columns:
            df['admin_phone'] = df['admin_phone'].astype(str).str.replace('.', '', regex=False)
        if 'inn' in df.columns:
            df['inn'] = df['inn'].astype(str).str.replace('.0', '', regex=False)
        if 'kpp' in df.columns:
            df['kpp'] = df['kpp'].astype(str).str.replace('.0', '', regex=False)

        df = df.where(pd.notnull(df), None)

        records = df.to_dict('records')

        success_count = 0
        error_count = 0

        for idx, record in enumerate(records, 1):
            try:

                chat_group_data = {
                    'organization_name': record.get('organization_name'),
                    'inn': record.get('inn'),
                    'kpp': record.get('kpp'),
                    'subdivision': record.get('subdivision'),
                    'course': record.get('course'),
                    'group_number': record.get('group_number'),
                    'chat_name': record.get('chat_name'),
                    'admin_phone': record.get('admin_phone'),
                    'link': record.get('link'),
                    'members_count': record.get('members_count')
                }

                chat_group = ChatGroup(**chat_group_data)
                session.add(chat_group)
                success_count += 1

                if idx % 100 == 0:
                    session.commit()
                    print(f"Обработано {idx} записей...")

            except Exception as e:
                error_count += 1
                print(f"Ошибка в записи {idx}: {e}")
                continue

        session.commit()

        print("\n" + "=" * 80)
        print(f"Загрузка завершена!")
        print(f"Успешно загружено: {success_count} записей")
        print(f"Ошибок: {error_count}")
        print("=" * 80)

    except Exception as e:
        session.rollback()
        print(f"\n{'=' * 80}")
        print(f"КРИТИЧЕСКАЯ ОШИБКА при загрузке данных:")
        print(f"{type(e).__name__}: {e}")
        print("=" * 80)
        raise
    finally:
        session.close()

if __name__ == "__main__":

    excel_file = 'Информация по чатам Max.xlsx'

    if not os.path.exists(excel_file):
        print(f"Ошибка: файл '{excel_file}' не найден!")
    else:
        load_excel_to_db(excel_file)
