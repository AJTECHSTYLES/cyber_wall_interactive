import os

from alembic import context
from sqlalchemy import URL, create_engine

url = URL.create(
    "postgresql+psycopg",
    username="shield",
    password=os.environ["POSTGRES_PASSWORD"],
    host=os.getenv("DB_HOST", "postgres"),
    database="shield",
)
with create_engine(url).connect() as connection:
    context.configure(connection=connection)
    with context.begin_transaction():
        context.run_migrations()
