import sys
import os
from logging.config import fileConfig
from dotenv import load_dotenv
from sqlalchemy import engine_from_config, pool, create_engine
from alembic import context

# --- PATH FIX: Ensures Alembic can import your 'app' modules ---
sys.path.append(os.path.abspath(os.path.join(os.getcwd(), 'backend')))

# --- METADATA LINK: Connects Alembic to your database models ---
from app.database.config import Base
target_metadata = Base.metadata

# Load your .env file
load_dotenv()

# Alembic Config object
config = context.config

# Setup loggers
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()

def run_migrations_online() -> None:
    # Use the URL from your environment if .ini is empty
    connectable = create_engine(
        os.getenv("DATABASE_URL", "sqlite:///./vharse-platform.db"),
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection, 
            target_metadata=target_metadata
        )
        with context.begin_transaction():
            context.run_migrations()

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
