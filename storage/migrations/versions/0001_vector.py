from alembic import op

revision = "0001_vector"
down_revision = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")


def downgrade() -> None:
    # Preserve the shared extension when rolling back the application revision.
    pass
