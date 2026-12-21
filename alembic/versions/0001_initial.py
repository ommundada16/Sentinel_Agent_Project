"""initial schema: tables, pgvector extension, HNSW index

Revision ID: 0001
"""
from alembic import op
from app.data import db

revision = "0001"
down_revision = None


# Builds the whole database (tables, vector extension, search index) by reusing the same code the tests
# use.
def upgrade() -> None:
    # WHY delegate: one definition of the schema (models + HNSW index) shared with tests.
    # Trade-off: this first migration is a snapshot of today's models; later changes get real diffs.
    db.init_schema(op.get_bind().engine)


# Undoes the upgrade by dropping all tables.
def downgrade() -> None:
    from app.data.models import Base

    Base.metadata.drop_all(op.get_bind())
