import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("events", sa.Column("origin", sa.String(12), nullable=False, server_default="legacy"))
    op.add_column("sources", sa.Column("collector_seen", sa.DateTime()))
    op.add_column("sources", sa.Column("reader_health", sa.String(12)))
    op.add_column("sources", sa.Column("reader_checked", sa.DateTime()))


def downgrade():
    op.drop_column("sources", "reader_checked")
    op.drop_column("sources", "reader_health")
    op.drop_column("sources", "collector_seen")
    op.drop_column("events", "origin")
