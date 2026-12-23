"""SQLAlchemy models for the FreshCart grocery store."""
from datetime import UTC, datetime

from pgvector.sqlalchemy import Vector
from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

EMBED_DIM = 384  # all-MiniLM-L6-v2 output size


# Returns the current time in UTC. Used as the default for 'created at' columns.
def _now() -> datetime:
    return datetime.now(UTC)


# Parent of all table classes. SQLAlchemy uses it to know which classes are database tables.
class Base(DeclarativeBase):
    pass


# Table of logins (customers and admins). Email, phone and address are private; no chatbot tool ever reads
# them.
class Account(Base):
    """A login. role = customer | admin. Email/phone/address are PERSONAL data: only the account owner's
    own screens ever read them; no chatbot tool selects these columns."""

    __tablename__ = "accounts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(100), index=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(20))
    email: Mapped[str] = mapped_column(String(200), default="")
    phone: Mapped[str] = mapped_column(String(30), default="")
    address: Mapped[str] = mapped_column(String(300), default="")


# Table of things we sell, with price in paise (cents), unit and stock count.
class Product(Base):
    __tablename__ = "products"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), index=True)
    category: Mapped[str] = mapped_column(String(50), index=True)
    price_cents: Mapped[int] = mapped_column(Integer)
    unit: Mapped[str] = mapped_column(String(30))
    stock: Mapped[int] = mapped_column(Integer, default=0)
    description: Mapped[str] = mapped_column(String(300), default="")
    image_url: Mapped[str] = mapped_column(String(300), default="")


# Table of orders: who placed it, status, total and delivery estimate.
class Order(Base):
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"), index=True)
    status: Mapped[str] = mapped_column(String(30), default="placed")  # placed|packed|out_for_delivery|delivered|cancelled
    total_cents: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    eta: Mapped[str] = mapped_column(String(50), default="")


# Table of the lines inside an order. The price is copied here so later price changes don't rewrite
# history.
class OrderItem(Base):
    __tablename__ = "order_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    order_id: Mapped[int] = mapped_column(ForeignKey("orders.id"), index=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("products.id"))
    qty: Mapped[int] = mapped_column(Integer)
    price_cents: Mapped[int] = mapped_column(Integer)


# Table of customer problems (missing item, refund...) that an admin resolves.
class SupportRequest(Base):
    __tablename__ = "support_requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"), index=True)
    order_id: Mapped[int | None] = mapped_column(ForeignKey("orders.id"), nullable=True)
    category: Mapped[str] = mapped_column(String(30))  # missing_item|damaged_item|late_delivery|wrong_item|refund|other
    description: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)  # open | resolved
    resolution_note: Mapped[str] = mapped_column(Text, default="")
    resolved_by: Mapped[str | None] = mapped_column(String(50), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# Table of the diary: one row per important step, for checking later who did what.
class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True, default="")
    username: Mapped[str] = mapped_column(String(50), index=True, default="")
    actor: Mapped[str] = mapped_column(String(50))
    action: Mapped[str] = mapped_column(String(50), index=True)
    tool: Mapped[str | None] = mapped_column(String(50), nullable=True)
    args_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    result_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    approval_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    tokens: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    notes: Mapped[str] = mapped_column(Text, default="")


# Table of policy text pieces with their search vectors (used to answer policy questions).
class DocChunk(Base):
    __tablename__ = "doc_chunks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    doc_id: Mapped[str] = mapped_column(String(100), index=True)
    doc_title: Mapped[str] = mapped_column(String(200))
    chunk_index: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text)
    # WHY variant: real pgvector column on Postgres; JSON list on SQLite (dev/test fallback only).
    embedding = mapped_column(Vector(EMBED_DIM).with_variant(JSON, "sqlite"))
    metadata_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)


# Table that keeps each conversation, so the web server itself stays stateless.
class ChatSession(Base):
    """Conversation state lives in the DB, not process memory => API stays stateless."""

    __tablename__ = "chat_sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(50), index=True, default="")
    messages_json: Mapped[list] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# Table of restock requests sent to the vendor, and whether the delivery has arrived.
class RestockOrder(Base):
    """What the admin asked the vendor to deliver. Sent only after the admin pressed Confirm."""

    __tablename__ = "restock_orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vendor: Mapped[str] = mapped_column(String(100))
    reference: Mapped[str] = mapped_column(String(50), default="")
    items_json: Mapped[list] = mapped_column(JSON)  # [{product, qty}]
    note: Mapped[str] = mapped_column(String(300), default="")
    status: Mapped[str] = mapped_column(String(20), default="sent")
    sent_by: Mapped[str] = mapped_column(String(50), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# Table of messages for customers, like 'your refund was approved'.
class Notification(Base):
    """A message for a customer, e.g. 'your refund request was resolved'. Created when the admin acts."""

    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"), index=True)
    message: Mapped[str] = mapped_column(Text)
    read: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# Table of actions waiting for a Confirm click (place order, resolve request, restock...).
class PendingApproval(Base):
    """A write the chatbot wants to do that needs an explicit admin confirmation."""

    __tablename__ = "pending_approvals"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    tool_call_json: Mapped[dict] = mapped_column(JSON)  # {id, name, args}
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|approved|denied
    requested_by: Mapped[str] = mapped_column(String(50), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    decided_by: Mapped[str | None] = mapped_column(String(50), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# Table of signatures that chain the audit rows together, so editing or deleting a row is detected.
class AuditSeal(Base):
    __tablename__ = "audit_seals"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    audit_id: Mapped[int] = mapped_column(Integer, index=True)
    mac: Mapped[str] = mapped_column(String(64))
