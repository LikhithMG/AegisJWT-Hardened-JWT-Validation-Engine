"""
AegisJWT — Attack Log Model
SQLAlchemy model for persisting detected attacks to PostgreSQL.
"""
from sqlalchemy import Column, Integer, String, Boolean, DateTime, JSON, Float
from sqlalchemy.sql import func
from db.database import Base


class AttackLog(Base):
    __tablename__ = "attack_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    ip_address = Column(String(45), index=True)
    attack_type = Column(String(100), index=True)
    token_hash = Column(String(64))
    alg_claimed = Column(String(20))
    kid_claimed = Column(String(255))
    risk_score = Column(Integer, default=0)
    blocked = Column(Boolean, default=True)
    layer_stopped = Column(String(50))
    attack_detail = Column(String(500))
    details = Column(JSON)
    processing_ms = Column(Float, default=0.0)
    user_agent = Column(String(300))
