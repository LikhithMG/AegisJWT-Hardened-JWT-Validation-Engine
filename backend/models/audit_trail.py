"""
AegisJWT — Audit Trail Model
SQLAlchemy model for all validation attempts (successful and failed).
"""
from sqlalchemy import Column, Integer, String, DateTime, Float
from sqlalchemy.sql import func
from db.database import Base


class AuditTrail(Base):
    __tablename__ = "audit_trail"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    ip_address = Column(String(45), index=True)
    jti = Column(String(255), index=True)
    subject = Column(String(255))
    issuer = Column(String(255))
    validation_result = Column(String(20))  # VALID, INVALID, ATTACK
    processing_ms = Column(Float, default=0.0)
    fingerprint_hash = Column(String(64))
    user_agent = Column(String(300))
