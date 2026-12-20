from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from backend.database import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, index=True)
    module = Column(String(100), nullable=False)
    target = Column(String(500), nullable=False)
    scan_status = Column(String(50), default="Completed")
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)

    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    title = Column(String(255), nullable=False)
    severity = Column(String(50), nullable=False)
    category = Column(String(150), nullable=True)
    description = Column(Text, nullable=True)
    evidence_json = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="findings")
    ai_analyses = relationship("AIAnalysis", back_populates="finding", cascade="all, delete-orphan")


class AIAnalysis(Base):
    __tablename__ = "ai_analyses"
    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    provider = Column(String(50), nullable=False)
    explanation = Column(Text, nullable=True)
    impact = Column(Text, nullable=True)
    remediation_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    finding = relationship("Finding", back_populates="ai_analyses")


class NetworkDevice(Base):
    __tablename__ = "network_devices"
    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(100), nullable=False)
    mac_address = Column(String(100), nullable=True)
    hostname = Column(String(255), nullable=True)
    trusted = Column(Boolean, default=False)
    last_seen = Column(DateTime, default=datetime.utcnow)


class WiFiObservation(Base):
    __tablename__ = "wifi_observations"
    id = Column(Integer, primary_key=True, index=True)
    ssid = Column(String(255), nullable=True)
    bssid = Column(String(100), nullable=True)
    signal_strength = Column(String(50), nullable=True)
    channel = Column(String(20), nullable=True)
    encryption = Column(String(100), nullable=True)
    risk_level = Column(String(50), nullable=True)
    observed_at = Column(DateTime, default=datetime.utcnow)


class FileAnalysis(Base):
    __tablename__ = "file_analyses"
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    md5 = Column(String(32), nullable=False)
    entropy = Column(Float, nullable=True)
    detection_status = Column(String(255), nullable=True)
    analyzed_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    action = Column(String(255), nullable=False)
    module = Column(String(100), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)