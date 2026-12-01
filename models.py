from datetime import datetime, timezone
from sqlalchemy.orm import relationship
from sqlalchemy import Boolean, Column, Date, DateTime, ForeignKey, Integer, String,Text, UniqueConstraint
from database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    phone = Column(String(30), nullable=False)
    role = Column(String(20), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    donor_profile = relationship("DonorProfile", back_populates="user", uselist=False)
    recipient_profile = relationship("RecipientProfile", back_populates="user", uselist=False)
    blood_requests = relationship("BloodRequest", back_populates="recipient")
    donor_responses = relationship("DonorResponse", back_populates="donor")

class DonorProfile(Base):
    __tablename__ = "donor_profiles"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    blood_group = Column(String(3), nullable=False)
    age = Column(Integer, nullable=False)
    city = Column(String(100), nullable=False)
    locality = Column(String(100), nullable=False)
    pin_code = Column(String(12), nullable=False)
    last_donation_date = Column(Date, nullable=True)
    is_available = Column(Boolean, default=True, nullable=False)
    is_verified = Column(Boolean, default=False, nullable=False)
    user = relationship("User", back_populates="donor_profile")
    is_verified = Column(Boolean, default=False, nullable=False)
    verification_status = Column(
    String(20),
    default="Pending",
    server_default="Pending",
    nullable=False,
)


class RecipientProfile(Base):
    __tablename__ = "recipient_profiles"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    city = Column(String(100), nullable=False)
    locality = Column(String(100), nullable=False)
    pin_code = Column(String(12), nullable=False)
    user = relationship("User", back_populates="recipient_profile")

class BloodRequest(Base):
    __tablename__ = "blood_requests"

    id = Column(Integer, primary_key=True, index=True)
    recipient_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    blood_group = Column(String(3), nullable=False)
    units_required = Column(Integer, nullable=False)
    hospital_name = Column(String(150), nullable=False)
    location = Column(String(200), nullable=False)
    required_date = Column(Date, nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(20), default="Open", nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    recipient = relationship("User", back_populates="blood_requests")
    responses = relationship("DonorResponse", back_populates="request")

class DonorResponse(Base):
    __tablename__ = "donor_responses"
    __table_args__ = (
        UniqueConstraint(
            "donor_id",
            "request_id",
            name="uq_donor_response_per_request",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    donor_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    request_id = Column(
        Integer,
        ForeignKey("blood_requests.id"),
        nullable=False,
    )
    status = Column(String(20), default="Pending", nullable=False)
    responded_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    donor = relationship("User", back_populates="donor_responses")
    request = relationship("BloodRequest", back_populates="responses")

class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, index=True)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    csrf_token = Column(String(64), nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)