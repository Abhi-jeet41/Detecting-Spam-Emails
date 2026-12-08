from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(default="", max_length=160)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    theme: str
    is_active: bool
    created_at: datetime


class AnalysisRequest(BaseModel):
    subject: str = Field(default="", max_length=500)
    sender: str = Field(default="", max_length=320)
    recipient: str = Field(default="", max_length=320)
    body: str = Field(min_length=20, max_length=20000)
    headers: str = Field(default="", max_length=10000)


class IndicatorResponse(BaseModel):
    code: str
    label: str
    severity: str
    evidence: str


class AnalysisResponse(BaseModel):
    id: int | None = None
    classification: str
    risk_level: str
    spam_probability: float
    phishing_score: float
    confidence: float
    processing_ms: int
    word_count: int
    character_count: int
    url_count: int
    sender: str
    subject: str
    indicators: list[IndicatorResponse]
    suspicious_urls: list[str]
    explanation: list[str]
    model_version: str
    created_at: datetime | None = None


class ProfileUpdate(BaseModel):
    full_name: str = Field(default="", max_length=160)
    theme: Literal["light", "dark"] = "light"
    notification_preferences: dict = Field(default_factory=dict)


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=10, max_length=128)


class StatusResponse(BaseModel):
    status: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(min_length=10, max_length=128)
