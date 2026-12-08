import csv
import io
import json
import re
import zipfile
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from .core.config import get_settings
from .core.database import Base, engine, get_db
from .core.dependencies import consume_refresh_token, get_current_user, require_admin
from .core.security import (
    create_access_token,
    create_refresh_token,
    hash_password,
    verify_password,
)
from .models.models import (
    AuditLog,
    EmailAnalysis,
    ModelVersion,
    Notification,
    RefreshToken,
    PasswordResetToken,
    ThreatIndicator,
    User,
    UserRole,
    UserSettings,
)
from .schemas.schemas import (
    AnalysisRequest,
    AnalysisResponse,
    IndicatorResponse,
    LoginRequest,
    PasswordChange,
    ProfileUpdate,
    RefreshRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
    RegisterRequest,
    StatusResponse,
    TokenResponse,
    UserResponse,
)
from .services.detection import analyze_email


settings = get_settings()
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="AI-assisted email spam, phishing, and suspicious message analysis.",
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if settings.environment == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)
    db = next(get_db())
    try:
        if not db.query(ModelVersion).filter(ModelVersion.name == "email-spam-logistic").first():
            db.add(ModelVersion(name="email-spam-logistic", version="v1", metrics={}, is_active=True))
        if settings.admin_email and settings.admin_password:
            admin = db.query(User).filter(User.email == settings.admin_email.lower()).first()
            if not admin:
                admin = User(
                    email=settings.admin_email.lower(),
                    username=settings.admin_username,
                    full_name="System Administrator",
                    password_hash=hash_password(settings.admin_password),
                    role=UserRole.ADMIN.value,
                )
                db.add(admin)
                db.flush()
                db.add(UserSettings(user_id=admin.id))
        db.commit()
    finally:
        db.close()


def audit(db: Session, user_id: int | None, action: str, detail: str = "", request: Request | None = None):
    db.add(AuditLog(
        user_id=user_id,
        action=action,
        detail=detail[:500],
        ip_address=request.client.host if request and request.client else None,
    ))


def user_response(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "theme": user.theme,
        "is_active": user.is_active,
        "created_at": user.created_at,
    }


def issue_tokens(db: Session, user: User) -> TokenResponse:
    raw_refresh = create_refresh_token()
    token_row = RefreshToken(
        user_id=user.id,
        token_hash=sha256(raw_refresh.encode()).hexdigest(),
        expires_at=datetime.now(timezone.utc) + timedelta(days=settings.refresh_token_days),
    )
    db.add(token_row)
    db.commit()
    return TokenResponse(
        access_token=create_access_token(str(user.id), user.role),
        refresh_token=raw_refresh,
    )


@app.get("/api/health")
def health():
    return {"status": "healthy", "environment": settings.environment}


@app.post("/api/auth/register", response_model=TokenResponse, status_code=201)
@limiter.limit("5/minute")
def register(request: Request, payload: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(User).filter((User.email == str(payload.email).lower()) | (User.username == payload.username)).first():
        raise HTTPException(status_code=409, detail="Email or username is already registered")
    if not re.search(r"[A-Z]", payload.password) or not re.search(r"[a-z]", payload.password) or not re.search(r"\d", payload.password):
        raise HTTPException(status_code=422, detail="Password must contain uppercase, lowercase, and numeric characters")
    user = User(
        email=str(payload.email).lower(),
        username=payload.username.strip(),
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=UserRole.USER.value,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    db.add(UserSettings(user_id=user.id))
    audit(db, user.id, "account.registered")
    db.commit()
    return issue_tokens(db, user)


@app.post("/api/auth/login", response_model=TokenResponse)
@limiter.limit("10/minute")
def login(request: Request, payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == str(payload.email).lower()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is inactive")
    audit(db, user.id, "auth.login", request=request)
    db.commit()
    return issue_tokens(db, user)


@app.post("/api/auth/refresh", response_model=TokenResponse)
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)):
    row = consume_refresh_token(db, payload.refresh_token)
    row.revoked = True
    db.commit()
    db.refresh(row)
    return issue_tokens(db, row.user)


@app.post("/api/auth/logout", response_model=StatusResponse)
def logout(payload: RefreshRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = consume_refresh_token(db, payload.refresh_token)
    if row.user_id != user.id:
        raise HTTPException(status_code=403, detail="Refresh token belongs to another user")
    row.revoked = True
    db.commit()
    return {"status": "logged_out"}


@app.get("/api/auth/me", response_model=UserResponse)
def auth_me(user: User = Depends(get_current_user)):
    return user_response(user)


@app.post("/api/auth/forgot-password")
def forgot_password(payload: ForgotPasswordRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == str(payload.email).lower()).first()
    if user:
        raw_token = create_refresh_token()
        db.add(PasswordResetToken(
            user_id=user.id,
            token_hash=sha256(raw_token.encode()).hexdigest(),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        ))
        audit(db, user.id, "password.reset_requested")
        db.commit()
        if settings.environment == "development":
            return {"status": "Development reset token", "token": raw_token}  # type: ignore[return-value]
    return {"status": "If the account exists, password reset instructions will be sent"}


@app.post("/api/auth/reset-password", response_model=StatusResponse)
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    token_hash = sha256(payload.token.encode()).hexdigest()
    row = db.query(PasswordResetToken).filter(
        PasswordResetToken.token_hash == token_hash,
        PasswordResetToken.used == False,
        PasswordResetToken.expires_at > datetime.now(timezone.utc),
    ).first()
    if not row:
        raise HTTPException(status_code=400, detail="Reset token is invalid or expired")
    if not re.search(r"[A-Z]", payload.new_password) or not re.search(r"[a-z]", payload.new_password) or not re.search(r"\d", payload.new_password):
        raise HTTPException(status_code=422, detail="Password must contain uppercase, lowercase, and numeric characters")
    user = db.query(User).filter(User.id == row.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found")
    user.password_hash = hash_password(payload.new_password)
    row.used = True
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id).update({"revoked": True})
    audit(db, user.id, "password.reset")
    db.commit()
    return {"status": "password_reset"}


@app.post("/api/analyze", response_model=AnalysisResponse)
@limiter.limit("30/minute")
def analyze(request: Request, payload: AnalysisRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    result = analyze_email(payload.subject, payload.sender, payload.recipient, payload.body, payload.headers)
    preview = re.sub(r"\s+", " ", payload.body).strip()[:280]
    row = EmailAnalysis(
        user_id=user.id,
        subject=payload.subject,
        sender=payload.sender,
        recipient=payload.recipient,
        message_preview=preview,
        classification=result["classification"],
        risk_level=result["risk_level"],
        spam_probability=result["spam_probability"],
        phishing_score=result["phishing_score"],
        confidence=result["confidence"],
        word_count=result["word_count"],
        character_count=result["character_count"],
        url_count=result["url_count"],
        processing_ms=result["processing_ms"],
        indicators=result["indicators"],
        suspicious_urls=result["suspicious_urls"],
        explanation=result["explanation"],
        model_version=result["model_version"],
    )
    db.add(row)
    db.flush()
    for indicator in result["indicators"]:
        db.add(ThreatIndicator(
            analysis_id=row.id,
            code=indicator["code"],
            label=indicator["label"],
            severity=indicator["severity"],
            evidence=indicator["evidence"],
        ))
    if result["risk_level"] in {"HIGH", "CRITICAL"}:
        db.add(Notification(
            user_id=user.id,
            title="High-risk email detected",
            message=f"{payload.subject or 'An email'} was classified as {result['classification']}.",
            level="danger",
        ))
    audit(db, user.id, "email.analyzed", f"classification={result['classification']};risk={result['risk_level']}", request)
    db.commit()
    db.refresh(row)
    return AnalysisResponse(
        id=row.id,
        classification=row.classification,
        risk_level=row.risk_level,
        spam_probability=row.spam_probability,
        phishing_score=row.phishing_score,
        confidence=row.confidence,
        processing_ms=row.processing_ms,
        word_count=row.word_count,
        character_count=row.character_count,
        url_count=row.url_count,
        sender=row.sender,
        subject=row.subject,
        indicators=[IndicatorResponse(**item) for item in row.indicators],
        suspicious_urls=row.suspicious_urls,
        explanation=row.explanation,
        model_version=row.model_version,
        created_at=row.created_at,
    )


@app.get("/api/analysis/history")
def history(
    page: int = 1,
    page_size: int = 20,
    search: str = "",
    classification: str = "",
    risk_level: str = "",
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    page = max(1, page)
    page_size = min(100, max(1, page_size))
    query = db.query(EmailAnalysis).filter(EmailAnalysis.user_id == user.id)
    if search:
        query = query.filter(EmailAnalysis.subject.ilike(f"%{search}%"))
    if classification:
        query = query.filter(EmailAnalysis.classification == classification.upper())
    if risk_level:
        query = query.filter(EmailAnalysis.risk_level == risk_level.upper())
    total = query.count()
    rows = query.order_by(EmailAnalysis.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    items = [{
        "id": row.id,
        "subject": row.subject,
        "sender": row.sender,
        "classification": row.classification,
        "risk_level": row.risk_level,
        "spam_probability": row.spam_probability,
        "phishing_score": row.phishing_score,
        "confidence": row.confidence,
        "created_at": row.created_at,
    } for row in rows]
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@app.get("/api/analysis/{analysis_id}")
def get_analysis(analysis_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.query(EmailAnalysis).filter(
        EmailAnalysis.id == analysis_id,
        EmailAnalysis.user_id == user.id,
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return AnalysisResponse(
        id=row.id,
        classification=row.classification,
        risk_level=row.risk_level,
        spam_probability=row.spam_probability,
        phishing_score=row.phishing_score,
        confidence=row.confidence,
        processing_ms=row.processing_ms,
        word_count=row.word_count,
        character_count=row.character_count,
        url_count=row.url_count,
        sender=row.sender,
        subject=row.subject,
        indicators=[IndicatorResponse(**item) for item in row.indicators],
        suspicious_urls=row.suspicious_urls,
        explanation=row.explanation,
        model_version=row.model_version,
        created_at=row.created_at,
    )


@app.delete("/api/analysis/{analysis_id}", response_model=StatusResponse)
def delete_analysis(analysis_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.query(EmailAnalysis).filter(
        EmailAnalysis.id == analysis_id,
        EmailAnalysis.user_id == user.id,
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail="Analysis not found")
    db.delete(row)
    audit(db, user.id, "email.deleted", f"analysis_id={analysis_id}")
    db.commit()
    return {"status": "deleted"}


@app.post("/api/analysis/bulk-delete")
def bulk_delete(ids: list[int], user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not ids or len(ids) > 100:
        raise HTTPException(status_code=422, detail="Provide between 1 and 100 record IDs")
    deleted = db.query(EmailAnalysis).filter(
        EmailAnalysis.user_id == user.id,
        EmailAnalysis.id.in_(ids),
    ).delete(synchronize_session=False)
    audit(db, user.id, "email.bulk_deleted", f"count={deleted}")
    db.commit()
    return {"deleted": deleted}


@app.post("/api/analyze/bulk")
@limiter.limit("10/minute")
async def analyze_bulk(
    request: Request,
    files: list[UploadFile] = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if len(files) > 25:
        raise HTTPException(status_code=422, detail="Maximum 25 files per batch")
    results = []
    for upload in files:
        if upload.size and upload.size > 2_000_000:
            results.append({"filename": upload.filename, "error": "File exceeds 2 MB limit"})
            continue
        if not upload.filename.lower().endswith((".txt", ".eml", ".csv", ".zip")):
            results.append({"filename": upload.filename, "error": "Unsupported file type"})
            continue
        content = await upload.read(2_000_001)
        text = content.decode("utf-8", errors="replace")
        if upload.filename.lower().endswith(".csv"):
            reader = csv.DictReader(io.StringIO(text))
            batch = [
                AnalyzeEmailInput(
                    subject=row.get("subject", ""),
                    sender=row.get("sender", ""),
                    recipient=row.get("recipient", ""),
                    body=row.get("body", row.get("text", "")),
                    headers=row.get("headers", ""),
                )
                for row in reader
                if row.get("body", row.get("text", "")).strip()
            ]
        elif upload.filename.lower().endswith(".zip"):
            batch = []
            try:
                with zipfile.ZipFile(io.BytesIO(content), "r") as archive:
                    members = [member for member in archive.infolist() if not member.is_dir() and member.file_size <= 2_000_000]
                    if len(members) > 100:
                        results.append({"filename": upload.filename, "error": "ZIP contains more than 100 files"})
                        continue
                    for member in members:
                        name = member.filename.replace("\\", "/")
                        if name.startswith("/") or ".." in Path(name).parts:
                            continue
                        if not name.lower().endswith((".txt", ".eml", ".csv")):
                            continue
                        try:
                            member_bytes = archive.read(member)
                        except (RuntimeError, zipfile.BadZipFile):
                            continue
                        member_text = member_bytes.decode("utf-8", errors="replace")
                        if name.lower().endswith(".csv"):
                            reader = csv.DictReader(io.StringIO(member_text))
                            batch.extend([
                                AnalyzeEmailInput(
                                    subject=row.get("subject", name),
                                    sender=row.get("sender", ""),
                                    recipient=row.get("recipient", ""),
                                    body=row.get("body", row.get("text", "")),
                                    headers=row.get("headers", ""),
                                )
                                for row in reader
                                if row.get("body", row.get("text", "")).strip()
                            ])
                        else:
                            if name.lower().endswith(".eml"):
                                from email import policy
                                from email.parser import BytesParser
                                email_message = BytesParser(policy=policy.default).parsebytes(member_bytes)
                                subject = str(email_message.get("subject", name))
                                sender = str(email_message.get("from", ""))
                                recipient = str(email_message.get("to", ""))
                                parts = email_message.walk() if email_message.is_multipart() else [email_message]
                                body_parts = []
                                for part in parts:
                                    if part.get_content_maintype() == "text" and part.get_content_subtype() == "plain":
                                        try:
                                            body_parts.append(part.get_content())
                                        except Exception:
                                            pass
                                member_text = "\n".join(body_parts) or member_text
                            else:
                                subject = name
                                sender = ""
                                recipient = ""
                            batch.append(AnalyzeEmailInput(subject=subject, sender=sender, recipient=recipient, body=member_text, headers=""))
            except zipfile.BadZipFile:
                results.append({"filename": upload.filename, "error": "Invalid ZIP archive"})
                continue
        else:
            batch = [AnalyzeEmailInput(subject=upload.filename, sender="", recipient="", body=text, headers="")]
        for item in batch[:100]:
            result = analyze_email(item.subject, item.sender, item.recipient, item.body, item.headers)
            row = EmailAnalysis(
                user_id=user.id,
                subject=item.subject,
                sender=item.sender,
                recipient=item.recipient,
                message_preview=re.sub(r"\s+", " ", item.body).strip()[:280],
                classification=result["classification"],
                risk_level=result["risk_level"],
                spam_probability=result["spam_probability"],
                phishing_score=result["phishing_score"],
                confidence=result["confidence"],
                word_count=result["word_count"],
                character_count=result["character_count"],
                url_count=result["url_count"],
                processing_ms=result["processing_ms"],
                indicators=result["indicators"],
                suspicious_urls=result["suspicious_urls"],
                explanation=result["explanation"],
                model_version=result["model_version"],
            )
            db.add(row)
            db.flush()
            results.append({"filename": upload.filename, "id": row.id, "classification": row.classification, "risk_level": row.risk_level})
    db.commit()
    audit(db, user.id, "email.bulk_analyzed", f"items={len(results)}")
    db.commit()
    return {"items": results, "total": len(results)}


class AnalyzeEmailInput:
    def __init__(self, subject: str, sender: str, recipient: str, body: str, headers: str):
        self.subject = subject
        self.sender = sender
        self.recipient = recipient
        self.body = body
        self.headers = headers


@app.get("/api/dashboard/stats")
def dashboard_stats(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(EmailAnalysis).filter(EmailAnalysis.user_id == user.id)
    total = rows.count()
    spam = rows.filter(EmailAnalysis.classification == "SPAM").count()
    ham = rows.filter(EmailAnalysis.classification == "HAM").count()
    phishing = rows.filter(EmailAnalysis.classification == "PHISHING").count()
    suspicious = rows.filter(EmailAnalysis.classification == "SUSPICIOUS").count()
    averages = db.query(
        func.avg(EmailAnalysis.phishing_score),
        func.avg(EmailAnalysis.spam_probability),
        func.avg(EmailAnalysis.confidence),
    ).filter(EmailAnalysis.user_id == user.id).one()
    return {
        "total": total,
        "spam": spam,
        "ham": ham,
        "phishing": phishing,
        "suspicious": suspicious,
        "spam_percentage": round(spam * 100 / total, 1) if total else 0,
        "average_risk_score": round((averages[0] or 0) * 100, 1),
        "average_spam_probability": round((averages[1] or 0) * 100, 1),
        "average_confidence": round((averages[2] or 0) * 100, 1),
    }


@app.get("/api/dashboard/charts")
def dashboard_charts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    classifications = db.query(
        EmailAnalysis.classification,
        func.count(EmailAnalysis.id),
    ).filter(EmailAnalysis.user_id == user.id).group_by(EmailAnalysis.classification).all()
    risks = db.query(
        EmailAnalysis.risk_level,
        func.count(EmailAnalysis.id),
    ).filter(EmailAnalysis.user_id == user.id).group_by(EmailAnalysis.risk_level).all()
    recent = db.query(EmailAnalysis).filter(
        EmailAnalysis.user_id == user.id,
    ).order_by(EmailAnalysis.created_at.desc()).limit(7).all()
    return {
        "classification": [{"name": name, "value": count} for name, count in classifications],
        "risk": [{"name": name, "value": count} for name, count in risks],
        "activity": [{
            "date": row.created_at.date().isoformat(),
            "classification": row.classification,
        } for row in reversed(recent)],
    }


@app.get("/api/dashboard/activity")
def dashboard_activity(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(EmailAnalysis).filter(
        EmailAnalysis.user_id == user.id,
    ).order_by(EmailAnalysis.created_at.desc()).limit(10).all()
    return [{
        "id": row.id,
        "subject": row.subject or "Untitled email",
        "classification": row.classification,
        "risk_level": row.risk_level,
        "created_at": row.created_at,
    } for row in rows]


@app.post("/api/security/url-check")
def url_check(payload: dict, user: User = Depends(get_current_user)):
    url = str(payload.get("url", "")).strip()
    if not re.match(r"^https?://", url, re.I):
        raise HTTPException(status_code=422, detail="Enter a complete http:// or https:// URL")
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}
    indicators = []
    score = 0
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        indicators.append("IP address used instead of domain")
        score += 35
    if host in shorteners:
        indicators.append("URL shortener detected")
        score += 30
    if "-" in host:
        indicators.append("Hyphenated domain")
        score += 15
    if len(host) > 30:
        indicators.append("Unusually long domain")
        score += 10
    if url.lower().startswith("http://"):
        indicators.append("Unencrypted HTTP URL")
        score += 10
    return {
        "url": url,
        "host": host,
        "risk_score": min(score, 100),
        "classification": "HIGH" if score >= 45 else "MEDIUM" if score >= 20 else "LOW",
        "indicators": indicators,
        "visited": False,
        "disclaimer": "Passive heuristic only; no URL reputation service was queried.",
    }


@app.get("/api/security/threat-summary")
def threat_summary(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(EmailAnalysis).filter(EmailAnalysis.user_id == user.id).all()
    indicator_counts = {}
    for row in rows:
        for item in row.indicators:
            if isinstance(item, dict):
                code = item.get("code", "unknown")
                indicator_counts[code] = indicator_counts.get(code, 0) + 1
    return {
        "analyzed": len(rows),
        "high_risk": sum(row.risk_level in {"HIGH", "CRITICAL"} for row in rows),
        "indicators": [{"code": code, "count": count} for code, count in sorted(indicator_counts.items(), key=lambda pair: -pair[1])],
        "tips": [
            "Do not enter credentials through links in unexpected messages.",
            "Verify sender domains independently before sharing sensitive information.",
            "Never execute unexpected attachments.",
            "Report suspicious messages through your organization's security process.",
        ],
    }


@app.get("/api/profile")
def profile(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    settings_row = db.query(UserSettings).filter(UserSettings.user_id == user.id).first()
    return {
        "user": user_response(user),
        "settings": {
            "email_notifications": settings_row.email_notifications if settings_row else True,
            "high_risk_alerts": settings_row.high_risk_alerts if settings_row else True,
            "retention_days": settings_row.retention_days if settings_row else 90,
        },
    }


@app.put("/api/profile")
def update_profile(payload: ProfileUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user.full_name = payload.full_name
    user.theme = payload.theme
    user.notification_preferences = payload.notification_preferences
    db.commit()
    return {"user": user_response(user)}


@app.put("/api/profile/password", response_model=StatusResponse)
def change_password(payload: PasswordChange, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if not re.search(r"[A-Z]", payload.new_password) or not re.search(r"[a-z]", payload.new_password) or not re.search(r"\d", payload.new_password):
        raise HTTPException(status_code=422, detail="New password must contain uppercase, lowercase, and numeric characters")
    user.password_hash = hash_password(payload.new_password)
    db.commit()
    audit(db, user.id, "password.changed")
    db.commit()
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id).update({"revoked": True})
    db.commit()
    return {"status": "password_changed"}


@app.delete("/api/profile", response_model=StatusResponse)
def delete_profile(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    audit(db, user.id, "account.deleted")
    db.commit()
    db.delete(user)
    db.commit()
    return {"status": "account_deleted"}


@app.get("/api/notifications")
def notifications(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(Notification).filter(
        Notification.user_id == user.id,
    ).order_by(Notification.created_at.desc()).limit(50).all()
    return [{
        "id": row.id,
        "title": row.title,
        "message": row.message,
        "level": row.level,
        "is_read": row.is_read,
        "created_at": row.created_at,
    } for row in rows]


@app.post("/api/notifications/{notification_id}/read", response_model=StatusResponse)
def read_notification(notification_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.query(Notification).filter(
        Notification.id == notification_id,
        Notification.user_id == user.id,
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail="Notification not found")
    row.is_read = True
    db.commit()
    return {"status": "read"}


@app.post("/api/analysis/export")
def export_analysis(payload: dict, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    analysis_ids = payload.get("ids")
    export_format = str(payload.get("format", "json")).lower()
    query = db.query(EmailAnalysis).filter(EmailAnalysis.user_id == user.id)
    if isinstance(analysis_ids, list) and analysis_ids:
        query = query.filter(EmailAnalysis.id.in_(analysis_ids))
    rows = query.order_by(EmailAnalysis.created_at.desc()).all()
    records = [{
        "id": row.id,
        "subject": row.subject,
        "sender": row.sender,
        "recipient": row.recipient,
        "analysis_date": row.created_at.isoformat(),
        "classification": row.classification,
        "risk_level": row.risk_level,
        "confidence": row.confidence,
        "spam_probability": row.spam_probability,
        "phishing_score": row.phishing_score,
        "phishing_indicators": row.indicators,
        "suspicious_urls": row.suspicious_urls,
        "explanation": row.explanation,
        "model_version": row.model_version,
    } for row in rows]
    if export_format == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=records[0].keys() if records else [
            "id", "subject", "sender", "recipient", "analysis_date", "classification",
            "risk_level", "confidence", "spam_probability", "phishing_score",
            "phishing_indicators", "suspicious_urls", "explanation", "model_version",
        ])
        writer.writeheader()
        for record in records:
            writer.writerow({key: json.dumps(value) if isinstance(value, (list, dict)) else value for key, value in record.items()})
        return StreamingResponse(
            io.BytesIO(buffer.getvalue().encode()),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=email-analysis.csv"},
        )
    if export_format == "pdf":
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.pdfgen import canvas
        except ImportError as exc:
            raise HTTPException(status_code=503, detail="PDF reporting dependency is not installed") from exc
        buffer = io.BytesIO()
        pdf = canvas.Canvas(buffer, pagesize=A4)
        width, height = A4
        y = height - 50
        pdf.setTitle("EmailGuard Analysis Report")
        pdf.setFont("Helvetica-Bold", 16)
        pdf.drawString(50, y, "EmailGuard Analysis Report")
        y -= 30
        pdf.setFont("Helvetica", 9)
        for record in records:
            if y < 90:
                pdf.showPage()
                y = height - 50
                pdf.setFont("Helvetica", 9)
            lines = [
                f"#{record['id']} | {record['analysis_date']}",
                f"Subject: {record['subject']}",
                f"Classification: {record['classification']} | Risk: {record['risk_level']}",
                f"Spam: {record['spam_probability']:.1%} | Phishing: {record['phishing_score']:.1%} | Confidence: {record['confidence']:.1%}",
                f"Model: {record['model_version']}",
            ]
            for line in lines:
                pdf.drawString(50, y, line[:110])
                y -= 12
            y -= 10
        pdf.save()
        buffer.seek(0)
        return StreamingResponse(
            buffer,
            media_type="application/pdf",
            headers={"Content-Disposition": "attachment; filename=email-analysis.pdf"},
        )
    return JSONResponse(content={"exported_at": datetime.now(timezone.utc).isoformat(), "records": records})


@app.get("/api/admin/users")
def admin_users(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.created_at.desc()).all()
    return [{
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at,
    } for user in users]


@app.post("/api/admin/users/{target_id}/toggle")
def toggle_user(target_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    target = db.query(User).filter(User.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == admin.id:
        raise HTTPException(status_code=422, detail="You cannot deactivate your own account")
    target.is_active = not target.is_active
    db.commit()
    audit(db, admin.id, "admin.user_toggled", f"target={target_id};active={target.is_active}")
    db.commit()
    return {"id": target.id, "is_active": target.is_active}


@app.get("/api/admin/analytics")
def admin_analytics(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    total_users = db.query(User).count()
    total_scans = db.query(EmailAnalysis).count()
    spam_scans = db.query(EmailAnalysis).filter(EmailAnalysis.classification == "SPAM").count()
    phishing_scans = db.query(EmailAnalysis).filter(EmailAnalysis.classification == "PHISHING").count()
    return {
        "total_users": total_users,
        "total_scans": total_scans,
        "spam_scans": spam_scans,
        "phishing_scans": phishing_scans,
        "api_usage": db.query(AuditLog).count(),
    }


@app.get("/api/admin/system-health")
def system_health(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    model = db.query(ModelVersion).filter(ModelVersion.is_active == True).first()
    db.execute(__import__("sqlalchemy").text("SELECT 1"))
    return {
        "database": "healthy",
        "model": model.name if model else "no-active-model",
        "model_version": model.version if model else "none",
        "environment": settings.environment,
    }


@app.get("/api/admin/model-metrics")
def model_metrics(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.query(ModelVersion).filter(ModelVersion.is_active == True).first()
    evaluation_path = settings.base_dir / "artifacts" / "evaluation.json"
    metrics = {}
    if evaluation_path.exists():
        metrics = json.loads(evaluation_path.read_text(encoding="utf-8"))
    elif row:
        metrics = row.metrics
    return {
        "model": row.name if row else "email-spam-logistic",
        "version": row.version if row else "v1",
        "metrics": metrics,
    }
