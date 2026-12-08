from fastapi.testclient import TestClient

from backend.app.main import app


client = TestClient(app)


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_registration_login_and_analysis():
    registration = client.post(
        "/api/auth/register",
        json={
            "username": "test_member",
            "email": "test.member@example.com",
            "password": "SecurePass123",
            "full_name": "Test Member",
        },
    )
    assert registration.status_code in {201, 409}
    login = client.post(
        "/api/auth/login",
        json={"email": "test.member@example.com", "password": "SecurePass123"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    result = client.post(
        "/api/analyze",
        headers=headers,
        json={
            "subject": "Urgent account verification",
            "sender": "security@verify-example.com",
            "recipient": "test.member@example.com",
            "body": "Immediately verify your password and credit card number at http://192.0.2.1/login",
            "headers": "",
        },
    )
    assert result.status_code == 200
    payload = result.json()
    assert payload["classification"] in {"SPAM", "PHISHING", "SUSPICIOUS", "HAM"}
    assert payload["risk_level"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert 0 <= payload["spam_probability"] <= 1
    assert payload["indicators"]


def test_private_history_requires_authentication():
    response = client.get("/api/analysis/history")
    assert response.status_code == 401
