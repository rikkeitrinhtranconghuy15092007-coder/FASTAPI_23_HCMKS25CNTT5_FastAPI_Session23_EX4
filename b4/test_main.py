import time
import jwt
import pytest
from fastapi.testclient import TestClient
from main import ALGORITHM, SECRET_KEY, app

client = TestClient(app)


def make_token(sub: str, role: str, exp_delta: int = 3600) -> str:
    payload = {
        "sub": sub,
        "role": role,
        "exp": int(time.time()) + exp_delta,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


# -------------------------------------------------------------
# 1. Hai test Token (Hết hạn & Giả mạo chữ ký)
# -------------------------------------------------------------
def test_01_expired_token():
    token = make_token("student01", "user", exp_delta=-60)
    res = client.get("/exams", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 401
    assert "expired" in res.json()["detail"].lower()


def test_02_invalid_signature_token():
    fake_token = jwt.encode({"sub": "student01", "role": "admin"}, "wrong-key", algorithm="HS256")
    res = client.get("/admin/results", headers={"Authorization": f"Bearer {fake_token}"})
    assert res.status_code == 401
    assert "Could not validate credentials" in res.json()["detail"]


# -------------------------------------------------------------
# 2. Hai test Role (User bị chặn & Admin truy cập thành công)
# -------------------------------------------------------------
def test_03_user_cannot_access_admin_endpoint():
    user_token = make_token("student01", "user")
    res = client.post("/admin/exams", headers={"Authorization": f"Bearer {user_token}"})
    assert res.status_code == 403
    assert "Admin role required" in res.json()["detail"]


def test_04_admin_can_lock_exam_with_path_param():
    admin_token = make_token("admin_01", "admin")
    res = client.patch("/admin/exams/10/lock", headers={"Authorization": f"Bearer {admin_token}"})
    assert res.status_code == 200
    assert res.json()["message"] == "Exam 10 locked successfully"


# -------------------------------------------------------------
# 3. Hai test Quyền sở hữu dữ liệu (Data Ownership)
# -------------------------------------------------------------
def test_05_user_cannot_view_other_student_results():
    token_st1 = make_token("student01", "user")
    res = client.get("/users/student02/results", headers={"Authorization": f"Bearer {token_st1}"})
    assert res.status_code == 403
    assert "cannot access other users' data" in res.json()["detail"]


def test_06_user_can_view_own_results():
    token_st1 = make_token("student01", "user")
    res = client.get("/users/student01/results", headers={"Authorization": f"Bearer {token_st1}"})
    assert res.status_code == 200
    assert res.json()["user_id"] == "student01"


# -------------------------------------------------------------
# 4. Một test CORS Preflight (OPTIONS request)
# -------------------------------------------------------------
def test_07_cors_preflight_options_without_token():
    res = client.options(
        "/admin/exams",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Authorization",
        },
    )
    assert res.status_code == 200
    assert "access-control-allow-methods" in res.headers


# -------------------------------------------------------------
# 5. Một test Endpoint công khai (/health)
# -------------------------------------------------------------
def test_08_public_health_endpoint():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "healthy"}