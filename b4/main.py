import time
from typing import Any, Dict
import jwt
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse


SECRET_KEY = "super-secret-exam-key"
ALGORITHM = "HS256"
PUBLIC_PATHS = {"/health", "/docs", "/openapi.json"}


DB_RESULTS = {
    "student01": [{"exam_id": 101, "score": 9.5}],
    "student02": [{"exam_id": 101, "score": 7.0}],
}

app = FastAPI(title="Online Exam RBAC System")


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



@app.middleware("http")
async def authentication_middleware(request: Request, call_next):
   
    if request.method == "OPTIONS" or request.url.path in PUBLIC_PATHS:
        return await call_next(request)

    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "Missing or invalid authorization header"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = auth_header.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        request.state.user = payload  # Lưu thông tin user vào context request
    except jwt.ExpiredSignatureError:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "Token has expired"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.PyJWTError:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "Could not validate credentials"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    return await call_next(request)



def get_current_user(request: Request) -> Dict[str, Any]:
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not authenticated",
        )
    return user


def require_admin(current_user: Dict[str, Any] = Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operation forbidden: Admin role required",
        )
    return current_user


# Bẫy 4: Kiểm tra quyền sở hữu dữ liệu (Data Ownership)
def verify_user_ownership(
    user_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    if current_user.get("role") != "admin" and current_user.get("sub") != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: You cannot access other users' data",
        )
    return current_user



@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.get("/exams")
def list_exams(current_user: Dict[str, Any] = Depends(get_current_user)):
    return {"message": "List of exams", "user": current_user["sub"]}


@app.get("/users/me/results")
def get_my_results(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user["sub"]
    return {"user_id": user_id, "results": DB_RESULTS.get(user_id, [])}


@app.get("/users/{user_id}/results")
def get_user_results(user_id: str, _=Depends(verify_user_ownership)):
    return {"user_id": user_id, "results": DB_RESULTS.get(user_id, [])}


admin_router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])


@admin_router.post("/exams")
def create_exam():
    return {"message": "Exam created successfully"}



@admin_router.patch("/exams/{exam_id}/lock")
def lock_exam(exam_id: int):
    return {"message": f"Exam {exam_id} locked successfully"}


@admin_router.get("/results")
def get_all_results():
    return {"all_results": DB_RESULTS}


app.include_router(admin_router)