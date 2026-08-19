# 1. lỗi không kiểm tra chữ ký và thời hạn JWT
# vị trí: jwt.get_unverified_claims(token)
# nguyên nhân: get_unverified_claims() chỉ đọc payload mà không xác thực token.
# khắc phục: dùng jwt.decode() với SECRET_KEY và ALGORITHM.

# 2. token hết hạn vẫn được chấp nhận
# nguyên nhân: get_unverified_claims() không kiểm tra exp.
# khắc phục: jwt.decode() sẽ kiểm tra exp của token.

# 3. token bị sửa nội dung vẫn có thể được sử dụng
# nguyên nhân: payload được đọc mà không kiểm tra signature.
# khắc phục: kiểm tra chữ ký bằng SECRET_KEY.

# 4. không kiểm tra tài khoản có đang hoạt động
# nguyên nhân: code chỉ tìm user rồi trả về ngay.
# khắc phục: kiểm tra is_active, nếu False trả về 403.

# 5. chưa kiểm tra đầy đủ trường sub
# nguyên nhân: token không có sub vẫn tiếp tục xử lý.
# khắc phục: kiểm tra sub tồn tại trước khi tìm user.

# test case:
# test case 1: token hợp lệ
# kết quả mong đợi: 200 OK
# kết quả hiện tại: 200 OK

# test case 2: token hết hạn
# kết quả mong đợi: 401 Unauthorized
# kết quả hiện tại: 200 OK

# test case 3: tài khoản bị khóa
# kết quả mong đợi: 403 Forbidden
# kết quả hiện tại: 200 OK

# test case 4: token bị chỉnh sửa
# kết quả mong đợi: 401 Unauthorized
# kết quả hiện tại: 200 OK hoặc truy cập được do chưa kiểm tra chữ ký

from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt

app = FastAPI()

SECRET_KEY = "training-secret-key"
ALGORITHM = "HS256"

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

USERS = {
    "alice": {
        "username": "alice",
        "full_name": "Alice Nguyen",
        "role": "user",
        "is_active": True,
    },
    "bob": {
        "username": "bob",
        "full_name": "Bob Tran",
        "role": "user",
        "is_active": False,
    },
}


@app.get("/issue-token/{username}")
def issue_token(username: str, expired: bool = False):
    if username not in USERS:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=-5 if expired else 30
    )

    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }


def get_current_user(
    token: str = Depends(oauth2_scheme)
):
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

    username = payload.get("sub")

    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

    user = USERS.get(username)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    return user


@app.get("/users/me")
def read_current_user(
    current_user: dict = Depends(get_current_user)
):
    return current_user