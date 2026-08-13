import bcrypt


def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")
    hashed = bcrypt.hashpw(password_bytes, salt=bcrypt.gensalt())

    return hashed.decode()


def verify_password(plain_password: str, hashed_password: str) -> bool:
    plain_bytes = plain_password.encode('utf-8')
    hashed_bytes = hashed_password.encode('utf-8')

    return bcrypt.checkpw(plain_bytes, hashed_bytes)


if __name__ == "__main__":
    password = "Rikkei@123"

    hashed_password = hash_password(password)
    print(hashed_password)
    print(verify_password("Rikkei@123", hashed_password))
    print(verify_password("Rikkei@456", hashed_password))

"""
1. Không nên lưu mật khẩu trực tiếp vào database vì:
- Gây nguy cơ rò rỉ dữ liệu cho hacker
- Người dùng có thói quen dùng chung một mật khẩu cho nhiều dịch vụ => mất toàn bộ tài khoản nếu mật khẩu bị lộ
- Đảm bảo quyền riêng tư và pháp lý

2. Vì mỗi lần băm sẽ sinh ra một chuỗi Salt ngẫu nhiên hoàn toàn mới, kết hợp với mật khẩu gốc trước khi thực hiện băm
=> Đầu vào khác nhau => Đầu ra là 2 chuỗi hash khác nhau

3. Tác dụng của Salt trong việc chống Rainbow Table:
- Vô hiệu hóa bảng tra cứu sẵn
- Buộc hacker phải băm lại từ đầu cho từng người dùng
"""
