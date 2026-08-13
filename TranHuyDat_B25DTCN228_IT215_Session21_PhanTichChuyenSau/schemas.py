from pydantic import BaseModel, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    full_name: str

    @field_validator("password")
    @classmethod
    def validate_password(cls, password: str):
        if not any(char.isupper() for char in password):
            raise ValueError("Mật khẩu phải có ít nhất một chứ in hoa")

        if not any(char.islower() for char in password):
            raise ValueError("Mật khẩu phải có ít nhất một chữ in thường")

        if not any(char.isdigit() for char in password):
            raise ValueError("Mật khẩu phải có ít nhất một chữ số")

        return password


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class UserResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    role: str
    is_active: bool

    model_config = {"from_attributes": True}


class LoginResponse(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
