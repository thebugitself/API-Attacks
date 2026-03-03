"""
ID-Networkers – Pydantic Schemas

Note: The BOPLA (Mass Assignment) vulnerability is intentionally created
by accepting a raw `dict` body in the PATCH endpoint instead of using a
strict Pydantic model that would filter sensitive fields.
"""

from pydantic import BaseModel


class UserLogin(BaseModel):
    username: str
    password: str


class UserRegister(BaseModel):
    username: str
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
