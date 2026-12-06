import hashlib
import hmac
import os
import secrets
from typing import Dict, Tuple


class AuthService:
    def __init__(self, signing_key: str | None = None) -> None:
        self._users: Dict[str, dict] = {}
        self._signing_key = (signing_key or os.environ.get("AUTH_SIGNING_KEY") or "dev-secret-key").encode("utf-8")

    def hash_password(self, password: str, salt: bytes | None = None) -> str:
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters long")
        salt_bytes = salt if salt is not None else os.urandom(16)
        derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100_000)
        return f"{salt_bytes.hex()}${derived.hex()}"

    def verify_password(self, password: str, stored_hash: str) -> bool:
        salt_hex, expected_hex = stored_hash.split("$", 1)
        salt_bytes = bytes.fromhex(salt_hex)
        computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100_000)
        return hmac.compare_digest(computed.hex(), expected_hex)

    def generate_verification_token(self, email: str) -> str:
        nonce = secrets.token_hex(16)
        payload = f"{email}:{nonce}".encode("utf-8")
        sig = hmac.new(self._signing_key, payload, hashlib.sha256).hexdigest()
        return f"{nonce}.{sig}"

    def register_user(self, email: str, password: str) -> Tuple[int, dict]:
        normalized_email = email.strip().lower()
        if not normalized_email or "@" not in normalized_email:
            return 400, {"error": "Invalid email address"}
        if normalized_email in self._users:
            return 409, {"error": "An account with this email already exists"}

        password_hash = self.hash_password(password)
        token = self.generate_verification_token(normalized_email)
        record = {
            "email": normalized_email,
            "password_hash": password_hash,
            "status": "pending_verification",
            "verification_token": token,
        }
        self._users[normalized_email] = record
        return 201, {
            "email": normalized_email,
            "status": "pending_verification",
            "verification_token": token,
        }