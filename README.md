# Secure Login System

A Flask-based authentication web application implementing salted password hashing, parameterized SQLite queries, session management, and optional TOTP two-factor authentication (2FA).

## Features
- User registration and login with `werkzeug.security` (`pbkdf2:sha256` + salt)
- Input validation (email format and minimum password length)
- SQL injection protection via parameterized SQLite queries
- Session cookies (`HttpOnly`, `SameSite=Lax`) and logout support
- Optional 6-digit TOTP 2FA via `ENABLE_2FA=1`

## Run Locally
```bash
python -m pip install -r requirements.txt
python app.py
