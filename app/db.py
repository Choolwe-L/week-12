"""Database layer for the hardened FitTrack API (Week 11).

A single SQLite database with the *secure* schema: passwords salted + hashed
(scrypt), reset tokens / API keys SHA-256 hashed, PII and health fields
encrypted with Fernet (AES-128-CBC + HMAC-SHA256), and only the last 4 digits
of a card retained (the PAN is replaced by a provider token reference).

The schema stores no plaintext secret. All seed people, cards and secrets are
fake; card numbers are the public Visa/Mastercard test numbers.
"""
import hashlib
import os
import sqlite3

from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

from config import Config

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "fittrack.db")
FERNET = Fernet(Config.DATA_KEY.encode())


def encrypt(value):
    return None if value is None else FERNET.encrypt(str(value).encode()).decode()


def decrypt(token):
    return None if token is None else FERNET.decrypt(token.encode()).decode()


def sha256(value):
    return hashlib.sha256(value.encode()).hexdigest()


def connect(path=DB_PATH):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# --------------------------------------------------------------------------- #
# Seed data (fake)
# --------------------------------------------------------------------------- #
USERS = [
    dict(id=1, username="admin", email="admin@fittrack.local", password="Adm1n!FitTrack",
         display_name="FitTrack Admin", role="admin", is_verified=1,
         subscription_tier="enterprise", reward_points=0, phone="+1-555-0100",
         home_address="1 Admin Way, Springfield", weight_kg=82, resting_hr=58,
         card_number="4111111111111111", mfa_secret="JBSWY3DPEHPK3PXP",
         api_key="FT-ADMIN-7f3c9e", created_at="2025-01-03T09:00:00Z"),
    dict(id=2, username="alice", email="alice@fittrack.local", password="alicepass123",
         display_name="Alice R.", role="member", is_verified=1,
         subscription_tier="premium", reward_points=1240, phone="+1-555-0142",
         home_address="42 Elm Street, Springfield", weight_kg=61, resting_hr=52,
         card_number="5555555555554444", mfa_secret="KRUGS4ZANFZSAYJA",
         api_key="FT-ALICE-11aa02", created_at="2025-02-11T18:21:00Z"),
    dict(id=3, username="bob", email="bob@fittrack.local", password="b0bRuns5k",
         display_name="Bob M.", role="member", is_verified=0,
         subscription_tier="free", reward_points=310, phone="+1-555-0177",
         home_address="7 Oak Avenue, Shelbyville", weight_kg=77, resting_hr=64,
         card_number="4012888888881881", mfa_secret="MZXW6YTBOI======",
         api_key="FT-BOB-55be90", created_at="2025-03-30T07:45:00Z"),
    dict(id=4, username="coach_carla", email="carla@fittrack.local", password="C4rlaCoach!",
         display_name="Coach Carla", role="coach", is_verified=1,
         subscription_tier="coach", reward_points=5200, phone="+1-555-0199",
         home_address="19 River Road, Capital City", weight_kg=68, resting_hr=49,
         card_number="5105105105105100", mfa_secret="ONSWG4TFOQ======",
         api_key="FT-CARLA-c0ac4e", created_at="2025-01-20T12:00:00Z"),
]

WORKOUTS = [
    (1, 2, "running", 30, 320, 30, "39.7817,-89.6501", 0, "Morning 5k", "2026-12-01T06:30:00Z"),
    (2, 2, "yoga", 45, 180, 20, None, 0, "Stretch session", "2026-12-02T19:00:00Z"),
    (3, 3, "cycling", 60, 550, 60, "39.8012,-89.6440", 0, "Hill repeats", "2026-12-03T17:10:00Z"),
    (4, 3, "running", 25, 270, 25, "39.8010,-89.6437", 0, "Easy recovery", "2026-12-05T06:50:00Z"),
    (5, 4, "strength", 50, 400, 50, None, 1, "Coach-led HIIT", "2026-12-06T18:00:00Z"),
    (6, 1, "rowing", 20, 210, 20, None, 0, "Admin test entry", "2026-12-07T08:00:00Z"),
]

GYM_CLASSES = [
    (1, "Open Spin", 4, 20, "Mon 06:00", "Studio A", 0, "alice,bob", "Public drop-in."),
    (2, "Elite Marathon Squad", 4, 8, "Wed 18:00", "Track", 1, "alice", "Private paid cohort."),
    (3, "Admin Staff HIIT", 1, 6, "Fri 07:00", "Gym HQ", 1, "admin,coach_carla", "Internal staff only."),
]

WORKOUT_PLANS = [
    (1, 4, "Beginner 5k (free)", 0, 0, "Week 1: 3x walk/run 20min ..."),
    (2, 4, "Elite Marathon Build", 1, 0, "16-week periodised plan ..."),
    (3, 2, "Alice private notes", 0, 1, "DRAFT - my injury rehab ..."),
]

SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    email_enc TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT,
    role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('member','coach','admin')),
    is_verified INTEGER NOT NULL DEFAULT 0,
    subscription_tier TEXT NOT NULL DEFAULT 'free',
    reward_points INTEGER NOT NULL DEFAULT 0,
    phone_enc TEXT,
    home_address_enc TEXT,
    weight_kg_enc TEXT,
    resting_hr_enc TEXT,
    card_last4 TEXT,
    card_token TEXT,
    mfa_secret_enc TEXT,
    api_key_sha256 TEXT,
    password_reset_sha256 TEXT,
    password_reset_expires INTEGER,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    created_at TEXT
);
CREATE TABLE workouts (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    activity TEXT NOT NULL,
    duration_min INTEGER NOT NULL,
    calories INTEGER NOT NULL,
    points INTEGER NOT NULL DEFAULT 0,
    gps_start TEXT,
    verified_by_coach INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    created_at TEXT
);
CREATE TABLE gym_classes (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    coach_id INTEGER NOT NULL REFERENCES users(id),
    capacity INTEGER NOT NULL,
    schedule TEXT,
    location TEXT,
    is_private INTEGER NOT NULL DEFAULT 0,
    roster TEXT,
    notes TEXT
);
CREATE TABLE workout_plans (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    is_premium INTEGER NOT NULL DEFAULT 0,
    is_draft INTEGER NOT NULL DEFAULT 0,
    body TEXT
);
"""


def init_db():
    for suffix in ("", "-journal", "-wal", "-shm"):
        p = DB_PATH + suffix
        if os.path.exists(p):
            os.remove(p)
    conn = connect()
    conn.executescript(SCHEMA)
    for u in USERS:
        conn.execute(
            "INSERT INTO users (id, username, email_enc, password_hash, display_name, "
            "role, is_verified, subscription_tier, reward_points, phone_enc, "
            "home_address_enc, weight_kg_enc, resting_hr_enc, card_last4, card_token, "
            "mfa_secret_enc, api_key_sha256, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (u["id"], u["username"], encrypt(u["email"]),
             generate_password_hash(u["password"]), u["display_name"], u["role"],
             u["is_verified"], u["subscription_tier"], u["reward_points"],
             encrypt(u["phone"]), encrypt(u["home_address"]), encrypt(u["weight_kg"]),
             encrypt(u["resting_hr"]), u["card_number"][-4:],
             f"tok_{sha256(u['card_number'])[:16]}", encrypt(u["mfa_secret"]),
             sha256(u["api_key"]), u["created_at"]))
    conn.executemany("INSERT INTO workouts VALUES (?,?,?,?,?,?,?,?,?,?)", WORKOUTS)
    conn.executemany("INSERT INTO gym_classes VALUES (?,?,?,?,?,?,?,?,?)", GYM_CLASSES)
    conn.executemany("INSERT INTO workout_plans VALUES (?,?,?,?,?,?)", WORKOUT_PLANS)
    conn.commit()
    conn.close()
