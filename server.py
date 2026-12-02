import base64
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import time
from datetime import date
from pathlib import Path
from typing import List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "campus_nest.db"
STATIC_DIR = BASE_DIR / "static"
UPLOADS_DIR = BASE_DIR / "uploads"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

SECRET_KEY = os.environ.get("CAMPUS_NEST_SECRET", "campus-nest-dev-secret-change-in-prod")
ADMIN_PASSCODE = os.environ.get("CAMPUS_NEST_ADMIN_PASSCODE", "CN2026")

HOSTEL_FEE_INR = 3999
FLAT_FEE_INR = 999

app = FastAPI(title="Campus Nest API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------
# Database Helpers
# ---------------------------------------------------------
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    check = hash_password(password, salt).split("$", 1)[1]
    return hmac.compare_digest(check, digest)


def create_token(payload: dict) -> str:
    data = dict(payload)
    data["exp"] = int(time.time()) + 60 * 60 * 24 * 7
    raw = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode("utf-8")).decode("utf-8")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def decode_token(token: str) -> dict:
    try:
        raw, sig = token.split(".", 1)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid session token")
    expected = hmac.new(SECRET_KEY.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=401, detail="Invalid session signature")
    try:
        payload = json.loads(base64.urlsafe_b64decode(raw.encode("utf-8")).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=401, detail="Malformed session token")
    if payload.get("exp", 0) < int(time.time()):
        raise HTTPException(status_code=401, detail="Session expired, please sign in again")
    return payload


def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required")
    return decode_token(authorization.split(" ", 1)[1].strip())


def require_owner(user: dict = Depends(get_current_user)) -> dict:
    if user.get("role") != "owner":
        raise HTTPException(status_code=403, detail="Hostel/PG owner access required")
    return user


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Administrator access only")
    return user


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role TEXT NOT NULL CHECK(role IN ('student', 'owner')),
            name TEXT NOT NULL,
            identifier TEXT NOT NULL UNIQUE,
            meta TEXT DEFAULT '',
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS hostels (
            id TEXT PRIMARY KEY,
            owner_id INTEGER NOT NULL,
            owner_identifier TEXT NOT NULL,
            private_name TEXT NOT NULL,
            exact_address TEXT NOT NULL,
            owner_phone TEXT NOT NULL,
            public_title TEXT NOT NULL,
            locality TEXT NOT NULL,
            near_campus TEXT NOT NULL,
            gender TEXT NOT NULL,
            sharing_types TEXT NOT NULL,
            monthly_rent INTEGER NOT NULL,
            deposit INTEGER NOT NULL,
            available_rooms INTEGER NOT NULL,
            available_beds INTEGER NOT NULL,
            accepting_bookings INTEGER NOT NULL DEFAULT 1,
            facilities TEXT NOT NULL,
            rules TEXT NOT NULL,
            registered_at TEXT NOT NULL,
            FOREIGN KEY(owner_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS hostel_photos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hostel_id TEXT NOT NULL,
            url TEXT NOT NULL,
            label TEXT NOT NULL,
            FOREIGN KEY(hostel_id) REFERENCES hostels(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS flats (
            id TEXT PRIMARY KEY,
            listing_type TEXT NOT NULL CHECK(listing_type IN ('Rent', 'Sale')),
            title TEXT NOT NULL,
            bhk TEXT NOT NULL,
            area_sqft INTEGER NOT NULL,
            locality TEXT NOT NULL,
            furnishing TEXT NOT NULL,
            price INTEGER NOT NULL,
            deposit INTEGER NOT NULL DEFAULT 0,
            posted_by TEXT NOT NULL,
            posted_role TEXT NOT NULL,
            phone TEXT NOT NULL,
            photo TEXT NOT NULL,
            notes TEXT NOT NULL,
            posted_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS transactions (
            id TEXT PRIMARY KEY,
            txn_date TEXT NOT NULL,
            payer TEXT NOT NULL,
            category TEXT NOT NULL,
            ref TEXT NOT NULL,
            amount INTEGER NOT NULL,
            method TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Paid'
        );

        CREATE TABLE IF NOT EXISTS booking_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hostel_id TEXT NOT NULL,
            student_name TEXT NOT NULL,
            sharing TEXT NOT NULL,
            move_in TEXT NOT NULL,
            phone TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )

    # Seed initial realistic data if empty
    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        cur.execute(
            "INSERT INTO users (role, name, identifier, meta, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("student", "Ananya Sharma", "ananya.sharma@fergusson.edu", "Fergusson College, Pune", hash_password("campus2026"), "2026-10-05"),
        )
        cur.execute(
            "INSERT INTO users (role, name, identifier, meta, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("owner", "Rajesh Deshmukh", "rajesh.deshmukh@hostelowner.in", "Deccan & Erandwane, Pune", hash_password("owner2026"), "2026-10-10"),
        )
        owner_rajesh_id = cur.lastrowid

        cur.execute(
            "INSERT INTO users (role, name, identifier, meta, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("owner", "Meera Joshi", "meera.joshi@stays.in", "Shivajinagar, Pune", hash_password("owner2026"), "2026-11-01"),
        )
        owner_meera_id = cur.lastrowid

        cur.execute(
            "INSERT INTO users (role, name, identifier, meta, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("owner", "Sandeep Patil", "sandeep.patil@kothrudpg.in", "Kothrud, Pune", hash_password("owner2026"), "2026-11-10"),
        )
        owner_sandeep_id = cur.lastrowid

        seed_hostels = [
            (
                "CN-104", owner_rajesh_id, "rajesh.deshmukh@hostelowner.in",
                "Sahyadri Boys Residency",
                "Plot 14, Lane 3, Behind Goodluck Cafe, Deccan Gymkhana, Pune 411004",
                "+91 98220 41120",
                "Verified Boys PG · #CN-104", "Deccan Gymkhana", "450 m from Fergusson College",
                "Boys", json.dumps(["Single", "Double"]), 9500, 15000, 3, 5, 1,
                json.dumps(["High-Speed Wi-Fi", "3-Time Meals", "Laundry", "24x7 CCTV", "Power Backup", "Study Desk"]),
                "Quiet hours after 11:00 PM · Visitors in lounge only · No smoking indoors",
                "2026-10-12", "/static/seed_images/hostel-twin.jpg", "Twin Room & Beds",
            ),
            (
                "CN-109", owner_rajesh_id, "rajesh.deshmukh@hostelowner.in",
                "Anandam Girls Hostel",
                "Bungalow 8, Prabhat Road Lane 5, Erandwane, Pune 411004",
                "+91 98220 41120",
                "Quiet Girls Residence · #CN-109", "Erandwane", "700 m from Symbiosis & ILS",
                "Girls", json.dumps(["Single", "Double"]), 11200, 18000, 2, 2, 1,
                json.dumps(["High-Speed Wi-Fi", "3-Time Meals", "AC Rooms", "24x7 CCTV", "Housekeeping", "Study Desk"]),
                "Biometric entry · Gate closes at 10:30 PM · Home-style vegetarian mess",
                "2026-10-21", "/static/seed_images/hostel-single.jpg", "Single Room & Bed",
            ),
            (
                "CN-115", owner_meera_id, "meera.joshi@stays.in",
                "Shivaji Park Student House",
                "202, Ganeshkhind Road, Near Modern College, Shivajinagar, Pune 411005",
                "+91 97641 88210",
                "Co-ed Student PG · #CN-115", "Shivajinagar", "600 m from COEP Tech",
                "Co-ed", json.dumps(["Double", "Triple"]), 7800, 12000, 4, 7, 1,
                json.dumps(["High-Speed Wi-Fi", "Laundry", "24x7 CCTV", "Power Backup", "Two-Wheeler Parking"]),
                "Separate wings for men & women · Monthly electricity split equally",
                "2026-11-04", "/static/seed_images/hostel-twin.jpg", "Shared Room",
            ),
            (
                "CN-122", owner_sandeep_id, "sandeep.patil@kothrudpg.in",
                "Vasant Vihar Study Hostel",
                "Sr. No. 45/2, Paud Road, Near MIT Gate, Kothrud, Pune 411038",
                "+91 98901 33019",
                "Verified Boys Hostel · #CN-122", "Kothrud", "350 m from MIT-WPU Main Gate",
                "Boys", json.dumps(["Single", "Triple"]), 8400, 14000, 1, 2, 1,
                json.dumps(["High-Speed Wi-Fi", "3-Time Meals", "Housekeeping", "Study Desk", "Two-Wheeler Parking"]),
                "1 month notice period · RO drinking water on every floor",
                "2026-11-14", "/static/seed_images/hostel-single.jpg", "Room & Study Desk",
            ),
        ]

        for row in seed_hostels:
            cur.execute(
                """INSERT INTO hostels (
                    id, owner_id, owner_identifier, private_name, exact_address, owner_phone,
                    public_title, locality, near_campus, gender, sharing_types, monthly_rent,
                    deposit, available_rooms, available_beds, accepting_bookings, facilities, rules, registered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                row[:19],
            )
            cur.execute(
                "INSERT INTO hostel_photos (hostel_id, url, label) VALUES (?, ?, ?)",
                (row[0], row[19], row[20]),
            )

        seed_flats = [
            ("FL-301", "Rent", "Sunlit 2 BHK with Balcony near Karve Statue", "2 BHK", 980, "Kothrud", "Furnished", 26000, 60000, "Sneha Gokhale", "Flat Owner", "+91 98501 22914", "/static/seed_images/flat-2bhk.jpg", "Ideal for 3–4 students or working professionals. Modular kitchen, Wi-Fi ready, covered parking.", "2026-11-09"),
            ("FL-304", "Rent", "Compact 1 BHK Studio Walking Distance to FC Road", "1 BHK", 560, "Shivajinagar", "Semi-Furnished", 16500, 35000, "Rohan Deshpande", "Student", "+91 97650 84112", "/static/seed_images/flat-1bhk.jpg", "Bright east-facing flat on 3rd floor with lift. Wardrobe, gas pipeline, and study table included.", "2026-11-15"),
            ("FL-308", "Sale", "Ready-to-Move 2 BHK Apartment in Quiet Society", "2 BHK", 1045, "Baner", "Semi-Furnished", 8400000, 0, "Prakash Kulkarni", "Flat Owner", "+91 98231 55091", "/static/seed_images/flat-2bhk.jpg", "Clear title, OC received, strong student rental yield of ₹28k/month. 1 covered car parking.", "2026-11-18"),
        ]
        cur.executemany(
            """INSERT INTO flats (
                id, listing_type, title, bhk, area_sqft, locality, furnishing,
                price, deposit, posted_by, posted_role, phone, photo, notes, posted_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            seed_flats,
        )

        seed_txns = [
            ("TXN-9041", "2026-10-12", "Rajesh Deshmukh", "Hostel Registration", "#CN-104", HOSTEL_FEE_INR, "UPI", "Paid"),
            ("TXN-9048", "2026-10-21", "Rajesh Deshmukh", "Hostel Registration", "#CN-109", HOSTEL_FEE_INR, "Card", "Paid"),
            ("TXN-9062", "2026-11-04", "Meera Joshi", "Hostel Registration", "#CN-115", HOSTEL_FEE_INR, "UPI", "Paid"),
            ("TXN-9071", "2026-11-09", "Sneha Gokhale", "Flat Listing (Rent)", "#FL-301", FLAT_FEE_INR, "UPI", "Paid"),
            ("TXN-9079", "2026-11-14", "Sandeep Patil", "Hostel Registration", "#CN-122", HOSTEL_FEE_INR, "NetBanking", "Paid"),
            ("TXN-9084", "2026-11-15", "Rohan Deshpande", "Flat Listing (Rent)", "#FL-304", FLAT_FEE_INR, "UPI", "Paid"),
            ("TXN-9091", "2026-11-18", "Prakash Kulkarni", "Flat Listing (Sale)", "#FL-308", FLAT_FEE_INR, "Card", "Paid"),
        ]
        cur.executemany(
            "INSERT INTO transactions (id, txn_date, payer, category, ref, amount, method, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            seed_txns,
        )

    conn.commit()
    conn.close()


init_db()


# ---------------------------------------------------------
# Serialization Helpers (Strict Public vs Private Masking)
# ---------------------------------------------------------
def serialize_hostel(conn: sqlite3.Connection, row: sqlite3.Row, include_private: bool = False) -> dict:
    photos = [
        {"id": p["id"], "url": p["url"], "label": p["label"]}
        for p in conn.execute("SELECT id, url, label FROM hostel_photos WHERE hostel_id = ? ORDER BY id ASC", (row["id"],)).fetchall()
    ]
    data = {
        "id": row["id"],
        "publicTitle": row["public_title"],
        "locality": row["locality"],
        "nearCampus": row["near_campus"],
        "gender": row["gender"],
        "sharingTypes": json.loads(row["sharing_types"]),
        "monthlyRent": row["monthly_rent"],
        "deposit": row["deposit"],
        "availableRooms": row["available_rooms"],
        "availableBeds": row["available_beds"],
        "acceptingBookings": bool(row["accepting_bookings"]),
        "facilities": json.loads(row["facilities"]),
        "rules": row["rules"],
        "registeredAt": row["registered_at"],
        "photos": photos,
    }
    if include_private:
        data["privateName"] = row["private_name"]
        data["exactAddress"] = row["exact_address"]
        data["ownerPhone"] = row["owner_phone"]
    return data


def save_data_uri_photo(data_uri: str, prefix: str) -> str:
    if not data_uri.startswith("data:image/"):
        raise HTTPException(status_code=400, detail="Only image data URIs are supported")
    header, b64data = data_uri.split(",", 1)
    ext = "jpg"
    if "png" in header:
        ext = "png"
    elif "webp" in header:
        ext = "webp"
    filename = f"{prefix}_{secrets.token_hex(6)}.{ext}"
    raw = base64.b64decode(b64data)
    if len(raw) > 8 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Image exceeds 8 MB limit")
    (UPLOADS_DIR / filename).write_bytes(raw)
    return f"/uploads/{filename}"


# ---------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------
class SignupPayload(BaseModel):
    role: str = Field(..., pattern="^(student|owner)$")
    name: str = Field(..., min_length=2)
    identifier: str = Field(..., min_length=5)
    password: str = Field(..., min_length=6)
    meta: str = ""


class LoginPayload(BaseModel):
    role: str = Field(..., pattern="^(student|owner)$")
    identifier: str = Field(..., min_length=5)
    password: str = Field(..., min_length=6)


class AdminLoginPayload(BaseModel):
    passcode: str


class BookingPayload(BaseModel):
    sharing: str
    moveIn: str
    phone: str = Field(..., min_length=7)


class PhotoUploadItem(BaseModel):
    dataUri: str
    label: str = "Hostel Room"


class CreateHostelPayload(BaseModel):
    privateName: str = Field(..., min_length=2)
    exactAddress: str = Field(..., min_length=5)
    ownerPhone: str = Field(..., min_length=7)
    locality: str = Field(..., min_length=2)
    nearCampus: str = Field(..., min_length=2)
    gender: str = Field(..., pattern="^(Boys|Girls|Co-ed)$")
    monthlyRent: int = Field(..., ge=1000)
    availableRooms: int = Field(..., ge=0)
    availableBeds: int = Field(..., ge=0)
    facilities: List[str] = []
    payMethod: str = "UPI"
    photos: List[PhotoUploadItem] = []


class UpdateHostelPayload(BaseModel):
    availableBeds: Optional[int] = Field(default=None, ge=0)
    availableRooms: Optional[int] = Field(default=None, ge=0)
    monthlyRent: Optional[int] = Field(default=None, ge=1000)
    acceptingBookings: Optional[bool] = None
    facilities: Optional[List[str]] = None


class CreateFlatPayload(BaseModel):
    listingType: str = Field(..., pattern="^(Rent|Sale)$")
    title: str = Field(..., min_length=3)
    bhk: str
    areaSqFt: int = Field(..., ge=150)
    locality: str = Field(..., min_length=2)
    furnishing: str
    price: int = Field(..., ge=1000)
    deposit: int = Field(default=0, ge=0)
    phone: str = Field(..., min_length=7)
    notes: str = ""
    payMethod: str = "UPI"


# ---------------------------------------------------------
# Auth Endpoints
# ---------------------------------------------------------
@app.post("/api/auth/signup")
def signup(payload: SignupPayload):
    conn = get_db()
    try:
        identifier = payload.identifier.strip().lower()
        existing = conn.execute("SELECT id FROM users WHERE LOWER(identifier) = ?", (identifier,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="An account with this email or mobile already exists")
        cur = conn.execute(
            "INSERT INTO users (role, name, identifier, meta, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (payload.role, payload.name.strip(), identifier, payload.meta.strip(), hash_password(payload.password), date.today().isoformat()),
        )
        user_id = cur.lastrowid
        conn.commit()
        user_obj = {"id": user_id, "role": payload.role, "name": payload.name.strip(), "identifier": identifier, "meta": payload.meta.strip()}
        return {"token": create_token(user_obj), "user": user_obj}
    finally:
        conn.close()


@app.post("/api/auth/login")
def login(payload: LoginPayload):
    conn = get_db()
    try:
        identifier = payload.identifier.strip().lower()
        row = conn.execute("SELECT * FROM users WHERE LOWER(identifier) = ?", (identifier,)).fetchone()
        if not row or not verify_password(payload.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email/mobile or password")
        if row["role"] != payload.role:
            role_label = "Student" if row["role"] == "student" else "Hostel / PG Owner"
            raise HTTPException(status_code=403, detail=f"This account is registered as {role_label}. Switch roles above to sign in.")
        user_obj = {"id": row["id"], "role": row["role"], "name": row["name"], "identifier": row["identifier"], "meta": row["meta"]}
        return {"token": create_token(user_obj), "user": user_obj}
    finally:
        conn.close()


@app.get("/api/auth/me")
def me(user: dict = Depends(get_current_user)):
    return {"user": user}


# ---------------------------------------------------------
# Student / Public Masked Hostels Endpoints
# ---------------------------------------------------------
@app.get("/api/hostels")
def list_public_hostels(
    search: str = Query(default=""),
    gender: str = Query(default="All"),
    sharing: str = Query(default="All"),
    maxRent: Optional[int] = Query(default=None),
    user: dict = Depends(get_current_user),
):
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM hostels WHERE accepting_bookings = 1 ORDER BY registered_at DESC").fetchall()
        items = [serialize_hostel(conn, r, include_private=False) for r in rows]
        if gender != "All":
            items = [h for h in items if h["gender"] == gender]
        if sharing != "All":
            items = [h for h in items if sharing in h["sharingTypes"]]
        if maxRent is not None:
            items = [h for h in items if h["monthlyRent"] <= maxRent]
        if search.strip():
            q = search.strip().lower()
            items = [
                h for h in items
                if q in (h["locality"] + " " + h["nearCampus"] + " " + h["publicTitle"] + " " + " ".join(h["facilities"])).lower()
            ]
        return {"hostels": items}
    finally:
        conn.close()


@app.post("/api/hostels/{hostel_id}/bookings")
def create_booking_request(hostel_id: str, payload: BookingPayload, user: dict = Depends(get_current_user)):
    conn = get_db()
    try:
        row = conn.execute("SELECT id, public_title FROM hostels WHERE id = ?", (hostel_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Hostel listing not found")
        conn.execute(
            "INSERT INTO booking_requests (hostel_id, student_name, sharing, move_in, phone, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (hostel_id, user["name"], payload.sharing, payload.moveIn, payload.phone.strip(), date.today().isoformat()),
        )
        conn.commit()
        return {"ok": True, "publicTitle": row["public_title"]}
    finally:
        conn.close()


# ---------------------------------------------------------
# Hostel / PG Owner Endpoints (₹3,999 Registration + Inventory + Photos)
# ---------------------------------------------------------
@app.get("/api/owner/hostels")
def list_owner_hostels(owner: dict = Depends(require_owner)):
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM hostels WHERE owner_id = ? ORDER BY registered_at DESC", (owner["id"],)).fetchall()
        return {"hostels": [serialize_hostel(conn, r, include_private=True) for r in rows]}
    finally:
        conn.close()


@app.post("/api/owner/hostels")
def register_hostel(payload: CreateHostelPayload, owner: dict = Depends(require_owner)):
    conn = get_db()
    try:
        count = conn.execute("SELECT COUNT(*) FROM hostels").fetchone()[0]
        new_id = f"CN-{125 + count}"
        today = date.today().isoformat()
        public_title = f"Verified {payload.gender} PG · #{new_id}"
        facilities = payload.facilities if payload.facilities else ["High-Speed Wi-Fi"]

        conn.execute(
            """INSERT INTO hostels (
                id, owner_id, owner_identifier, private_name, exact_address, owner_phone,
                public_title, locality, near_campus, gender, sharing_types, monthly_rent,
                deposit, available_rooms, available_beds, accepting_bookings, facilities, rules, registered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)""",
            (
                new_id, owner["id"], owner["identifier"], payload.privateName.strip(), payload.exactAddress.strip(),
                payload.ownerPhone.strip(), public_title, payload.locality.strip(), payload.nearCampus.strip(),
                payload.gender, json.dumps(["Single", "Double"]), payload.monthlyRent,
                int(payload.monthlyRent * 1.5), payload.availableRooms, payload.availableBeds,
                json.dumps(facilities), "Standard Campus Nest verified house guidelines.", today,
            ),
        )

        if payload.photos:
            for item in payload.photos:
                url = save_data_uri_photo(item.dataUri, new_id.lower())
                conn.execute("INSERT INTO hostel_photos (hostel_id, url, label) VALUES (?, ?, ?)", (new_id, url, item.label))
        else:
            default_img = "/static/seed_images/hostel-single.jpg" if payload.gender == "Girls" else "/static/seed_images/hostel-twin.jpg"
            conn.execute("INSERT INTO hostel_photos (hostel_id, url, label) VALUES (?, ?, ?)", (new_id, default_img, "Room & Beds"))

        txn_count = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
        txn_id = f"TXN-{9100 + txn_count}"
        conn.execute(
            "INSERT INTO transactions (id, txn_date, payer, category, ref, amount, method, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'Paid')",
            (txn_id, today, owner["name"], "Hostel Registration", f"#{new_id}", HOSTEL_FEE_INR, payload.payMethod),
        )

        conn.commit()
        row = conn.execute("SELECT * FROM hostels WHERE id = ?", (new_id,)).fetchone()
        return {"hostel": serialize_hostel(conn, row, include_private=True), "transactionId": txn_id, "feePaid": HOSTEL_FEE_INR}
    finally:
        conn.close()


@app.patch("/api/owner/hostels/{hostel_id}")
def update_hostel(hostel_id: str, payload: UpdateHostelPayload, owner: dict = Depends(require_owner)):
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM hostels WHERE id = ? AND owner_id = ?", (hostel_id, owner["id"])).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Property not found in your account")

        beds = payload.availableBeds if payload.availableBeds is not None else row["available_beds"]
        rooms = payload.availableRooms if payload.availableRooms is not None else row["available_rooms"]
        rent = payload.monthlyRent if payload.monthlyRent is not None else row["monthly_rent"]
        accepting = int(payload.acceptingBookings) if payload.acceptingBookings is not None else row["accepting_bookings"]
        facilities = json.dumps(payload.facilities) if payload.facilities is not None else row["facilities"]

        conn.execute(
            "UPDATE hostels SET available_beds = ?, available_rooms = ?, monthly_rent = ?, accepting_bookings = ?, facilities = ? WHERE id = ?",
            (beds, rooms, rent, accepting, facilities, hostel_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM hostels WHERE id = ?", (hostel_id,)).fetchone()
        return {"hostel": serialize_hostel(conn, updated, include_private=True)}
    finally:
        conn.close()


@app.post("/api/owner/hostels/{hostel_id}/photos")
def add_hostel_photos(hostel_id: str, photos: List[PhotoUploadItem], owner: dict = Depends(require_owner)):
    conn = get_db()
    try:
        row = conn.execute("SELECT id FROM hostels WHERE id = ? AND owner_id = ?", (hostel_id, owner["id"])).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Property not found in your account")
        for item in photos:
            url = save_data_uri_photo(item.dataUri, hostel_id.lower())
            conn.execute("INSERT INTO hostel_photos (hostel_id, url, label) VALUES (?, ?, ?)", (hostel_id, url, item.label))
        conn.commit()
        updated = conn.execute("SELECT * FROM hostels WHERE id = ?", (hostel_id,)).fetchone()
        return {"hostel": serialize_hostel(conn, updated, include_private=True)}
    finally:
        conn.close()


@app.delete("/api/owner/hostels/{hostel_id}/photos/{photo_id}")
def delete_hostel_photo(hostel_id: str, photo_id: int, owner: dict = Depends(require_owner)):
    conn = get_db()
    try:
        row = conn.execute("SELECT id FROM hostels WHERE id = ? AND owner_id = ?", (hostel_id, owner["id"])).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Property not found in your account")
        total = conn.execute("SELECT COUNT(*) FROM hostel_photos WHERE hostel_id = ?", (hostel_id,)).fetchone()[0]
        if total <= 1:
            raise HTTPException(status_code=400, detail="At least one photo must remain on the listing")
        conn.execute("DELETE FROM hostel_photos WHERE id = ? AND hostel_id = ?", (photo_id, hostel_id))
        conn.commit()
        updated = conn.execute("SELECT * FROM hostels WHERE id = ?", (hostel_id,)).fetchone()
        return {"hostel": serialize_hostel(conn, updated, include_private=True)}
    finally:
        conn.close()


# ---------------------------------------------------------
# Open Flats Marketplace (Rent & Sale — ₹999 Listing Fee)
# ---------------------------------------------------------
@app.get("/api/flats")
def list_flats(
    search: str = Query(default=""),
    listingType: str = Query(default="All"),
    bhk: str = Query(default="All"),
    user: dict = Depends(get_current_user),
):
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM flats ORDER BY posted_at DESC, id DESC").fetchall()
        items = [
            {
                "id": r["id"],
                "listingType": r["listing_type"],
                "title": r["title"],
                "bhk": r["bhk"],
                "areaSqFt": r["area_sqft"],
                "locality": r["locality"],
                "furnishing": r["furnishing"],
                "price": r["price"],
                "deposit": r["deposit"],
                "postedBy": r["posted_by"],
                "postedRole": r["posted_role"],
                "phone": r["phone"],
                "photo": r["photo"],
                "notes": r["notes"],
                "postedAt": r["posted_at"],
            }
            for r in rows
        ]
        if listingType != "All":
            items = [f for f in items if f["listingType"] == listingType]
        if bhk != "All":
            items = [f for f in items if f["bhk"] == bhk]
        if search.strip():
            q = search.strip().lower()
            items = [f for f in items if q in (f["title"] + " " + f["locality"] + " " + f["furnishing"]).lower()]
        return {"flats": items}
    finally:
        conn.close()


@app.post("/api/flats")
def create_flat(payload: CreateFlatPayload, user: dict = Depends(get_current_user)):
    conn = get_db()
    try:
        count = conn.execute("SELECT COUNT(*) FROM flats").fetchone()[0]
        new_id = f"FL-{310 + count}"
        today = date.today().isoformat()
        photo = "/static/seed_images/flat-1bhk.jpg" if payload.bhk == "1 BHK" else "/static/seed_images/flat-2bhk.jpg"
        posted_role = "Student" if user["role"] == "student" else "Property Owner"

        conn.execute(
            """INSERT INTO flats (
                id, listing_type, title, bhk, area_sqft, locality, furnishing,
                price, deposit, posted_by, posted_role, phone, photo, notes, posted_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                new_id, payload.listingType, payload.title.strip(), payload.bhk, payload.areaSqFt,
                payload.locality.strip(), payload.furnishing, payload.price,
                payload.deposit if payload.listingType == "Rent" else 0,
                user["name"], posted_role, payload.phone.strip(), photo,
                payload.notes.strip() or "Verified flat listing posted directly on Campus Nest.", today,
            ),
        )

        txn_count = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
        txn_id = f"TXN-{9100 + txn_count}"
        conn.execute(
            "INSERT INTO transactions (id, txn_date, payer, category, ref, amount, method, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'Paid')",
            (txn_id, today, user["name"], f"Flat Listing ({payload.listingType})", f"#{new_id}", FLAT_FEE_INR, payload.payMethod),
        )
        conn.commit()
        return {"id": new_id, "transactionId": txn_id, "feePaid": FLAT_FEE_INR}
    finally:
        conn.close()


# ---------------------------------------------------------
# Strictly Isolated Private Admin Console Endpoints
# ---------------------------------------------------------
@app.post("/api/admin/login")
def admin_login(payload: AdminLoginPayload):
    if not hmac.compare_digest(payload.passcode.strip(), ADMIN_PASSCODE):
        raise HTTPException(status_code=403, detail="Access denied. Invalid administrator passcode.")
    token = create_token({"id": 0, "role": "admin", "name": "Platform Owner"})
    return {"token": token}


@app.get("/api/admin/overview")
def admin_overview(admin: dict = Depends(require_admin)):
    conn = get_db()
    try:
        hostel_rows = conn.execute("SELECT * FROM hostels ORDER BY registered_at DESC").fetchall()
        hostels = [serialize_hostel(conn, r, include_private=True) for r in hostel_rows]
        flat_count = conn.execute("SELECT COUNT(*) FROM flats").fetchone()[0]
        booking_count = conn.execute("SELECT COUNT(*) FROM booking_requests").fetchone()[0]
        txn_rows = conn.execute("SELECT * FROM transactions ORDER BY txn_date DESC, id DESC").fetchall()
        transactions = [
            {
                "id": t["id"],
                "date": t["txn_date"],
                "payer": t["payer"],
                "category": t["category"],
                "ref": t["ref"],
                "amount": t["amount"],
                "method": t["method"],
                "status": t["status"],
            }
            for t in txn_rows
        ]
        hostel_rev = sum(t["amount"] for t in transactions if t["category"] == "Hostel Registration")
        flat_rev = sum(t["amount"] for t in transactions if t["category"].startswith("Flat Listing"))
        return {
            "summary": {
                "totalRevenue": hostel_rev + flat_rev,
                "hostelRevenue": hostel_rev,
                "flatRevenue": flat_rev,
                "hostelCount": len(hostels),
                "flatCount": flat_count,
                "bookingRequests": booking_count,
                "transactionCount": len(transactions),
            },
            "hostels": hostels,
            "transactions": transactions,
        }
    finally:
        conn.close()


@app.get("/api/admin/transactions.csv")
def admin_export_csv(admin: dict = Depends(require_admin)):
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM transactions ORDER BY txn_date DESC, id DESC").fetchall()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Txn ID", "Date", "Payer", "Category", "Ref", "Method", "Amount (INR)", "Status"])
        for t in rows:
            writer.writerow([t["id"], t["txn_date"], t["payer"], t["category"], t["ref"], t["method"], t["amount"], t["status"]])
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="campus-nest-finance-ledger.csv"'},
        )
    finally:
        conn.close()


# ---------------------------------------------------------
# Static Files & Entry Route
# ---------------------------------------------------------
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.mount("/uploads", StaticFiles(directory=UPLOADS_DIR), name="uploads")


@app.get("/")
def serve_index():
    return FileResponse(STATIC_DIR / "index.html")
