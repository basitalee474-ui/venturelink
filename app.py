"""
VentureLink — a single-file Streamlit SaaS app connecting Entrepreneurs,
Investors, and Mentors.

Run with:
    pip install streamlit
    streamlit run app.py

Data is persisted locally in a SQLite file (venturelink.db) created next to
this script on first run, along with a few demo accounts (see the login
screen for demo credentials).
"""

import hashlib
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, date, time as dtime, timezone

import streamlit as st

# ──────────────────────────────────────────────────────────────────────────
# App config
# ──────────────────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="VentureLink",
    page_icon="🔗",
    layout="wide",
    initial_sidebar_state="collapsed",
)

DB_PATH = "venturelink.db"
_lock = threading.Lock()

ROLES = ["entrepreneur", "investor", "mentor"]
STAGES = ["Idea", "Pre-Seed", "Seed", "Series A", "Series B+", "Growth"]

# ──────────────────────────────────────────────────────────────────────────
# Database layer
# ──────────────────────────────────────────────────────────────────────────


@st.cache_resource
def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    with _lock:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('entrepreneur','investor','mentor','admin')),
                bio TEXT DEFAULT '',
                location TEXT DEFAULT '',
                investment_focus TEXT DEFAULT '',
                investment_min REAL DEFAULT 0,
                investment_max REAL DEFAULT 0,
                expertise TEXT DEFAULT '',
                years_experience INTEGER DEFAULT 0,
                availability TEXT DEFAULT 'Flexible',
                linkedin TEXT DEFAULT '',
                website TEXT DEFAULT '',
                is_active INTEGER DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS startups (
                id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                name TEXT NOT NULL,
                tagline TEXT DEFAULT '',
                description TEXT NOT NULL,
                industry TEXT NOT NULL,
                stage TEXT DEFAULT 'Idea',
                funding_needed REAL DEFAULT 0,
                team_size INTEGER DEFAULT 1,
                website TEXT DEFAULT '',
                location TEXT DEFAULT '',
                tags TEXT DEFAULT '',
                status TEXT DEFAULT 'active',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS requests (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL CHECK(type IN ('investment','mentorship')),
                sender_id TEXT NOT NULL,
                receiver_id TEXT NOT NULL,
                startup_id TEXT,
                message TEXT DEFAULT '',
                amount REAL,
                status TEXT DEFAULT 'pending',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mentor_sessions (
                id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL,
                mentor_id TEXT NOT NULL,
                entrepreneur_id TEXT NOT NULL,
                topic TEXT NOT NULL,
                scheduled_at TEXT NOT NULL,
                duration_minutes INTEGER DEFAULT 30,
                notes TEXT DEFAULT '',
                status TEXT DEFAULT 'scheduled',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL,
                receiver_id TEXT NOT NULL,
                content TEXT NOT NULL,
                is_read INTEGER DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS contact_messages (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                subject TEXT DEFAULT 'General inquiry',
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                reporter_id TEXT NOT NULL,
                target_user_id TEXT,
                reason TEXT NOT NULL,
                status TEXT DEFAULT 'open',
                created_at TEXT NOT NULL
            );
            """
        )
        conn.commit()


# ──────────────────────────────────────────────────────────────────────────
# Security helpers
# ──────────────────────────────────────────────────────────────────────────


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 100_000).hex()
    return f"{salt}${pwd_hash}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, pwd_hash = stored.split("$")
        check = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 100_000).hex()
        return secrets.compare_digest(check, pwd_hash)
    except Exception:
        return False


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return uuid.uuid4().hex


# ──────────────────────────────────────────────────────────────────────────
# Data access — users
# ──────────────────────────────────────────────────────────────────────────


def create_user(name, email, password, role):
    conn = get_conn()
    with _lock:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE email = ?", (email.lower().strip(),))
        if cur.fetchone():
            raise ValueError("An account with this email already exists.")
        uid = new_id()
        cur.execute(
            "INSERT INTO users (id, name, email, password_hash, role, created_at) VALUES (?,?,?,?,?,?)",
            (uid, name.strip(), email.lower().strip(), hash_password(password), role, now_iso()),
        )
        conn.commit()
    return get_user(uid)


def authenticate(email, password):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE email = ?", (email.lower().strip(),))
    row = cur.fetchone()
    if not row:
        return None, "Invalid email or password."
    if not verify_password(password, row["password_hash"]):
        return None, "Invalid email or password."
    if not row["is_active"]:
        return None, "This account has been deactivated. Contact support."
    return dict(row), None


def get_user(user_id):
    if not user_id:
        return None
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    row = cur.fetchone()
    return dict(row) if row else None


def update_user(user_id, **fields):
    if not fields:
        return
    conn = get_conn()
    with _lock:
        cur = conn.cursor()
        set_clause = ", ".join(f"{k} = ?" for k in fields)
        cur.execute(f"UPDATE users SET {set_clause} WHERE id = ?", (*fields.values(), user_id))
        conn.commit()


def set_user_active(user_id, is_active):
    update_user(user_id, is_active=1 if is_active else 0)


def delete_user(user_id):
    conn = get_conn()
    with _lock:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()


def list_users(role=None, active_only=False):
    conn = get_conn()
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE 1=1"
    params = []
    if role:
        query += " AND role = ?"
        params.append(role)
    if active_only:
        query += " AND is_active = 1"
    query += " ORDER BY created_at DESC"
    cur.execute(query, params)
    return [dict(r) for r in cur.fetchall()]


def user_label(user_dict):
    if not user_dict:
        return "Unknown user"
    return f"{user_dict['name']} ({user_dict['role']})"


# ──────────────────────────────────────────────────────────────────────────
# Data access — startups
# ──────────────────────────────────────────────────────────────────────────


def get_my_startup(owner_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM startups WHERE owner_id = ?", (owner_id,))
    row = cur.fetchone()
    return dict(row) if row else None


def get_startup(startup_id):
    if not startup_id:
        return None
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM startups WHERE id = ?", (startup_id,))
    row = cur.fetchone()
    return dict(row) if row else None


def upsert_startup(owner_id, data):
    conn = get_conn()
    existing = get_my_startup(owner_id)
    with _lock:
        cur = conn.cursor()
        if existing:
            set_clause = ", ".join(f"{k} = ?" for k in data)
            cur.execute(f"UPDATE startups SET {set_clause} WHERE id = ?", (*data.values(), existing["id"]))
        else:
            sid = new_id()
            cols = ["id", "owner_id", "created_at"] + list(data.keys())
            vals = [sid, owner_id, now_iso()] + list(data.values())
            placeholders = ", ".join("?" for _ in cols)
            cur.execute(f"INSERT INTO startups ({', '.join(cols)}) VALUES ({placeholders})", vals)
        conn.commit()
    return get_my_startup(owner_id)


def list_startups(search=None, industry=None, stage=None):
    conn = get_conn()
    cur = conn.cursor()
    query = "SELECT * FROM startups WHERE status = 'active'"
    params = []
    if industry:
        query += " AND industry = ?"
        params.append(industry)
    if stage:
        query += " AND stage = ?"
        params.append(stage)
    query += " ORDER BY created_at DESC"
    cur.execute(query, params)
    rows = [dict(r) for r in cur.fetchall()]
    if search:
        s = search.lower()
        rows = [
            r
            for r in rows
            if s in r["name"].lower()
            or s in r["description"].lower()
            or s in r["industry"].lower()
            or s in (r["tags"] or "").lower()
        ]
    return rows


def list_all_startups_admin():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM startups ORDER BY created_at DESC")
    return [dict(r) for r in cur.fetchall()]


# ──────────────────────────────────────────────────────────────────────────
# Data access — requests (investment / mentorship)
# ──────────────────────────────────────────────────────────────────────────


def send_request(req_type, sender_id, receiver_id, startup_id=None, message="", amount=None):
    receiver = get_user(receiver_id)
    if not receiver:
        raise ValueError("Recipient not found.")
    if req_type == "investment" and receiver["role"] != "investor":
        raise ValueError("Investment requests can only be sent to investors.")
    if req_type == "mentorship" and receiver["role"] != "mentor":
        raise ValueError("Mentorship requests can only be sent to mentors.")

    conn = get_conn()
    with _lock:
        conn.execute(
            """INSERT INTO requests (id, type, sender_id, receiver_id, startup_id, message, amount, status, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (new_id(), req_type, sender_id, receiver_id, startup_id, message, amount, "pending", now_iso()),
        )
        conn.commit()


def get_sent_requests(user_id, req_type=None):
    conn = get_conn()
    cur = conn.cursor()
    query = "SELECT * FROM requests WHERE sender_id = ?"
    params = [user_id]
    if req_type:
        query += " AND type = ?"
        params.append(req_type)
    query += " ORDER BY created_at DESC"
    cur.execute(query, params)
    return [dict(r) for r in cur.fetchall()]


def get_received_requests(user_id, req_type=None):
    conn = get_conn()
    cur = conn.cursor()
    query = "SELECT * FROM requests WHERE receiver_id = ?"
    params = [user_id]
    if req_type:
        query += " AND type = ?"
        params.append(req_type)
    query += " ORDER BY created_at DESC"
    cur.execute(query, params)
    return [dict(r) for r in cur.fetchall()]


def get_request(request_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM requests WHERE id = ?", (request_id,))
    row = cur.fetchone()
    return dict(row) if row else None


def update_request_status(request_id, status):
    conn = get_conn()
    with _lock:
        conn.execute("UPDATE requests SET status = ? WHERE id = ?", (status, request_id))
        conn.commit()


# ──────────────────────────────────────────────────────────────────────────
# Data access — mentor sessions
# ──────────────────────────────────────────────────────────────────────────


def create_mentor_session(request_id, mentor_id, entrepreneur_id, topic, scheduled_at, duration_minutes):
    conn = get_conn()
    with _lock:
        conn.execute(
            """INSERT INTO mentor_sessions
               (id, request_id, mentor_id, entrepreneur_id, topic, scheduled_at, duration_minutes, status, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (new_id(), request_id, mentor_id, entrepreneur_id, topic, scheduled_at, duration_minutes, "scheduled", now_iso()),
        )
        conn.commit()


def get_my_sessions(user_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM mentor_sessions WHERE mentor_id = ? OR entrepreneur_id = ? ORDER BY scheduled_at",
        (user_id, user_id),
    )
    return [dict(r) for r in cur.fetchall()]


def update_session_status(session_id, status):
    conn = get_conn()
    with _lock:
        conn.execute("UPDATE mentor_sessions SET status = ? WHERE id = ?", (status, session_id))
        conn.commit()


# ──────────────────────────────────────────────────────────────────────────
# Data access — messages
# ──────────────────────────────────────────────────────────────────────────


def send_message(sender_id, receiver_id, content):
    conn = get_conn()
    with _lock:
        conn.execute(
            "INSERT INTO messages (id, sender_id, receiver_id, content, is_read, created_at) VALUES (?,?,?,?,?,?)",
            (new_id(), sender_id, receiver_id, content, 0, now_iso()),
        )
        conn.commit()


def get_conversation(user_id, other_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """SELECT * FROM messages WHERE (sender_id = ? AND receiver_id = ?)
           OR (sender_id = ? AND receiver_id = ?) ORDER BY created_at""",
        (user_id, other_id, other_id, user_id),
    )
    rows = [dict(r) for r in cur.fetchall()]
    with _lock:
        conn.execute(
            "UPDATE messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND is_read = 0",
            (other_id, user_id),
        )
        conn.commit()
    return rows


def list_threads(user_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM messages WHERE sender_id = ? OR receiver_id = ? ORDER BY created_at DESC",
        (user_id, user_id),
    )
    rows = [dict(r) for r in cur.fetchall()]
    threads = {}
    for m in rows:
        other_id = m["receiver_id"] if m["sender_id"] == user_id else m["sender_id"]
        if other_id not in threads:
            unread = 1 if (m["receiver_id"] == user_id and not m["is_read"]) else 0
            threads[other_id] = {
                "user_id": other_id,
                "last_message": m["content"],
                "last_at": m["created_at"],
                "unread": unread,
            }
    return list(threads.values())


# ──────────────────────────────────────────────────────────────────────────
# Data access — contact form & reports
# ──────────────────────────────────────────────────────────────────────────


def submit_contact(name, email, subject, message):
    conn = get_conn()
    with _lock:
        conn.execute(
            "INSERT INTO contact_messages (id, name, email, subject, message, created_at) VALUES (?,?,?,?,?,?)",
            (new_id(), name, email, subject or "General inquiry", message, now_iso()),
        )
        conn.commit()


def list_contact_messages():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM contact_messages ORDER BY created_at DESC")
    return [dict(r) for r in cur.fetchall()]


def list_reports():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM reports ORDER BY created_at DESC")
    return [dict(r) for r in cur.fetchall()]


def update_report_status(report_id, status):
    conn = get_conn()
    with _lock:
        conn.execute("UPDATE reports SET status = ? WHERE id = ?", (status, report_id))
        conn.commit()


# ──────────────────────────────────────────────────────────────────────────
# Admin stats
# ──────────────────────────────────────────────────────────────────────────


def get_platform_stats():
    conn = get_conn()
    cur = conn.cursor()

    def count(query, params=()):
        cur.execute(query, params)
        return cur.fetchone()[0]

    return {
        "Total users": count("SELECT COUNT(*) FROM users"),
        "Entrepreneurs": count("SELECT COUNT(*) FROM users WHERE role='entrepreneur'"),
        "Investors": count("SELECT COUNT(*) FROM users WHERE role='investor'"),
        "Mentors": count("SELECT COUNT(*) FROM users WHERE role='mentor'"),
        "Startups": count("SELECT COUNT(*) FROM startups"),
        "Pending requests": count("SELECT COUNT(*) FROM requests WHERE status='pending'"),
        "Open reports": count("SELECT COUNT(*) FROM reports WHERE status='open'"),
    }


# ──────────────────────────────────────────────────────────────────────────
# Demo seed data
# ──────────────────────────────────────────────────────────────────────────


def seed_demo_data():
    if list_users():
        return
    admin = create_user("VentureLink Admin", "admin@venturelink.io", "Admin@123", "admin")
    founder = create_user("Amina Farooq", "amina@foundersuite.io", "Password@123", "entrepreneur")
    investor = create_user("Daniel Reyes", "daniel@apexcapital.io", "Password@123", "investor")
    mentor = create_user("Priya Chandran", "priya@growthmentors.io", "Password@123", "mentor")

    update_user(
        investor["id"],
        investment_focus="Logistics, Fintech",
        investment_min=50000,
        investment_max=500000,
        bio="Early-stage investor backing operationally intense businesses.",
    )
    update_user(
        mentor["id"],
        expertise="Go-to-market, Fundraising",
        years_experience=12,
        bio="Ex-operator turned advisor. I help founders get their first 50 customers.",
    )
    update_user(founder["id"], bio="Building the future of logistics in South Asia.")

    upsert_startup(
        founder["id"],
        {
            "name": "RouteWise",
            "tagline": "AI-optimized last-mile delivery for emerging markets",
            "description": "RouteWise helps regional couriers cut delivery costs with route "
            "optimization and real-time tracking.",
            "industry": "Logistics",
            "stage": "Seed",
            "funding_needed": 250000,
            "team_size": 6,
            "location": "Karachi, Pakistan",
            "tags": "logistics, AI, delivery",
            "status": "active",
        },
    )


# ──────────────────────────────────────────────────────────────────────────
# Styling — VentureLink design tokens (emerald / brass / paper / ink)
# ──────────────────────────────────────────────────────────────────────────

LIGHT = {
    "paper": "#F5F7F3",
    "ink": "#0B1F1A",
    "emerald": "#16543F",
    "emerald_dark": "#0F3F2F",
    "emerald_soft": "#EAF2EE",
    "brass": "#C08A34",
    "brass_soft": "#F3E3C4",
    "slate": "#5B6B66",
    "card": "#FFFFFF",
    "border": "#E4E9E6",
    "brick": "#C0503A",
}
DARK = {
    "paper": "#0B1F1A",
    "ink": "#F5F7F3",
    "emerald": "#2C7A5C",
    "emerald_dark": "#16543F",
    "emerald_soft": "rgba(44,122,92,0.18)",
    "brass": "#D6A24E",
    "brass_soft": "rgba(214,162,78,0.18)",
    "slate": "#AAB7B2",
    "card": "#0F2A22",
    "border": "rgba(245,247,243,0.12)",
    "brick": "#E07059",
}


def inject_css():
    t = DARK if st.session_state.theme == "dark" else LIGHT
    st.markdown(
        f"""
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,500;9..144,600&family=Work+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@500&display=swap');

        html, body, [class*="css"] {{
            font-family: 'Work Sans', sans-serif;
        }}
        .stApp {{
            background-color: {t['paper']};
            color: {t['ink']};
        }}
        h1, h2, h3, h4 {{
            font-family: 'Fraunces', serif !important;
            color: {t['ink']};
        }}
        .vl-eyebrow {{
            font-family: 'IBM Plex Mono', monospace;
            font-size: 0.72rem;
            letter-spacing: 0.18em;
            text-transform: uppercase;
            color: {t['brass']};
        }}
        .vl-card {{
            background: {t['card']};
            border: 1px solid {t['border']};
            border-radius: 12px;
            padding: 1.3rem 1.4rem;
            margin-bottom: 1rem;
            box-shadow: 0 8px 24px -14px rgba(11,31,26,0.25);
        }}
        .vl-badge {{
            display: inline-block;
            background: {t['emerald_soft']};
            color: {t['emerald']};
            border-radius: 999px;
            padding: 0.15rem 0.7rem;
            font-size: 0.72rem;
            font-weight: 600;
        }}
        .vl-badge-warn {{
            background: {t['brass_soft']};
            color: {t['brass']};
        }}
        .vl-badge-bad {{
            background: rgba(192,80,58,0.12);
            color: {t['brick']};
        }}
        .vl-muted {{
            color: {t['slate']};
            font-size: 0.85rem;
        }}
        .vl-hero-title {{
            font-family: 'Fraunces', serif;
            font-size: 2.6rem;
            line-height: 1.1;
            font-weight: 600;
            color: {t['ink']};
        }}
        .vl-hero-title em {{
            color: {t['emerald']};
            font-style: italic;
        }}
        .vl-logo {{
            font-family: 'Fraunces', serif;
            font-weight: 600;
            font-size: 1.3rem;
            color: {t['ink']};
        }}
        .vl-logo-mark {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 30px; height: 30px;
            border-radius: 7px;
            background: {t['emerald']};
            color: {t['paper']};
            margin-right: 8px;
        }}
        .vl-divider {{
            border-top: 1px solid {t['border']};
            margin: 2.2rem 0;
        }}
        .stButton > button {{
            border-radius: 8px !important;
            font-weight: 600 !important;
            border: 1px solid {t['emerald']} !important;
        }}
        .stButton > button[kind="primary"] {{
            background-color: {t['emerald']} !important;
            color: {t['paper']} !important;
        }}
        .stButton > button[kind="secondary"] {{
            background-color: transparent !important;
            color: {t['ink']} !important;
        }}
        [data-testid="stMetricValue"] {{
            font-family: 'Fraunces', serif;
            color: {t['emerald']};
        }}
        section[data-testid="stSidebar"] {{
            background-color: {t['card']};
            border-right: 1px solid {t['border']};
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


# ──────────────────────────────────────────────────────────────────────────
# Session state bootstrap
# ──────────────────────────────────────────────────────────────────────────


def init_session_state():
    defaults = {
        "theme": "light",
        "user_id": None,
        "view": "landing",  # landing | login | register
        "dashboard_page": "dashboard",  # dashboard | messages | profile
        "chat_partner_id": None,
        "notice": None,
        "notice_kind": "success",
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def current_user():
    return get_user(st.session_state.user_id) if st.session_state.user_id else None


def flash(message, kind="success"):
    st.session_state.notice = message
    st.session_state.notice_kind = kind


def render_flash():
    if st.session_state.notice:
        if st.session_state.notice_kind == "success":
            st.success(st.session_state.notice)
        else:
            st.error(st.session_state.notice)
        st.session_state.notice = None


def go_to(view=None, dashboard_page=None):
    if view:
        st.session_state.view = view
    if dashboard_page:
        st.session_state.dashboard_page = dashboard_page
    st.rerun()


def logout():
    st.session_state.user_id = None
    st.session_state.view = "landing"
    st.session_state.dashboard_page = "dashboard"
    st.session_state.chat_partner_id = None
    st.rerun()


def dashboard_home_for(role):
    return {"entrepreneur": "dashboard", "investor": "dashboard", "mentor": "dashboard", "admin": "dashboard"}.get(
        role, "dashboard"
    )


# ──────────────────────────────────────────────────────────────────────────
# Small reusable render helpers
# ──────────────────────────────────────────────────────────────────────────


def status_badge(status):
    css = {
        "pending": "vl-badge vl-badge-warn",
        "accepted": "vl-badge",
        "active": "vl-badge",
        "scheduled": "vl-badge",
        "completed": "vl-badge",
        "declined": "vl-badge vl-badge-bad",
        "cancelled": "vl-badge vl-badge-bad",
        "withdrawn": "vl-badge vl-badge-bad",
    }.get(status, "vl-badge")
    return f'<span class="{css}">{status}</span>'


def render_startup_card(startup, owner, action_label=None, on_action=None, key_prefix=""):
    with st.container():
        st.markdown(
            f"""
            <div class="vl-card">
                <div style="display:flex;justify-content:space-between;align-items:flex-start;">
                    <div>
                        <h4 style="margin:0;">{startup['name']}</h4>
                        <div class="vl-muted">{startup.get('tagline','')}</div>
                    </div>
                    {status_badge(startup.get('stage','Idea'))}
                </div>
                <p style="margin:0.6rem 0; font-size:0.9rem;">{startup['description'][:220]}{'…' if len(startup['description'])>220 else ''}</p>
                <div class="vl-muted">📍 {startup.get('location') or 'Not specified'} &nbsp;·&nbsp; 👥 {startup.get('team_size',1)} team &nbsp;·&nbsp;
                <span style="font-family:'IBM Plex Mono',monospace;">${startup.get('funding_needed',0):,.0f} needed</span></div>
                {f"<div class='vl-muted' style='margin-top:0.4rem;'>Founded by {owner['name']}</div>" if owner else ""}
            </div>
            """,
            unsafe_allow_html=True,
        )
        if action_label and on_action:
            if st.button(action_label, key=f"{key_prefix}_{startup['id']}", use_container_width=True):
                on_action(startup)


def render_request_card(req, perspective, extra_render=None):
    other = get_user(req["receiver_id"] if perspective == "sent" else req["sender_id"])
    startup = get_startup(req["startup_id"]) if req.get("startup_id") else None
    kind = "Investment request" if req["type"] == "investment" else "Mentorship request"
    st.markdown(
        f"""
        <div class="vl-card">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;">
                <div>
                    <div class="vl-muted" style="text-transform:uppercase;font-size:0.72rem;">{kind}</div>
                    <h4 style="margin:0.15rem 0 0 0;">{other['name'] if other else 'Unknown user'}</h4>
                    {f"<div class='vl-muted'>Re: {startup['name']}</div>" if startup else ""}
                </div>
                {status_badge(req['status'])}
            </div>
            {f"<p style='margin:0.6rem 0;font-size:0.9rem;'>{req['message']}</p>" if req.get('message') else ""}
            {f"<div style='font-family:\"IBM Plex Mono\",monospace;color:#16543F;'>${req['amount']:,.0f}</div>" if req.get('amount') else ""}
        </div>
        """,
        unsafe_allow_html=True,
    )
    if extra_render:
        extra_render(req)


def top_bar(logged_out_actions=True):
    cols = st.columns([5, 1, 1] if logged_out_actions else [6])
    with cols[0]:
        st.markdown(
            '<div class="vl-logo"><span class="vl-logo-mark">🔗</span>VentureLink</div>',
            unsafe_allow_html=True,
        )
    if logged_out_actions:
        with cols[1]:
            if st.button("Log in", use_container_width=True, key="topbar_login"):
                go_to(view="login")
        with cols[2]:
            if st.button("Sign up", type="primary", use_container_width=True, key="topbar_signup"):
                go_to(view="register")


# ──────────────────────────────────────────────────────────────────────────
# Public pages — landing, login, register
# ──────────────────────────────────────────────────────────────────────────


def landing_page():
    top_bar()
    st.write("")

    # Hero
    hero_l, hero_r = st.columns([3, 2])
    with hero_l:
        st.markdown('<div class="vl-eyebrow">The room where deals begin</div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="vl-hero-title">Where founders, capital, and counsel '
            "<em>find each other.</em></div>",
            unsafe_allow_html=True,
        )
        st.write("")
        st.write(
            "VentureLink puts entrepreneurs, investors, and mentors in one place — so raising a "
            "round, finding a guide, or backing the next big idea takes days, not months."
        )
        b1, b2, _ = st.columns([1, 1, 2])
        with b1:
            if st.button("Create your account →", type="primary", use_container_width=True, key="hero_register"):
                go_to(view="register")
        with b2:
            if st.button("Log in", use_container_width=True, key="hero_login"):
                go_to(view="login")
        st.write("")
        m1, m2, m3 = st.columns(3)
        m1.metric("Startups", "2,400+")
        m2.metric("Investors", "850+")
        m3.metric("Mentors", "1,100+")
    with hero_r:
        st.markdown(
            """
            <div class="vl-card" style="text-align:center; padding:2rem;">
                <div style="font-size:2.4rem;">🚀 🤝 🧭</div>
                <p class="vl-muted" style="margin-top:0.8rem;">
                Entrepreneur · Investor · Mentor — three roles, one deal room.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown('<div class="vl-divider"></div>', unsafe_allow_html=True)

    # Features
    st.markdown('<div class="vl-eyebrow">What you get</div>', unsafe_allow_html=True)
    st.markdown("### Everything a raise or a mentorship actually needs")
    f1, f2, f3, f4 = st.columns(4)
    features = [
        ("🚀", "Startup profiles that sell the vision", "Lay out your traction, stage, and ask in a profile built for how investors evaluate deals."),
        ("🤝", "Requests, not cold emails", "Send a structured investment or mentorship request and track its status."),
        ("🎯", "Matched by focus, not luck", "Filter investors by sector and mentors by expertise, so every intro is relevant."),
        ("💬", "One thread per relationship", "Keep every conversation with a founder, backer, or mentor in a single place."),
    ]
    for col, (icon, title, desc) in zip([f1, f2, f3, f4], features):
        with col:
            st.markdown(
                f"""<div class="vl-card" style="min-height:190px;">
                <div style="font-size:1.5rem;">{icon}</div>
                <h4 style="margin:0.5rem 0 0.3rem 0; font-size:1.05rem;">{title}</h4>
                <p class="vl-muted">{desc}</p>
                </div>""",
                unsafe_allow_html=True,
            )

    st.markdown('<div class="vl-divider"></div>', unsafe_allow_html=True)

    # How it works
    st.markdown('<div class="vl-eyebrow">How it works</div>', unsafe_allow_html=True)
    st.markdown("### Three roles. One path each.")
    paths = {
        "Entrepreneur": [
            "Build a startup profile with your stage, traction, and funding ask",
            "Browse investors and mentors matched to your industry",
            "Send requests and track responses from one dashboard",
        ],
        "Investor": [
            "Set your sectors of interest and check size",
            "Browse active startups and open their full profile",
            "Send an investment interest and message the founder directly",
        ],
        "Mentor": [
            "List your areas of expertise and availability",
            "Review and accept mentorship requests from founders",
            "Schedule sessions and keep notes on each relationship",
        ],
    }
    c1, c2, c3 = st.columns(3)
    for col, (role, steps) in zip([c1, c2, c3], paths.items()):
        with col:
            st.markdown(f"#### :green[{role}]")
            for i, step in enumerate(steps, start=1):
                st.markdown(f"**{i:02d}** &nbsp; {step}")

    st.markdown('<div class="vl-divider"></div>', unsafe_allow_html=True)

    # Testimonials
    st.markdown('<div class="vl-eyebrow">From the community</div>', unsafe_allow_html=True)
    st.markdown("### People building on VentureLink")
    t1, t2, t3 = st.columns(3)
    testimonials = [
        ("We closed our seed round faster than expected because the investors we met already understood our sector before the first call.", "Layla Ahmed", "Founder, Kiraya Health"),
        ("The filtering saved me from another quarter of sifting through decks that were never in my range or focus to begin with.", "Marcus Webb", "Partner, Northbridge Ventures"),
        ("I mentor four founders through VentureLink right now, and the session tracking means nothing falls through the cracks.", "Sofia Nakamura", "Operating Partner & Mentor"),
    ]
    for col, (quote, name, role) in zip([t1, t2, t3], testimonials):
        with col:
            st.markdown(
                f"""<div class="vl-card" style="min-height:220px;">
                <p style="font-family:'Fraunces',serif; font-size:1.05rem;">“{quote}”</p>
                <div style="margin-top:0.8rem;"><b>{name}</b><br><span class="vl-muted">{role}</span></div>
                </div>""",
                unsafe_allow_html=True,
            )

    st.markdown('<div class="vl-divider"></div>', unsafe_allow_html=True)

    # Pricing
    st.markdown('<div class="vl-eyebrow">Pricing</div>', unsafe_allow_html=True)
    st.markdown("### Simple plans for every role")
    p1, p2, p3 = st.columns(3)
    plans = [
        ("Starter", "Free", "For founders getting started",
         ["1 startup profile", "Browse investors & mentors", "5 requests / month", "Direct messaging"]),
        ("Growth", "$49/mo", "For active fundraising",
         ["Unlimited requests", "Priority placement in search", "Session scheduling", "Progress tracking"]),
        ("Firm", "$199/mo", "For firms & mentor networks",
         ["Multiple team seats", "Deal flow analytics", "Custom sector alerts", "Dedicated support"]),
    ]
    for col, (name, price, tag, feats) in zip([p1, p2, p3], plans):
        with col:
            feats_html = "".join(f"<li>✓ {f}</li>" for f in feats)
            st.markdown(
                f"""<div class="vl-card">
                <h4 style="margin:0;">{name}</h4>
                <div class="vl-muted">{tag}</div>
                <div style="font-family:'Fraunces',serif; font-size:2rem; margin:0.6rem 0;">{price}</div>
                <ul style="padding-left:1.1rem; font-size:0.88rem;">{feats_html}</ul>
                </div>""",
                unsafe_allow_html=True,
            )
            if st.button(f"Choose {name}", key=f"plan_{name}", use_container_width=True):
                go_to(view="register")

    st.markdown('<div class="vl-divider"></div>', unsafe_allow_html=True)

    # Contact form
    st.markdown('<div class="vl-eyebrow">Get in touch</div>', unsafe_allow_html=True)
    st.markdown("### Questions before you sign up?")
    with st.form("contact_form", clear_on_submit=True):
        cc1, cc2 = st.columns(2)
        name = cc1.text_input("Name")
        email = cc2.text_input("Email")
        subject = st.text_input("Subject", placeholder="General inquiry")
        message = st.text_area("Message", height=120)
        submitted = st.form_submit_button("Send message", type="primary")
        if submitted:
            if not name or not email or not message:
                st.error("Name, email, and message are required.")
            else:
                submit_contact(name, email, subject, message)
                st.success("Thanks for reaching out — we'll get back to you soon.")

    st.markdown('<div class="vl-divider"></div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="vl-muted" style="text-align:center;">© 2026 VentureLink · Built for founders, by founders.</div>',
        unsafe_allow_html=True,
    )


def login_page():
    top_bar(logged_out_actions=False)
    st.write("")
    _, mid, _ = st.columns([1, 1.3, 1])
    with mid:
        st.markdown('<div class="vl-card">', unsafe_allow_html=True)
        st.markdown("#### Welcome back")
        st.caption("Log in to your VentureLink account.")
        with st.form("login_form"):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Log in", type="primary", use_container_width=True)
            if submitted:
                user, err = authenticate(email, password)
                if err:
                    st.error(err)
                else:
                    st.session_state.user_id = user["id"]
                    st.session_state.view = "dashboard"
                    st.session_state.dashboard_page = "dashboard"
                    flash(f"Welcome back, {user['name']}.")
                    st.rerun()
        st.markdown("</div>", unsafe_allow_html=True)
        st.caption("New to VentureLink?")
        if st.button("Create an account", use_container_width=True):
            go_to(view="register")
        if st.button("← Back to home", use_container_width=True):
            go_to(view="landing")
        st.caption("Demo: admin@venturelink.io / Admin@123 · amina@foundersuite.io / Password@123")


def register_page():
    top_bar(logged_out_actions=False)
    st.write("")
    _, mid, _ = st.columns([1, 1.3, 1])
    with mid:
        st.markdown('<div class="vl-card">', unsafe_allow_html=True)
        st.markdown("#### Create your account")
        st.caption("Pick the role that fits you best.")
        with st.form("register_form"):
            role = st.radio(
                "I am a…",
                options=ROLES,
                format_func=lambda r: {
                    "entrepreneur": "Entrepreneur — I want to raise capital and find mentors",
                    "investor": "Investor — I want to discover and back startups",
                    "mentor": "Mentor — I want to guide founders in my area of expertise",
                }[r],
            )
            name = st.text_input("Full name")
            email = st.text_input("Email")
            password = st.text_input("Password", type="password", help="At least 6 characters")
            submitted = st.form_submit_button("Create account", type="primary", use_container_width=True)
            if submitted:
                if not name or not email or len(password) < 6:
                    st.error("Please fill in all fields; password must be at least 6 characters.")
                else:
                    try:
                        user = create_user(name, email, password, role)
                        st.session_state.user_id = user["id"]
                        st.session_state.view = "dashboard"
                        flash(f"Welcome to VentureLink, {user['name']}.")
                        st.rerun()
                    except ValueError as e:
                        st.error(str(e))
        st.markdown("</div>", unsafe_allow_html=True)
        st.caption("Already have an account?")
        if st.button("Log in instead", use_container_width=True):
            go_to(view="login")
        if st.button("← Back to home", use_container_width=True, key="register_back_home"):
            go_to(view="landing")


# ──────────────────────────────────────────────────────────────────────────
# Authenticated shell — sidebar
# ──────────────────────────────────────────────────────────────────────────


def render_sidebar(user):
    with st.sidebar:
        st.markdown(
            '<div class="vl-logo"><span class="vl-logo-mark">🔗</span>VentureLink</div>',
            unsafe_allow_html=True,
        )
        st.write("")
        st.markdown(f"**{user['name']}**")
        st.caption(user["role"].capitalize())
        st.markdown('<div class="vl-divider" style="margin:0.8rem 0;"></div>', unsafe_allow_html=True)

        if st.button("🏠 Dashboard", use_container_width=True):
            go_to(dashboard_page="dashboard")
        if st.button("💬 Messages", use_container_width=True):
            go_to(dashboard_page="messages")
        if st.button("👤 Profile", use_container_width=True):
            go_to(dashboard_page="profile")

        st.markdown('<div class="vl-divider" style="margin:0.8rem 0;"></div>', unsafe_allow_html=True)
        c1, c2 = st.columns(2)
        with c1:
            if st.button("🌓 Theme", use_container_width=True):
                st.session_state.theme = "dark" if st.session_state.theme == "light" else "light"
                st.rerun()
        with c2:
            if st.button("Log out", use_container_width=True):
                logout()


# ──────────────────────────────────────────────────────────────────────────
# Entrepreneur dashboard
# ──────────────────────────────────────────────────────────────────────────


def entrepreneur_dashboard(user):
    st.title("Entrepreneur dashboard")
    st.caption("Manage your startup and connect with investors and mentors.")
    render_flash()

    tabs = st.tabs(["My Startup", "Investors", "Mentors", "My Requests"])
    startup = get_my_startup(user["id"])

    with tabs[0]:
        with st.form("startup_form"):
            c1, c2 = st.columns(2)
            name = c1.text_input("Startup name", value=startup["name"] if startup else "")
            industry = c2.text_input("Industry", value=startup["industry"] if startup else "")
            tagline = st.text_input("Tagline", value=startup["tagline"] if startup else "", max_chars=150)
            description = st.text_area(
                "Description", value=startup["description"] if startup else "", height=130
            )
            c3, c4, c5 = st.columns(3)
            stage = c3.selectbox(
                "Stage", STAGES, index=STAGES.index(startup["stage"]) if startup else 0
            )
            funding_needed = c4.number_input(
                "Funding needed ($)", min_value=0.0, step=1000.0,
                value=float(startup["funding_needed"]) if startup else 0.0,
            )
            team_size = c5.number_input(
                "Team size", min_value=1, step=1, value=int(startup["team_size"]) if startup else 1
            )
            c6, c7 = st.columns(2)
            location = c6.text_input("Location", value=startup["location"] if startup else "")
            website = c7.text_input("Website", value=startup["website"] if startup else "")
            tags = st.text_input(
                "Tags (comma-separated)", value=startup["tags"] if startup else ""
            )
            submitted = st.form_submit_button(
                "Update startup" if startup else "Create startup profile", type="primary"
            )
            if submitted:
                if not name or not industry or not description:
                    st.error("Name, industry, and description are required.")
                else:
                    upsert_startup(
                        user["id"],
                        {
                            "name": name,
                            "industry": industry,
                            "tagline": tagline,
                            "description": description,
                            "stage": stage,
                            "funding_needed": funding_needed,
                            "team_size": team_size,
                            "location": location,
                            "website": website,
                            "tags": tags,
                            "status": "active",
                        },
                    )
                    flash("Startup profile saved.")
                    st.rerun()

    with tabs[1]:
        investors = list_users(role="investor", active_only=True)
        if not investors:
            st.info("No investors have joined yet.")
        cols = st.columns(3)
        for i, inv in enumerate(investors):
            with cols[i % 3]:
                focus = [f.strip() for f in (inv["investment_focus"] or "").split(",") if f.strip()]
                focus_html = "".join(f'<span class="vl-badge" style="margin-right:4px;">{f}</span>' for f in focus)
                st.markdown(
                    f"""<div class="vl-card">
                    <h4 style="margin:0;">{inv['name']}</h4>
                    <p class="vl-muted">{inv.get('bio') or 'No bio yet.'}</p>
                    <div style="margin:0.4rem 0;">{focus_html}</div>
                    </div>""",
                    unsafe_allow_html=True,
                )
                disabled = startup is None
                if st.button(
                    "Send investment request" if startup else "Create a startup first",
                    key=f"inv_req_{inv['id']}",
                    disabled=disabled,
                    use_container_width=True,
                ):
                    try:
                        send_request(
                            "investment",
                            user["id"],
                            inv["id"],
                            startup_id=startup["id"],
                            message=f"Hi, I'd love for you to consider {startup['name']} for investment.",
                            amount=startup["funding_needed"],
                        )
                        flash("Investment request sent.")
                    except ValueError as e:
                        flash(str(e), "error")
                    st.rerun()

    with tabs[2]:
        mentors = list_users(role="mentor", active_only=True)
        if not mentors:
            st.info("No mentors have joined yet.")
        cols = st.columns(3)
        for i, m in enumerate(mentors):
            with cols[i % 3]:
                expertise = [e.strip() for e in (m["expertise"] or "").split(",") if e.strip()]
                expertise_html = "".join(f'<span class="vl-badge" style="margin-right:4px;">{e}</span>' for e in expertise)
                st.markdown(
                    f"""<div class="vl-card">
                    <h4 style="margin:0;">{m['name']}</h4>
                    <p class="vl-muted">{m.get('bio') or 'No bio yet.'}</p>
                    <div style="margin:0.4rem 0;">{expertise_html}</div>
                    </div>""",
                    unsafe_allow_html=True,
                )
                if st.button("Request mentorship", key=f"ment_req_{m['id']}", use_container_width=True):
                    send_request(
                        "mentorship",
                        user["id"],
                        m["id"],
                        startup_id=startup["id"] if startup else None,
                        message=f"Hi, I'd love your mentorship as I grow "
                        f"{startup['name'] if startup else 'my startup'}.",
                    )
                    flash("Mentorship request sent.")
                    st.rerun()

    with tabs[3]:
        reqs = get_sent_requests(user["id"])
        if not reqs:
            st.info("You haven't sent any requests yet.")
        cols = st.columns(2)
        for i, r in enumerate(reqs):
            with cols[i % 2]:
                render_request_card(r, "sent")


# ──────────────────────────────────────────────────────────────────────────
# Investor dashboard
# ──────────────────────────────────────────────────────────────────────────


@st.dialog("Startup details")
def startup_detail_dialog(startup_id, investor_id):
    startup = get_startup(startup_id)
    if not startup:
        st.error("This startup is no longer available.")
        return
    owner = get_user(startup["owner_id"])
    st.markdown(f"#### {startup['name']}")
    st.caption(startup.get("tagline", ""))
    st.write(startup["description"])
    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(f"**Industry**<br>{startup['industry']}", unsafe_allow_html=True)
    c2.markdown(f"**Stage**<br>{startup['stage']}", unsafe_allow_html=True)
    c3.markdown(f"**Team**<br>{startup['team_size']}", unsafe_allow_html=True)
    c4.markdown(f"**Founder**<br>{owner['name'] if owner else '—'}", unsafe_allow_html=True)
    st.divider()
    with st.form("investor_interest_form"):
        amount = st.number_input(
            "Amount ($)", min_value=0.0, step=1000.0, value=float(startup["funding_needed"] or 0)
        )
        message = st.text_area(
            "Message", value=f"Hi, I'm interested in learning more about {startup['name']}."
        )
        submitted = st.form_submit_button("Send interest", type="primary", use_container_width=True)
        if submitted:
            try:
                send_request(
                    "investment", investor_id, startup["owner_id"], startup_id=startup["id"],
                    message=message, amount=amount,
                )
                flash("Investment interest sent.")
                st.session_state.show_startup_dialog = None
                st.rerun()
            except ValueError as e:
                st.error(str(e))


def investor_dashboard(user):
    st.title("Investor dashboard")
    st.caption("Browse startups and send investment interest.")
    render_flash()

    if st.session_state.get("show_startup_dialog"):
        startup_detail_dialog(st.session_state.show_startup_dialog, user["id"])

    tabs = st.tabs(["Browse Startups", "My Interests"])

    with tabs[0]:
        search = st.text_input("Search by industry, name, or tag", key="investor_search")
        startups = list_startups(search=search or None)
        if not startups:
            st.info("No startups match your search yet.")
        cols = st.columns(3)
        for i, s in enumerate(startups):
            with cols[i % 3]:
                owner = get_user(s["owner_id"])
                def _open(startup, sid=s["id"]):
                    st.session_state.show_startup_dialog = sid
                render_startup_card(s, owner, action_label="View & send interest", on_action=_open, key_prefix="browse")

    with tabs[1]:
        reqs = get_sent_requests(user["id"], req_type="investment")
        if not reqs:
            st.info("You haven't sent any investment interest yet.")
        cols = st.columns(2)
        for i, r in enumerate(reqs):
            with cols[i % 2]:
                render_request_card(r, "sent")


# ──────────────────────────────────────────────────────────────────────────
# Mentor dashboard
# ──────────────────────────────────────────────────────────────────────────


@st.dialog("Schedule a session")
def schedule_session_dialog(request_id):
    req = get_request(request_id)
    if not req:
        st.error("This request is no longer available.")
        return
    founder = get_user(req["sender_id"])
    st.markdown(f"#### With {founder['name'] if founder else 'the founder'}")
    with st.form("schedule_form"):
        topic = st.text_input("Topic")
        d = st.date_input("Date", value=date.today())
        t = st.time_input("Time", value=dtime(hour=10, minute=0))
        duration = st.number_input("Duration (minutes)", min_value=15, step=15, value=30)
        submitted = st.form_submit_button("Schedule", type="primary", use_container_width=True)
        if submitted:
            if not topic:
                st.error("Please add a topic for the session.")
            else:
                scheduled_at = datetime.combine(d, t).isoformat()
                create_mentor_session(req["id"], req["receiver_id"], req["sender_id"], topic, scheduled_at, duration)
                flash("Session scheduled.")
                st.session_state.show_schedule_dialog = None
                st.rerun()


def mentor_dashboard(user):
    st.title("Mentor dashboard")
    st.caption("Review requests and manage your mentorship sessions.")
    render_flash()

    if st.session_state.get("show_schedule_dialog"):
        schedule_session_dialog(st.session_state.show_schedule_dialog)

    tabs = st.tabs(["Requests", "My Sessions", "My Expertise"])

    with tabs[0]:
        reqs = get_received_requests(user["id"], req_type="mentorship")
        if not reqs:
            st.info("No mentorship requests yet.")
        cols = st.columns(2)
        for i, r in enumerate(reqs):
            with cols[i % 2]:
                def extra(req):
                    if req["status"] == "pending":
                        b1, b2 = st.columns(2)
                        if b1.button("Accept", key=f"acc_{req['id']}", type="primary", use_container_width=True):
                            update_request_status(req["id"], "accepted")
                            st.rerun()
                        if b2.button("Decline", key=f"dec_{req['id']}", use_container_width=True):
                            update_request_status(req["id"], "declined")
                            st.rerun()
                    elif req["status"] == "accepted":
                        if st.button("Schedule session", key=f"sched_{req['id']}", type="primary", use_container_width=True):
                            st.session_state.show_schedule_dialog = req["id"]
                            st.rerun()
                render_request_card(r, "received", extra_render=extra)

    with tabs[1]:
        sessions = get_my_sessions(user["id"])
        if not sessions:
            st.info("No sessions scheduled yet.")
        cols = st.columns(2)
        for i, s in enumerate(sessions):
            with cols[i % 2]:
                founder = get_user(s["entrepreneur_id"])
                st.markdown(
                    f"""<div class="vl-card">
                    <div style="display:flex;justify-content:space-between;">
                        <div><h4 style="margin:0;">{s['topic']}</h4>
                        <div class="vl-muted">with {founder['name'] if founder else '—'}</div></div>
                        {status_badge(s['status'])}
                    </div>
                    <div class="vl-muted" style="margin-top:0.4rem; font-family:'IBM Plex Mono',monospace;">
                        {datetime.fromisoformat(s['scheduled_at']).strftime('%b %d, %Y · %I:%M %p')} · {s['duration_minutes']} min
                    </div>
                    </div>""",
                    unsafe_allow_html=True,
                )
                if s["status"] == "scheduled":
                    b1, b2 = st.columns(2)
                    if b1.button("Mark complete", key=f"comp_{s['id']}", use_container_width=True):
                        update_session_status(s["id"], "completed")
                        st.rerun()
                    if b2.button("Cancel", key=f"cancel_{s['id']}", use_container_width=True):
                        update_session_status(s["id"], "cancelled")
                        st.rerun()

    with tabs[2]:
        with st.form("expertise_form"):
            expertise = st.text_input("Areas of expertise (comma-separated)", value=user.get("expertise", ""))
            availability = st.text_input("Availability", value=user.get("availability", "Flexible"))
            years = st.number_input("Years of experience", min_value=0, step=1, value=int(user.get("years_experience", 0)))
            submitted = st.form_submit_button("Save", type="primary")
            if submitted:
                update_user(user["id"], expertise=expertise, availability=availability, years_experience=years)
                flash("Profile updated.")
                st.rerun()


# ──────────────────────────────────────────────────────────────────────────
# Messages page (shared across all roles)
# ──────────────────────────────────────────────────────────────────────────


def messages_page(user):
    st.title("Messages")
    st.caption("Conversations with founders, investors, and mentors.")
    render_flash()

    threads = list_threads(user["id"])
    thread_ids = {t["user_id"] for t in threads}
    all_others = [u for u in list_users() if u["id"] != user["id"]]

    left, right = st.columns([1, 2.2])
    with left:
        st.markdown("**Conversations**")
        for t in sorted(threads, key=lambda x: x["last_at"], reverse=True):
            other = get_user(t["user_id"])
            if not other:
                continue
            label = f"{'🟢 ' if t['unread'] else ''}{other['name']}"
            if st.button(label, key=f"thread_{t['user_id']}", use_container_width=True):
                st.session_state.chat_partner_id = t["user_id"]
                st.rerun()

        st.markdown("**Start a new conversation**")
        options = {u["id"]: f"{u['name']} ({u['role']})" for u in all_others if u["id"] not in thread_ids}
        if options:
            chosen = st.selectbox(
                "Choose a person", options=list(options.keys()), format_func=lambda k: options[k],
                key="new_convo_select", index=None, placeholder="Select someone…",
            )
            if chosen and st.button("Start conversation", use_container_width=True):
                st.session_state.chat_partner_id = chosen
                st.rerun()
        else:
            st.caption("No other users to message yet.")

    with right:
        partner_id = st.session_state.chat_partner_id
        if not partner_id:
            st.info("Select a conversation on the left to start messaging.")
            return
        partner = get_user(partner_id)
        if not partner:
            st.warning("This user is no longer available.")
            return

        st.markdown(f"**{partner['name']}** · {partner['role'].capitalize()}")
        history = get_conversation(user["id"], partner_id)
        with st.container(height=420):
            for m in history:
                role = "user" if m["sender_id"] == user["id"] else "assistant"
                avatar = "🧑" if role == "user" else "🤝"
                with st.chat_message(role, avatar=avatar):
                    st.write(m["content"])
                    st.caption(datetime.fromisoformat(m["created_at"]).strftime("%b %d, %I:%M %p"))
            if not history:
                st.caption("No messages yet — say hello!")

        prompt = st.chat_input("Type a message…")
        if prompt:
            send_message(user["id"], partner_id, prompt)
            st.rerun()


# ──────────────────────────────────────────────────────────────────────────
# Profile page (shared across all roles)
# ──────────────────────────────────────────────────────────────────────────


def profile_page(user):
    st.title("Your profile")
    st.caption("Keep your information current so the right people can find you.")
    render_flash()

    with st.form("profile_form"):
        c1, c2 = st.columns(2)
        name = c1.text_input("Name", value=user["name"])
        location = c2.text_input("Location", value=user.get("location", ""))
        bio = st.text_area("Bio", value=user.get("bio", ""), height=100)
        c3, c4 = st.columns(2)
        linkedin = c3.text_input("LinkedIn", value=user.get("linkedin", ""))
        website = c4.text_input("Website", value=user.get("website", ""))

        extra = {}
        if user["role"] == "investor":
            extra["investment_focus"] = st.text_input(
                "Investment focus (comma-separated)", value=user.get("investment_focus", "")
            )
            c5, c6 = st.columns(2)
            extra["investment_min"] = c5.number_input(
                "Min check size ($)", min_value=0.0, step=1000.0, value=float(user.get("investment_min") or 0)
            )
            extra["investment_max"] = c6.number_input(
                "Max check size ($)", min_value=0.0, step=1000.0, value=float(user.get("investment_max") or 0)
            )
        elif user["role"] == "mentor":
            extra["expertise"] = st.text_input("Expertise (comma-separated)", value=user.get("expertise", ""))
            extra["years_experience"] = st.number_input(
                "Years of experience", min_value=0, step=1, value=int(user.get("years_experience") or 0)
            )

        submitted = st.form_submit_button("Save changes", type="primary")
        if submitted:
            update_user(
                user["id"], name=name, location=location, bio=bio, linkedin=linkedin, website=website, **extra
            )
            flash("Profile updated.")
            st.rerun()


# ──────────────────────────────────────────────────────────────────────────
# Admin panel
# ──────────────────────────────────────────────────────────────────────────


def admin_dashboard(user):
    st.title("Admin panel")
    st.caption("Manage users, startups, and platform reports.")
    render_flash()

    tabs = st.tabs(["Overview", "Users", "Startups", "Reports", "Contact Messages"])

    with tabs[0]:
        stats = get_platform_stats()
        cols = st.columns(4)
        for i, (label, value) in enumerate(stats.items()):
            with cols[i % 4]:
                st.metric(label, value)

    with tabs[1]:
        users = list_users()
        for u in users:
            c1, c2, c3, c4, c5 = st.columns([2, 2.5, 1.2, 1, 1.6])
            c1.write(u["name"])
            c2.write(u["email"])
            c3.write(u["role"])
            c4.markdown(status_badge("active" if u["is_active"] else "declined"), unsafe_allow_html=True)
            with c5:
                b1, b2 = st.columns(2)
                if b1.button("Toggle", key=f"toggle_{u['id']}"):
                    set_user_active(u["id"], not u["is_active"])
                    st.rerun()
                if u["role"] != "admin" and b2.button("Delete", key=f"del_{u['id']}"):
                    delete_user(u["id"])
                    st.rerun()
        st.divider()

    with tabs[2]:
        startups = list_all_startups_admin()
        if not startups:
            st.info("No startups yet.")
        cols = st.columns(3)
        for i, s in enumerate(startups):
            with cols[i % 3]:
                owner = get_user(s["owner_id"])
                st.markdown(
                    f"""<div class="vl-card">
                    <h4 style="margin:0;">{s['name']}</h4>
                    <div class="vl-muted">{owner['name'] if owner else '—'} · {owner['email'] if owner else ''}</div>
                    <div class="vl-muted" style="margin-top:0.3rem;">{s['industry']} · {s['stage']}</div>
                    <div style="margin-top:0.5rem;">{status_badge(s['status'])}</div>
                    </div>""",
                    unsafe_allow_html=True,
                )

    with tabs[3]:
        reports = list_reports()
        if not reports:
            st.info("No reports filed.")
        cols = st.columns(2)
        for i, r in enumerate(reports):
            with cols[i % 2]:
                reporter = get_user(r["reporter_id"])
                st.markdown(
                    f"""<div class="vl-card">
                    <div style="display:flex;justify-content:space-between;">
                        <p style="margin:0;">{r['reason']}</p>{status_badge(r['status'])}
                    </div>
                    <div class="vl-muted" style="margin-top:0.4rem;">Reported by {reporter['name'] if reporter else '—'}</div>
                    </div>""",
                    unsafe_allow_html=True,
                )
                b1, b2, b3 = st.columns(3)
                if b1.button("Reviewing", key=f"rev_{r['id']}", use_container_width=True):
                    update_report_status(r["id"], "reviewing")
                    st.rerun()
                if b2.button("Resolve", key=f"res_{r['id']}", use_container_width=True):
                    update_report_status(r["id"], "resolved")
                    st.rerun()
                if b3.button("Dismiss", key=f"dis_{r['id']}", use_container_width=True):
                    update_report_status(r["id"], "dismissed")
                    st.rerun()

    with tabs[4]:
        entries = list_contact_messages()
        if not entries:
            st.info("No messages submitted yet.")
        cols = st.columns(2)
        for i, c in enumerate(entries):
            with cols[i % 2]:
                st.markdown(
                    f"""<div class="vl-card">
                    <b>{c['subject']}</b>
                    <div class="vl-muted">{c['name']} · {c['email']}</div>
                    <p style="margin-top:0.4rem;">{c['message']}</p>
                    </div>""",
                    unsafe_allow_html=True,
                )


# ──────────────────────────────────────────────────────────────────────────
# Router
# ──────────────────────────────────────────────────────────────────────────

ROLE_DASHBOARDS = {
    "entrepreneur": entrepreneur_dashboard,
    "investor": investor_dashboard,
    "mentor": mentor_dashboard,
    "admin": admin_dashboard,
}


def main():
    init_db()
    seed_demo_data()
    init_session_state()
    inject_css()

    user = current_user()

    if not user:
        if st.session_state.view == "login":
            login_page()
        elif st.session_state.view == "register":
            register_page()
        else:
            landing_page()
        return

    render_sidebar(user)
    page = st.session_state.dashboard_page

    if page == "messages":
        messages_page(user)
    elif page == "profile":
        profile_page(user)
    else:
        ROLE_DASHBOARDS[user["role"]](user)


if __name__ == "__main__":
    main()
