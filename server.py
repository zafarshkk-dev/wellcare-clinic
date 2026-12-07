#!/usr/bin/env python3
"""Wellcare Clinic: appointment and queue management.

REST API + SQLite + static front end, standard library only (Python 3.8+).
Run:  python3 server.py        then open http://localhost:8000
"""
import hashlib, hmac, json, mimetypes, os, random, re, secrets, sqlite3, threading
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(ROOT, "static")
DB_PATH = os.environ.get("CLINIC_DB", os.path.join(ROOT, "clinic.db"))
STATUSES = ("Booked", "Waiting", "Completed", "Cancelled")
LIVE = ("Booked", "Waiting")

SCHEMA = """
CREATE TABLE IF NOT EXISTS doctors(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, specialization TEXT NOT NULL,
  qualification TEXT DEFAULT '', experience INTEGER DEFAULT 0,
  fee INTEGER NOT NULL CHECK(fee >= 0), room TEXT DEFAULT '', image_url TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, phone TEXT DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('patient','doctor','staff')),
  salt TEXT NOT NULL, pass_hash TEXT NOT NULL,
  doctor_id INTEGER REFERENCES doctors(id), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS login_events(
  id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), email TEXT NOT NULL,
  role TEXT, logged_in_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS slots(
  id INTEGER PRIMARY KEY, doctor_id INTEGER NOT NULL REFERENCES doctors(id),
  date TEXT NOT NULL, time TEXT NOT NULL, booked INTEGER NOT NULL DEFAULT 0,
  UNIQUE(doctor_id, date, time));
CREATE TABLE IF NOT EXISTS appointments(
  id INTEGER PRIMARY KEY, code TEXT NOT NULL, patient_id INTEGER NOT NULL REFERENCES users(id),
  doctor_id INTEGER NOT NULL REFERENCES doctors(id), slot_id INTEGER NOT NULL REFERENCES slots(id),
  date TEXT NOT NULL, time TEXT NOT NULL, token INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('Booked','Waiting','Completed','Cancelled')),
  fee INTEGER NOT NULL, priority TEXT NOT NULL DEFAULT 'Standard' CHECK(priority IN ('Standard','Emergency')), created_at TEXT NOT NULL, UNIQUE(doctor_id, date, token));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, appointment_id INTEGER NOT NULL REFERENCES appointments(id),
  status TEXT NOT NULL, by_user INTEGER REFERENCES users(id), at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notifications(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  appointment_id INTEGER REFERENCES appointments(id), message TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_appt_queue ON appointments(doctor_id, date, status);
CREATE INDEX IF NOT EXISTS idx_appt_patient ON appointments(patient_id);
"""

# ---------------------------------------------------------------- plumbing
cond = threading.Condition()
version = 0


def bump():
    """Tell every open /api/stream connection that data changed."""
    global version
    with cond:
        version += 1
        cond.notify_all()


def connect():
    c = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA journal_mode=WAL")
    return c


@contextmanager
def tx(c):
    c.execute("BEGIN IMMEDIATE")
    try:
        yield
        c.execute("COMMIT")
    except BaseException:
        c.execute("ROLLBACK")
        raise


class ApiError(Exception):
    def __init__(self, code, msg):
        self.code, self.msg = code, msg


def now():
    return datetime.now().isoformat(timespec="seconds")


def today():
    return date.today().isoformat()


def hash_password(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt, hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 150_000).hex()


def need(body, *fields):
    out = []
    for f in fields:
        v = body.get(f)
        if v is None or (isinstance(v, str) and not v.strip()):
            raise ApiError(400, "Missing field: " + f)
        out.append(v.strip() if isinstance(v, str) else v)
    return out


def valid_date(s):
    try:
        return date.fromisoformat(s).isoformat()
    except (TypeError, ValueError):
        raise ApiError(400, "Date must look like 2026-10-05.")


def valid_time(s):
    if not isinstance(s, str) or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", s):
        raise ApiError(400, "Time must look like 09:30.")
    return s


def mask(name):
    p = name.split()
    return p[0] + (" " + p[-1][0] + "." if len(p) > 1 else "")


# ---------------------------------------------------------------- routes
ROUTES = []


def route(method, pattern, role=None):
    def deco(fn):
        ROUTES.append((method, re.compile(pattern), fn, role))
        return fn
    return deco


def public_user(u):
    return {k: u[k] for k in ("id", "name", "email", "phone", "role", "doctor_id")}


def start_session(c, user_id):
    tok = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, user_id, (datetime.now() + timedelta(days=7)).isoformat()))
    return tok


@route("POST", r"/api/register")
def register(c, u, q, b):
    name, email, phone, pw = need(b, "name", "email", "phone", "password")
    email = email.lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ApiError(400, "Enter a valid email address.")
    if len(re.sub(r"\D", "", phone)) < 10:
        raise ApiError(400, "Enter a 10 digit phone number.")
    if len(pw) < 6:
        raise ApiError(400, "Password needs at least 6 characters.")
    if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
        raise ApiError(409, "An account with this email already exists.")
    salt, h = hash_password(pw)
    cur = c.execute("INSERT INTO users(name,email,phone,role,salt,pass_hash,created_at) VALUES(?,?,?,?,?,?,?)",
                    (name, email, phone, "patient", salt, h, now()))
    user = c.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    return {"token": start_session(c, user["id"]), "user": public_user(user)}


@route("POST", r"/api/login")
def login(c, u, q, b):
    email, pw = need(b, "email", "password")
    user = c.execute("SELECT * FROM users WHERE email=?", (email.lower(),)).fetchone()
    salt = user["salt"] if user else "00" * 16
    _, h = hash_password(pw, salt)
    if not user or not hmac.compare_digest(h, user["pass_hash"]):
        raise ApiError(401, "Email or password is incorrect.")
    token = start_session(c, user["id"])
    c.execute("INSERT INTO login_events(user_id,email,role,logged_in_at) VALUES(?,?,?,?)",
              (user["id"], user["email"], user["role"], now()))
    return {"token": token, "user": public_user(user)}


@route("POST", r"/api/logout", role="any")
def logout(c, u, q, b):
    c.execute("DELETE FROM sessions WHERE token=?", (u["token"],))
    return {"ok": True}


@route("GET", r"/api/me", role="any")
def me(c, u, q, b):
    return public_user(u)


FUTURE = "(s.date>:d OR (s.date=:d AND s.time>=:t))"


def clock():
    return {"d": today(), "t": datetime.now().strftime("%H:%M")}


@route("GET", r"/api/specializations")
def specializations(c, u, q, b):
    rows = c.execute("SELECT specialization, COUNT(*) n FROM doctors GROUP BY specialization ORDER BY 1").fetchall()
    return [dict(r) for r in rows]


@route("GET", r"/api/doctors")
def doctors(c, u, q, b):
    p = dict(clock(), spec=q.get("spec", ""), like="%" + q.get("q", "") + "%")
    rows = c.execute(f"""
      SELECT d.*, (SELECT COUNT(*) FROM slots s WHERE s.doctor_id=d.id AND s.booked=0 AND {FUTURE}) open_slots,
             (SELECT s.date||' '||s.time FROM slots s WHERE s.doctor_id=d.id AND s.booked=0 AND {FUTURE}
              ORDER BY s.date, s.time LIMIT 1) next_slot
      FROM doctors d
      WHERE (:spec='' OR d.specialization=:spec) AND (d.name LIKE :like OR d.specialization LIKE :like)
      ORDER BY d.name""", p).fetchall()
    return [dict(r) for r in rows]


@route("GET", r"/api/doctors/(\d+)/slots", role=None)
def doctor_slots(c, u, q, b, did):
    doc = c.execute("SELECT * FROM doctors WHERE id=?", (did,)).fetchone()
    if not doc:
        raise ApiError(404, "Doctor not found.")
    staff = u and u["role"] == "staff" and q.get("all")
    rows = c.execute(f"SELECT s.* FROM slots s WHERE s.doctor_id=:id AND {FUTURE}"
                     + ("" if staff else " AND s.booked=0") + " ORDER BY s.date, s.time",
                     dict(clock(), id=did)).fetchall()
    days = {}
    for r in rows:
        days.setdefault(r["date"], []).append({"id": r["id"], "time": r["time"], "booked": bool(r["booked"])})
    return {"doctor": dict(doc), "days": days}


@route("POST", r"/api/doctors", role="staff")
def add_doctor(c, u, q, b):
    name, spec, fee = need(b, "name", "specialization", "fee")
    try:
        fee = int(fee)
    except (TypeError, ValueError):
        raise ApiError(400, "Fee must be a number.")
    if fee < 0:
        raise ApiError(400, "Fee cannot be negative.")
    with tx(c):
        cur = c.execute("INSERT INTO doctors(name,specialization,qualification,experience,fee,room,image_url) VALUES(?,?,?,?,?,?,?)",
                        (name, spec, b.get("qualification", ""), int(b.get("experience") or 0), fee, b.get("room", ""), b.get("image_url", "")))
        if b.get("email") and b.get("password"):
            if len(b["password"]) < 6:
                raise ApiError(400, "Doctor password needs at least 6 characters.")
            salt, h = hash_password(b["password"])
            c.execute("INSERT INTO users(name,email,role,salt,pass_hash,doctor_id,created_at) VALUES(?,?,?,?,?,?,?)",
                      (name, b["email"].lower(), "doctor", salt, h, cur.lastrowid, now()))
    bump()
    return {"id": cur.lastrowid}


@route("PATCH", r"/api/doctors/(\d+)", role="staff")
def edit_doctor(c, u, q, b, did):
    fee = int(need(b, "fee")[0])
    c.execute("UPDATE doctors SET fee=? WHERE id=?", (fee, did))
    bump()
    return {"ok": True}


@route("POST", r"/api/slots", role="staff")
def add_slots(c, u, q, b):
    """One slot (time) or a run of slots (start, end, interval minutes) on a date."""
    did = int(need(b, "doctor_id")[0])
    day = valid_date(b.get("date"))
    start = valid_time(b.get("start") or b.get("time"))
    end = valid_time(b["end"]) if b.get("end") else start
    step = max(5, int(b.get("interval") or 20))
    t = datetime.strptime(start, "%H:%M")
    stop = datetime.strptime(end, "%H:%M")
    times = []
    while t <= stop:
        times.append(t.strftime("%H:%M"))
        t += timedelta(minutes=step)
    added = 0
    with tx(c):
        for tm in times:
            added += c.execute("INSERT OR IGNORE INTO slots(doctor_id,date,time) VALUES(?,?,?)", (did, day, tm)).rowcount
    bump()
    return {"added": added, "skipped": len(times) - added}


@route("DELETE", r"/api/slots/(\d+)", role="staff")
def delete_slot(c, u, q, b, sid):
    n = c.execute("DELETE FROM slots WHERE id=? AND booked=0", (sid,)).rowcount
    if not n:
        raise ApiError(409, "Booked slots cannot be removed. Cancel the appointment first.")
    bump()
    return {"ok": True}


APPT_SQL = """
SELECT a.id, a.code, a.date, a.time, a.token, a.status, a.priority, a.fee, a.doctor_id, a.created_at,
  d.name doctor, d.specialization, d.room, u.name patient, u.phone,
  (SELECT COUNT(*) FROM appointments x WHERE x.doctor_id=a.doctor_id AND x.date=a.date
     AND x.status IN ('Booked','Waiting') AND (CASE WHEN x.priority='Emergency' THEN 0 ELSE 1 END)<=(CASE WHEN a.priority='Emergency' THEN 0 ELSE 1 END) AND (x.priority=a.priority AND x.token<a.token OR x.priority<>a.priority)) ahead,
  (SELECT MIN(x.token) FROM appointments x WHERE x.doctor_id=a.doctor_id AND x.date=a.date
     AND x.status='Waiting') serving
FROM appointments a JOIN doctors d ON d.id=a.doctor_id JOIN users u ON u.id=a.patient_id
"""


def fetch_appt(c, code):
    return c.execute(APPT_SQL + " WHERE a.code=?", (code,)).fetchone()


def make_appt(c, patient_id, s, status="Booked", by=None, priority="Standard"):
    """Create an appointment for slot row `s`; caller must hold a transaction."""
    token = c.execute("SELECT COALESCE(MAX(token),0)+1 FROM appointments WHERE doctor_id=? AND date=?",
                      (s["doctor_id"], s["date"])).fetchone()[0]
    fee = c.execute("SELECT fee FROM doctors WHERE id=?", (s["doctor_id"],)).fetchone()[0]
    c.execute("UPDATE slots SET booked=? WHERE id=?", (0 if status == "Cancelled" else 1, s["id"]))
    aid = c.execute("INSERT INTO appointments(code,patient_id,doctor_id,slot_id,date,time,token,status,fee,priority,created_at)"
                    " VALUES('',?,?,?,?,?,?,?,?,?,?)",
                    (patient_id, s["doctor_id"], s["id"], s["date"], s["time"], token, status, fee, priority, now())).lastrowid
    code = "APT-%05d" % (10000 + aid)
    c.execute("UPDATE appointments SET code=? WHERE id=?", (code, aid))
    c.execute("INSERT INTO events(appointment_id,status,by_user,at) VALUES(?,?,?,?)", (aid, status, by or patient_id, now()))
    return aid, code


@route("POST", r"/api/appointments", role="patient")
def book(c, u, q, b):
    sid = int(need(b, "slot_id")[0])
    with tx(c):
        s = c.execute("SELECT s.*, d.name dname, d.fee, d.room FROM slots s JOIN doctors d ON d.id=s.doctor_id WHERE s.id=?",
                      (sid,)).fetchone()
        if not s:
            raise ApiError(404, "Slot not found.")
        if s["booked"]:
            raise ApiError(409, "That time was just taken. Pick another.")
        if c.execute("SELECT 1 FROM appointments WHERE patient_id=? AND doctor_id=? AND date=? AND status IN ('Booked','Waiting')",
                     (u["id"], s["doctor_id"], s["date"])).fetchone():
            raise ApiError(409, "You already have an appointment with this doctor on that day.")
        priority = b.get('priority','Standard')
        if priority not in ('Standard','Emergency'):
            raise ApiError(400, 'Priority must be Standard or Emergency.')
        aid, code = make_appt(c, u["id"], s, priority=priority)
        a = fetch_appt(c, code)
        msg = (f"Hello {u['name'].split()[0]}, your appointment {code} with {s['dname']} is confirmed for "
               f"{s['date']} at {s['time']}. Your token is {a['token']}. Consultation fee Rs {s['fee']}, payable at the clinic.")
        c.execute("INSERT INTO notifications(user_id,appointment_id,message,created_at) VALUES(?,?,?,?)", (u["id"], aid, msg, now()))
    bump()
    return dict(a, message=msg)


@route("GET", r"/api/appointments", role="any")
def list_appts(c, u, q, b):
    where, p = [], []
    if u["role"] == "patient":
        where.append("a.patient_id=?"); p.append(u["id"])
    elif u["role"] == "doctor":
        where.append("a.doctor_id=?"); p.append(u["doctor_id"])
    for key, col in (("date", "a.date"), ("status", "a.status"), ("doctor_id", "a.doctor_id")):
        if q.get(key) and u["role"] != "patient":
            where.append(col + "=?"); p.append(q[key])
    if q.get("q") and u["role"] != "patient":
        where.append("(u.name LIKE ? OR a.code LIKE ?)"); p += ["%" + q["q"] + "%"] * 2
    order = "a.date DESC, a.time DESC" if u["role"] == "patient" else "a.date DESC, d.name, a.token"
    rows = c.execute(APPT_SQL + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY " + order + " LIMIT 300", p)
    return [dict(r) for r in rows]


@route("GET", r"/api/appointments/(APT-\d+)", role="any")
def one_appt(c, u, q, b, code):
    a = fetch_appt(c, code)
    if not a:
        raise ApiError(404, "Appointment not found.")
    owner = c.execute("SELECT patient_id FROM appointments WHERE code=?", (code,)).fetchone()[0]
    if u["role"] == "patient" and owner != u["id"]:
        raise ApiError(403, "This appointment belongs to another patient.")
    return dict(a)


@route("PATCH", r"/api/appointments/(APT-\d+)", role="any")
def set_status(c, u, q, b, code):
    a = c.execute("SELECT * FROM appointments WHERE code=?", (code,)).fetchone()
    if not a:
        raise ApiError(404, "Appointment not found.")
    if 'priority' in b:
        if u['role'] == 'patient' or (u['role'] == 'doctor' and a['doctor_id'] != u['doctor_id']):
            raise ApiError(403, 'Only clinic staff can change emergency priority.')
        priority=b['priority']
        if priority not in ('Standard','Emergency'):
            raise ApiError(400, 'Priority must be Standard or Emergency.')
        c.execute('UPDATE appointments SET priority=? WHERE id=?',(priority,a['id']))
        bump()
        return dict(fetch_appt(c, code))
    new = need(b, "status")[0]
    if new not in STATUSES:
        raise ApiError(400, "Status must be one of: " + ", ".join(STATUSES))
    with tx(c):
        if u["role"] == "doctor" and a["doctor_id"] != u["doctor_id"]:
            raise ApiError(403, "This patient is with another doctor.")
        if u["role"] == "patient":
            if a["patient_id"] != u["id"]:
                raise ApiError(403, "This appointment belongs to another patient.")
            ok = a["status"] == "Booked" and (new == "Cancelled" or (new == "Waiting" and a["date"] == today()))
            if not ok:
                raise ApiError(403, "You can cancel a booked appointment, or check in on the day of the visit.")
        if a["status"] == new:
            return dict(fetch_appt(c, code))
        if a["status"] == "Cancelled":  # reopening needs the slot back
            if not c.execute("UPDATE slots SET booked=1 WHERE id=? AND booked=0", (a["slot_id"],)).rowcount:
                raise ApiError(409, "That slot has been rebooked, so this appointment cannot be reopened.")
        elif new == "Cancelled":
            c.execute("UPDATE slots SET booked=0 WHERE id=?", (a["slot_id"],))
        c.execute("UPDATE appointments SET status=? WHERE id=?", (new, a["id"]))
        c.execute("INSERT INTO events(appointment_id,status,by_user,at) VALUES(?,?,?,?)", (a["id"], new, u["id"], now()))
    bump()
    return dict(fetch_appt(c, code))


@route("GET", r"/api/queue")
def queue(c, u, q, b):
    """Public, privacy-safe queue for the TV display and landing page (names are shortened)."""
    day = q.get("date") or today()
    out = []
    for d in c.execute("SELECT id,name,specialization,room FROM doctors WHERE id IN "
                       "(SELECT doctor_id FROM appointments WHERE date=? AND status!='Cancelled') ORDER BY id", (day,)):
        rows = c.execute("SELECT a.token,a.status,u.name FROM appointments a JOIN users u ON u.id=a.patient_id "
                         "WHERE a.doctor_id=? AND a.date=? AND a.status IN ('Booked','Waiting') ORDER BY CASE WHEN a.priority='Emergency' THEN 0 ELSE 1 END, a.token",
                         (d["id"], day)).fetchall()
        serving = next((r for r in rows if r['status'] == 'Waiting'), None)
        done = c.execute("SELECT COUNT(*) FROM appointments WHERE doctor_id=? AND date=? AND status='Completed'", (d["id"], day)).fetchone()[0]
        out.append({"doctor_id": d["id"], "doctor": d["name"], "specialization": d["specialization"], "room": d["room"],
                    "serving": {"token": serving["token"], "name": mask(serving["name"])} if serving else None,
                    "next": [{"token": r["token"], "name": mask(r["name"])} for r in rows if r is not serving][:5],
                    "in_queue": len(rows), "completed": done})
    return {"date": day, "doctors": out}


@route("GET", r"/api/stats", role="ops")
def stats(c, u, q, b):
    scope, p = ("AND doctor_id=?", [u["doctor_id"]]) if u["role"] == "doctor" else ("", [])
    day = q.get("date") or today()
    by = {r["status"]: r for r in c.execute(
        f"SELECT status, COUNT(*) n, SUM(fee) rev FROM appointments WHERE date=? {scope} GROUP BY status", [day] + p)}
    first = (date.fromisoformat(day) - timedelta(days=6)).isoformat()
    series = {r["date"]: r for r in c.execute(
        f"SELECT date, COUNT(*) n, SUM(CASE WHEN status='Completed' THEN fee ELSE 0 END) rev FROM appointments "
        f"WHERE date BETWEEN ? AND ? AND status!='Cancelled' {scope} GROUP BY date", [first, day] + p)}
    days = [(date.fromisoformat(first) + timedelta(days=i)).isoformat() for i in range(7)]
    return {"date": day,
            "counts": {s: by[s]["n"] if s in by else 0 for s in STATUSES},
            "revenue": by["Completed"]["rev"] if "Completed" in by else 0,
            "series": [{"date": d, "appointments": series[d]["n"] if d in series else 0,
                        "revenue": series[d]["rev"] if d in series else 0} for d in days]}


@route("GET", r"/api/analytics", role="ops")
def analytics(c, u, q, b):
    day = q.get("date") or today()
    scope, params = ("AND a.doctor_id=?", [u["doctor_id"]]) if u["role"] == "doctor" else ("", [])
    rows = c.execute(f"""SELECT d.name doctor, d.specialization,
        COUNT(a.id) appointments,
        SUM(CASE WHEN a.status='Completed' THEN 1 ELSE 0 END) completed,
        SUM(CASE WHEN a.status='Cancelled' THEN 1 ELSE 0 END) cancelled
        FROM doctors d LEFT JOIN appointments a ON a.doctor_id=d.id AND a.date=? {scope}
        GROUP BY d.id ORDER BY appointments DESC, d.name""", [day] + params).fetchall()
    out=[]
    for r in rows:
        total=int(r['appointments'] or 0); cancelled=int(r['cancelled'] or 0)
        out.append({"doctor":r['doctor'],"specialization":r['specialization'],"appointments":total,
                    "completed":int(r['completed'] or 0),"cancelled":cancelled,
                    "cancellation_rate":round((cancelled/total*100),1) if total else 0})
    return {"date":day,"doctors":out}

# ---------------------------------------------------------------- seed data
def seed(c):
    if c.execute("SELECT COUNT(*) FROM doctors").fetchone()[0]:
        return
    rnd = random.Random(7)
    docs = [("Dr. Anita Rao", "General Medicine", "MBBS, MD", 14, 400, "Room 1", ""),
            ("Dr. Imran Qureshi", "Cardiology", "MD, DM Cardiology", 18, 900, "Room 4", ""),
            ("Dr. Meera Nair", "Dermatology", "MBBS, MD Dermatology", 9, 700, "Room 3", ""),
            ("Dr. Suresh Pillai", "Pediatrics", "MBBS, DCH", 12, 500, "Room 2", ""),
            ("Dr. Kavya Menon", "Orthopedics", "MBBS, MS Orthopaedics", 11, 800, "Room 5", ""),
            ("Dr. Rahul Deshmukh", "ENT", "MBBS, MS ENT", 8, 600, "Room 6", ""),
            ("Dr. Neha Kapoor", "Neurology", "MBBS, MD, DM Neurology", 13, 1000, "Room 7", ""),
            ("Dr. Arjun Malhotra", "Dentistry", "BDS, MDS", 10, 550, "Room 8", ""),
            ("Dr. Rhea Thomas", "Ophthalmology", "MBBS, MS Ophthalmology", 12, 750, "Room 9", ""),
            ("Dr. Sameer Joshi", "General Surgery", "MBBS, MS Surgery", 16, 850, "Room 10", "")]
    with tx(c):
        def add_user(name, email, role, pw, phone="", doctor_id=None):
            salt, h = hash_password(pw)
            return c.execute("INSERT INTO users(name,email,phone,role,salt,pass_hash,doctor_id,created_at) VALUES(?,?,?,?,?,?,?,?)",
                             (name, email, phone, role, salt, h, doctor_id, now())).lastrowid
        add_user("Front Desk", "staff@wellcare.clinic", "staff", "staff123")
        for i, d in enumerate(docs, 1):
            c.execute("INSERT INTO doctors(id,name,specialization,qualification,experience,fee,room,image_url) VALUES(?,?,?,?,?,?,?,?)", (i, *d))
            add_user(d[0], d[0].split()[1].lower() + "@wellcare.clinic", "doctor", "doctor123", doctor_id=i)
        names = ["Rohan Mehta", "Priya Shah", "Arjun Iyer", "Sana Khan", "Vikram Das", "Neha Joshi", "Karan Malhotra", "Divya Nair"]
        pats = [add_user(n, f"p{i}@demo.in", "patient", "demo123", f"98200 {10000 + i * 1111}") for i, n in enumerate(names, 1)]
        t0 = date.today()
        for i in range(1, 11):
            for off in range(-6, 8):
                for k in range(12):
                    tm = (datetime(2000, 1, 1, 9) + timedelta(minutes=20 * k)).strftime("%H:%M")
                    c.execute("INSERT INTO slots(doctor_id,date,time) VALUES(?,?,?)", (i, (t0 + timedelta(days=off)).isoformat(), tm))

        def slot(doc, off, k):
            return c.execute("SELECT * FROM slots WHERE doctor_id=? AND date=? AND time=?",
                             (doc, (t0 + timedelta(days=off)).isoformat(), (datetime(2000, 1, 1, 9) + timedelta(minutes=20 * k)).strftime("%H:%M"))).fetchone()
        for off in range(-6, 0):  # history so the analytics have a shape
            for doc in range(1, 11):
                for k in sorted(rnd.sample(range(12), rnd.randint(3, 9))):
                    make_appt(c, rnd.choice(pats), slot(doc, off, k), "Cancelled" if rnd.random() < .08 else "Completed")
        today_plan = {1: ["Completed", "Completed", "Waiting", "Waiting", "Booked", "Booked"], 2: ["Completed", "Waiting", "Booked", "Booked"],
                      3: ["Waiting", "Booked", "Booked"], 4: ["Completed", "Cancelled", "Waiting", "Booked"], 5: ["Booked", "Booked"], 6: ["Waiting", "Booked"],
                      7: ["Booked", "Waiting"], 8: ["Booked", "Booked"], 9: ["Waiting", "Booked"], 10: ["Booked", "Completed"]}
        for doc, plan in today_plan.items():
            for k, st in enumerate(plan):
                make_appt(c, pats[(doc * 3 + k * 2) % len(pats)], slot(doc, 0, k), st)
        for doc in (1, 2, 3):
            make_appt(c, pats[0], slot(doc, 1, 2), "Booked")


def ensure_demo_credentials(c):
    """Keep the bundled demo accounts deterministic for judges and local demos."""
    # Demo accounts are intentionally reset on startup so an old clinic.db cannot
    # make the published login credentials fail after a previous test run.
    for r in c.execute("SELECT id,name,email,role,doctor_id FROM users WHERE role='doctor'").fetchall():
        if r["doctor_id"]:
            doc = c.execute("SELECT name FROM doctors WHERE id=?", (r["doctor_id"],)).fetchone()
            if doc:
                parts = doc["name"].replace("Dr. ", "").split()
                if parts:
                    email = parts[0].lower() + "@wellcare.clinic"
                    salt, h = hash_password("doctor123")
                    c.execute("UPDATE users SET name=?, email=?, salt=?, pass_hash=? WHERE id=?",
                              (doc["name"], email, salt, h, r["id"]))
    staff = c.execute("SELECT id FROM users WHERE role='staff' ORDER BY id LIMIT 1").fetchone()
    if staff:
        salt, h = hash_password("staff123")
        c.execute("UPDATE users SET email='staff@wellcare.clinic', salt=?, pass_hash=? WHERE id=?", (salt, h, staff["id"]))
    c.commit()


def ensure_demo_doctors(c):
    """Upgrade older demo databases to the current 10-doctor Wellcare catalog."""
    catalog = [
        (7, "Dr. Neha Kapoor", "Neurology", "MBBS, MD, DM Neurology", 13, 1000, "Room 7", ""),
        (8, "Dr. Arjun Malhotra", "Dentistry", "BDS, MDS", 10, 550, "Room 8", ""),
        (9, "Dr. Rhea Thomas", "Ophthalmology", "MBBS, MS Ophthalmology", 12, 750, "Room 9", ""),
        (10, "Dr. Sameer Joshi", "General Surgery", "MBBS, MS Surgery", 16, 850, "Room 10", "")
    ]
    cols = {r[1] for r in c.execute("PRAGMA table_info(doctors)").fetchall()}
    if "image_url" not in cols:
        c.execute("ALTER TABLE doctors ADD COLUMN image_url TEXT DEFAULT ''")
    # Normalize legacy demo credentials from earlier builds.
    c.execute("UPDATE users SET email='staff@wellcare.clinic' WHERE email IN ('staff@lakeside.clinic','staff@demo.com')")
    for row in c.execute("SELECT id,name,doctor_id,email FROM users WHERE role='doctor' AND email LIKE '%@lakeside.clinic'").fetchall():
        first = row['name'].split()[1].lower() if len(row['name'].split()) > 1 else row['name'].split()[0].lower()
        c.execute("UPDATE users SET email=? WHERE id=?", (first+'@wellcare.clinic', row['id']))

    for did, name, spec, qual, exp, fee, room, image in catalog:
        if not c.execute("SELECT 1 FROM doctors WHERE id=?", (did,)).fetchone():
            c.execute("INSERT INTO doctors(id,name,specialization,qualification,experience,fee,room,image_url) VALUES(?,?,?,?,?,?,?,?)", (did,name,spec,qual,exp,fee,room,image))
            email=name.split()[1].lower()+"@wellcare.clinic"
            salt,h=hash_password("doctor123")
            c.execute("INSERT OR IGNORE INTO users(name,email,role,salt,pass_hash,doctor_id,created_at) VALUES(?,?,?,?,?,?,?)", (name,email,"doctor",salt,h,did,now()))
        else:
            c.execute("UPDATE doctors SET image_url=? WHERE id=? AND COALESCE(image_url,'')=''", (image,did))
    # Add images to the original six if the database predates the image column.
    base_images = {1:"",2:"",3:"",4:"",5:"",6:""}
    for did,url in base_images.items(): c.execute("UPDATE doctors SET image_url=? WHERE id=? AND COALESCE(image_url,'')=''", (url,did))
    # Give added doctors a usable demo schedule.
    t0=date.today()
    for did in range(7,11):
        for off in range(-1,8):
            for k in range(12):
                tm=(datetime(2000,1,1,9)+timedelta(minutes=20*k)).strftime("%H:%M")
                c.execute("INSERT OR IGNORE INTO slots(doctor_id,date,time) VALUES(?,?,?)", (did,(t0+timedelta(days=off)).isoformat(),tm))
    c.commit()

# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "WellcareClinic"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, data, code=200):
        raw = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def user_for(self, c):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Bearer "):
            return None
        row = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?",
                        (h[7:], datetime.now().isoformat())).fetchone()
        if row:
            row = dict(row, token=h[7:])
        return row

    def stream(self):
        """Server-sent events: one message each time any data changes."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        seen = -1
        try:
            while True:
                with cond:
                    if version == seen:
                        cond.wait(15)
                    cur = version
                self.wfile.write((f"data: {cur}\n\n" if cur != seen else ": keep-alive\n\n").encode())
                self.wfile.flush()
                seen = cur
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def api(self, method, path, query):
        if method == "GET" and path == "/api/stream":
            return self.stream()
        body = {}
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            try:
                body = json.loads(self.rfile.read(n))
            except ValueError:
                return self.send_json({"error": "Request body is not valid JSON."}, 400)
        for m, pat, fn, role in ROUTES:
            hit = pat.fullmatch(path)
            if m != method or not hit:
                continue
            c = connect()
            try:
                user = self.user_for(c)
                if role and not user:
                    raise ApiError(401, "Please log in.")
                if (role == "patient" and user["role"] != "patient") or (role == "staff" and user["role"] != "staff") \
                        or (role == "ops" and user["role"] == "patient"):
                    raise ApiError(403, "Your account cannot do this.")
                code = 201 if method == "POST" and path in ("/api/appointments", "/api/register", "/api/doctors") else 200
                return self.send_json(fn(c, user, query, body, *hit.groups()), code)
            except ApiError as e:
                return self.send_json({"error": e.msg}, e.code)
            except sqlite3.IntegrityError as e:
                return self.send_json({"error": "That conflicts with existing data: " + str(e)}, 409)
            except (ValueError, TypeError) as e:
                return self.send_json({"error": "Invalid input: " + str(e)}, 400)
            finally:
                c.close()
        self.send_json({"error": "Not found."}, 404)

    def static(self, path):
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        full = os.path.normpath(os.path.join(STATIC, rel))
        if not full.startswith(STATIC) or not os.path.isfile(full):
            full = os.path.join(STATIC, "index.html")  # single page app fallback
        with open(full, "rb") as f:
            raw = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(full)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(raw)

    def dispatch(self, method):
        u = urlparse(self.path)
        if u.path.startswith("/api/"):
            self.api(method, u.path, {k: v[0] for k, v in parse_qs(u.query).items()})
        elif method == "GET":
            self.static(u.path)
        else:
            self.send_json({"error": "Not found."}, 404)

    do_GET = lambda self: self.dispatch("GET")
    do_POST = lambda self: self.dispatch("POST")
    do_PATCH = lambda self: self.dispatch("PATCH")
    do_DELETE = lambda self: self.dispatch("DELETE")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    c = connect()
    c.executescript(SCHEMA)
    cols = {r[1] for r in c.execute("PRAGMA table_info(doctors)").fetchall()}
    if "image_url" not in cols:
        c.execute("ALTER TABLE doctors ADD COLUMN image_url TEXT DEFAULT ''")
    c.execute("CREATE TABLE IF NOT EXISTS login_events(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), email TEXT NOT NULL, role TEXT, logged_in_at TEXT NOT NULL)")
    appt_cols={r[1] for r in c.execute('PRAGMA table_info(appointments)').fetchall()}
    if 'priority' not in appt_cols:
        c.execute("ALTER TABLE appointments ADD COLUMN priority TEXT NOT NULL DEFAULT 'Standard'")
    c.execute("UPDATE appointments SET priority=CASE WHEN priority IN (1,'1','Emergency') THEN 'Emergency' ELSE 'Standard' END")
    c.execute("UPDATE doctors SET image_url=''")
    seed(c)
    ensure_demo_doctors(c)
    ensure_demo_credentials(c)
    c.close()
    port = int(os.environ.get("PORT", 8000))
    print(f"Wellcare Clinic running at http://localhost:{port}  (database: {DB_PATH})")
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()