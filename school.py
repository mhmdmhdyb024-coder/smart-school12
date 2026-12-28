
import os
import sqlite3
import secrets
import re
import json
from datetime import date
from functools import wraps

from flask import (
    Flask, request, redirect, url_for, session,
    flash, g, render_template_string, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=8*1024*1024)
UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
ALLOWED_IMAGES = {"png", "jpg", "jpeg", "webp"}
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "school.db")

ROLES = {
    "admin": "مدیر",
    "teacher": "معلم",
    "supervisor": "ناظم",
    "student": "دانش‌آموز",
    "parent": "والدین"
}

# ---------------- پایگاه داده ----------------

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        full_name TEXT NOT NULL,
        phone TEXT NOT NULL DEFAULT '',
        role TEXT NOT NULL,
        student_id INTEGER REFERENCES users(id),
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS teacher_codes(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        used INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS grades(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL REFERENCES users(id),
        teacher_id INTEGER NOT NULL REFERENCES users(id),
        subject TEXT NOT NULL,
        score REAL NOT NULL,
        note TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS attendance(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL REFERENCES users(id),
        teacher_id INTEGER NOT NULL REFERENCES users(id),
        day TEXT NOT NULL,
        status TEXT NOT NULL,
        note TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS news(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        author_id INTEGER NOT NULL REFERENCES users(id),
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_grades_student
    ON grades(student_id);

    CREATE INDEX IF NOT EXISTS idx_attendance_student
    ON attendance(student_id);
    """)

    admin = conn.execute(
        "SELECT id FROM users WHERE role='admin' LIMIT 1"
    ).fetchone()

    # Create an initial admin only when an explicit password is supplied.
    if not admin and os.environ.get("ADMIN_PASSWORD") and normalize_phone(os.environ.get("ADMIN_PHONE", "")):
        conn.execute(
            "INSERT INTO users(username,password,full_name,phone,role) VALUES(?,?,?,?, 'admin')",
            (os.environ.get("ADMIN_USERNAME", "admin"),
             generate_password_hash(os.environ["ADMIN_PASSWORD"]), "مدیر سامانه", normalize_phone(os.environ.get("ADMIN_PHONE", "")))
        )
    # Safe, additive migrations for existing databases.
    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    if "phone" not in cols: conn.execute("ALTER TABLE users ADD COLUMN phone TEXT NOT NULL DEFAULT ''")
    if "grade" not in cols: conn.execute("ALTER TABLE users ADD COLUMN grade INTEGER")
    if "section" not in cols: conn.execute("ALTER TABLE users ADD COLUMN section TEXT")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS supervisor_codes(id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL, used INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS room_board(room TEXT PRIMARY KEY, state TEXT NOT NULL DEFAULT '[]', updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS room_chat(id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id), message TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS room_images(id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id), filename TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS school_subjects(id INTEGER PRIMARY KEY AUTOINCREMENT, grade INTEGER NOT NULL, name TEXT NOT NULL, UNIQUE(grade,name));
    CREATE TABLE IF NOT EXISTS school_questions(id INTEGER PRIMARY KEY AUTOINCREMENT, grade INTEGER NOT NULL, subject TEXT NOT NULL, prompt TEXT NOT NULL, options TEXT NOT NULL, answer TEXT NOT NULL, explanation TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS school_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL REFERENCES users(id), question_ids TEXT NOT NULL, answers TEXT NOT NULL DEFAULT '{}', score REAL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    conn.commit()
    conn.close()


def normalize_phone(value):
    value = str(value or "").strip().translate(str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789"))
    value = re.sub(r"[\s\-()]", "", value)
    if value.startswith("00"): value = "+" + value[2:]
    digits = value[1:] if value.startswith("+") else value
    return value if digits.isdigit() and 8 <= len(digits) <= 15 else ""

# ---------------- امنیت و ورود ----------------

def get_user():
    uid = session.get("uid")
    if not uid:
        return None
    user = db().execute(
        "SELECT * FROM users WHERE id=? AND COALESCE(disabled,0)=0", (uid,)
    ).fetchone()
    if user is None:
        session.pop("uid", None)
    return user


@app.before_request
def csrf_protection():
    if request.method == "POST":
        token = session.get("csrf")
        submitted = request.form.get("csrf", "") or request.headers.get("X-CSRF", "")
        if not token or not secrets.compare_digest(token, submitted):
            abort(400, "درخواست نامعتبر است. صفحه را تازه‌سازی کنید.")


@app.context_processor
def inject_globals():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return {
        "csrf": session["csrf"],
        "user": get_user(),
        "roles": ROLES,
        "today": date.today().isoformat()
    }


def login_required(*allowed):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            user = get_user()
            if not user:
                return redirect(url_for("login"))
            if allowed and user["role"] not in allowed:
                abort(403)
            return func(*args, **kwargs)
        return wrapper
    return decorator


# ---------------- قالب مشترک ----------------

BASE = """
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#123c2c">
<title>{{ title }} | مدرسه هوشمند</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;600;700;800&display=swap');
:root{
--green:#174d37;--green2:#28754e;--gold:#dfb947;
--bg:#f2f6f2;--text:#203329;--muted:#758279;
--border:#e2eae3;--white:#fff
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font-family:Vazirmatn,Tahoma,sans-serif}
header{
background:linear-gradient(120deg,#103a29,#28754e);
color:white;padding:17px 5%;display:flex;justify-content:space-between;
align-items:center;gap:15px;flex-wrap:wrap;box-shadow:0 5px 20px #0001
}
.brand{font-size:19px;font-weight:800}
.brand small{display:block;font-size:11px;color:#d5e9d9;font-weight:400}
nav{display:flex;gap:14px;flex-wrap:wrap}
nav a{color:white;text-decoration:none;font-size:13px}
.container{width:min(1120px,93%);margin:28px auto;min-height:65vh}
.hero{background:linear-gradient(120deg,#174d37,#287a50);
color:white;padding:27px;border-radius:20px;margin-bottom:20px}
.hero h1{margin:0 0 8px;font-size:24px}
.hero p{margin:0;color:#e3eee5}
.card{background:white;border:1px solid var(--border);
border-radius:17px;padding:21px;margin-bottom:17px;
box-shadow:0 7px 25px #173c2910}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:15px}
.stat{background:#f7faf7;border:1px solid var(--border);
border-radius:14px;padding:17px}
.stat strong{display:block;font-size:25px;color:var(--green)}
.stat span{font-size:13px;color:var(--muted)}
h2{font-size:19px;margin-top:0}
input,select,textarea{
width:100%;padding:12px;border:1px solid #dce5dc;
border-radius:10px;font:inherit;margin:6px 0 13px;background:white
}
textarea{min-height:90px}
label{font-size:13px;font-weight:600}
button,.btn{background:var(--green2);color:white;border:0;
border-radius:10px;padding:11px 17px;font:inherit;font-size:13px;
cursor:pointer;text-decoration:none;display:inline-block}
button:hover,.btn:hover{background:var(--green)}
.gold{background:#a77c18}
.gray{background:#65746b}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:right;padding:11px;border-bottom:1px solid var(--border)}
th{background:#f4f8f4}
.muted{font-size:13px;color:var(--muted)}
.flash{background:#e9f5eb;padding:12px;border-radius:10px;margin-bottom:12px}
footer{text-align:center;color:var(--muted);font-size:12px;padding:25px}
@media(max-width:600px){
header{padding:15px 4%}.container{width:95%;margin:17px auto}
.card{padding:15px}.hero h1{font-size:20px}
table{font-size:11px}th,td{padding:8px}
}
</style>
</head>
<body>
<header>
<div class="brand">🏫 مدرسه هوشمند
<small>سامانه یکپارچه مدیریت آموزشی</small></div>
<nav>
{% if user %}
<a href="{{ url_for('dashboard') }}">داشبورد</a>
<a href="{{ url_for('classrooms') }}">کلاس آنلاین</a>
<a href="{{ url_for('exam_home') }}">آزمون‌ها</a>
{% if user.role == 'teacher' %}
<a href="{{ url_for('teacher_subjects_page') }}">درس‌های من</a>
<a href="{{ url_for('teacher_exam_question') }}">ثبت سؤال</a>
{% endif %}
{% if user.role in ('admin','teacher','supervisor') %}<a href="{{ url_for('subject_rooms_page') }}">کانال‌های درسی</a>{% endif %}
{% if user.role in ('admin','teacher','supervisor','student') %}<a href="{{ url_for('private_messages') }}">پیام خصوصی</a>{% endif %}
{% if user.role == 'admin' %}<a href="{{ url_for('users') }}">مدیریت کاربران</a>{% endif %}
<a href="{{ url_for('change_password') }}">تغییر رمز</a>
<a href="{{ url_for('logout') }}">خروج</a>
{% else %}
<a href="{{ url_for('login') }}">ورود</a>
<a href="{{ url_for('teacher_register') }}">ثبت‌نام معلم</a>
<a href="{{ url_for('supervisor_register') }}">ثبت‌نام ناظم</a>
<a href="{{ url_for('visitor') }}">بازدیدکننده</a>
{% endif %}
</nav>
</header>
<main class="container">
{% for message in get_flashed_messages() %}
<div class="flash">{{ message }}</div>
{% endfor %}
{{ content|safe }}
</main>
<footer>سامانه مدیریت مدرسه هوشمند | طراح: محمد مهدی عباسی</footer>
</body>
</html>
"""


def render(title, template, **kwargs):
    content = render_template_string(template, **kwargs)
    return render_template_string(BASE, title=title, content=content)


# ---------------- صفحه اصلی و ورود ----------------

def admin_exists():
    return db().execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone() is not None


@app.route("/")
def home():
    if get_user():
        return redirect(url_for("dashboard"))
    # First-run setup must happen before the login screen when no admin exists.
    return redirect(url_for("login") if admin_exists() else url_for("setup_admin"))


@app.route("/login", methods=["GET", "POST"])
def login():
    # Do not show a misleading invalid-credentials message before the first admin is created.
    if not admin_exists():
        return redirect(url_for("setup_admin"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        phone = normalize_phone(request.form.get("phone", ""))
        u = db().execute(
            "SELECT * FROM users WHERE username=? AND COALESCE(disabled,0)=0", (username,)
        ).fetchone()

        if u and phone and check_password_hash(u["password"], password) and (not u["phone"] or u["phone"] == phone):
            if not u["phone"]:
                db().execute("UPDATE users SET phone=? WHERE id=?", (phone, u["id"]))
                db().commit()
            session.clear()
            session["uid"] = u["id"]
            session["csrf"] = secrets.token_hex(32)
            return redirect(url_for("dashboard"))
        flash("نام کاربری، شماره موبایل یا رمز عبور اشتباه است.")

    return render("ورود", """
    <div class="card" style="max-width:460px;margin:35px auto">
    <h2>ورود به سامانه مدرسه</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>نام کاربری</label>
    <input name="username" required autocomplete="username">
    <label>شماره موبایل</label><input name="phone" type="tel" required autocomplete="tel">
    <label>رمز عبور</label>
    <input name="password" type="password" required autocomplete="current-password">
    <button style="width:100%">ورود</button>
    </form>
    <p class="muted">ثبت‌نام معلم با کد مدیر انجام می‌شود.</p>
    <a class="btn gray" href="{{ url_for('teacher_register') }}">ثبت‌نام معلم</a>
    </div>
    """)


@app.route("/logout")
@login_required()
def logout():
    session.clear()
    flash("با موفقیت خارج شدی.")
    return redirect(url_for("login"))


@app.route("/change-password", methods=["GET", "POST"])
@login_required()
def change_password():
    if request.method == "POST":
        old = request.form.get("old_password", "")
        new = request.form.get("new_password", "")
        u = get_user()
        if not check_password_hash(u["password"], old):
            flash("رمز فعلی اشتباه است.")
        elif len(new) < 10:
            flash("رمز جدید باید حداقل ۱۰ نویسه داشته باشد.")
        else:
            db().execute(
                "UPDATE users SET password=? WHERE id=?",
                (generate_password_hash(new), u["id"])
            )
            db().commit()
            flash("رمز عبور تغییر کرد.")
            return redirect(url_for("dashboard"))

    return render("تغییر رمز", """
    <div class="card">
    <h2>تغییر رمز عبور</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>رمز فعلی</label><input type="password" name="old_password" required>
    <label>رمز جدید (حداقل ۱۰ نویسه)</label><input type="password" name="new_password" minlength="10" required>
    <button>تغییر رمز</button>
    </form></div>
    """)


# ---------------- پنل مدیریت کاربران ----------------

@app.route("/users", methods=["GET", "POST"])
@login_required("admin")
def users():
    conn = db()
    students = conn.execute(
        "SELECT id,full_name FROM users WHERE role='student' ORDER BY full_name"
    ).fetchall()

    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        phone = normalize_phone(request.form.get("phone", ""))
        role = request.form.get("role", "")
        linked = request.form.get("student_id", "").strip()
        grade = request.form.get("grade", "").strip()
        section = request.form.get("section", "").strip()

        if not name or not username or not phone or len(password) < 10 or role not in ROLES:
            flash("اطلاعات نامعتبر است؛ رمز باید حداقل ۱۰ نویسه باشد.")
        else:
            student_id = None
            if role == "parent" and linked:
                s = conn.execute(
                    "SELECT id FROM users WHERE id=? AND role='student'",
                    (linked,)
                ).fetchone()
                if not s:
                    flash("دانش‌آموز انتخاب‌شده معتبر نیست.")
                    return redirect(url_for("users"))
                student_id = s["id"]

            try:
                conn.execute(
                    """INSERT INTO users(username,password,full_name,phone,role,student_id,grade,section)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (username, generate_password_hash(password), name, phone, role, student_id,
                     int(grade) if role == "student" and grade in ("7","8","9") else None,
                     section if role == "student" and section in ("1","2") else None)
                )
                conn.commit()
                flash("حساب کاربری ساخته شد.")
            except sqlite3.IntegrityError:
                flash("این نام کاربری قبلاً ثبت شده است.")

        return redirect(url_for("users"))

    all_users = conn.execute(
        """SELECT u.*,s.full_name AS student_name
        FROM users u LEFT JOIN users s ON u.student_id=s.id
        ORDER BY u.id DESC"""
    ).fetchall()

    return render("مدیریت کاربران", """
    <div class="hero"><h1>مدیریت کاربران</h1>
    <p>ساخت حساب برای اعضای مدرسه</p></div>
    <div class="card">
    <h2>ایجاد حساب جدید</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>نام کامل</label><input name="full_name" required>
    <label>نام کاربری</label><input name="username" required>
    <label>شماره موبایل (اجباری)</label><input name="phone" type="tel" required>
    <label>رمز اولیه (حداقل ۱۰ نویسه)</label>
    <input name="password" type="password" minlength="10" required>
    <label>نقش</label>
    <select name="role">
    {% for key,label in roles.items() %}<option value="{{ key }}">{{ label }}</option>{% endfor %}
    </select>
    <label>پایه دانش‌آموز (برای حساب دانش‌آموز)</label>
    <select name="grade"><option value="">انتخاب نشده</option><option value="7">هفتم</option><option value="8">هشتم</option><option value="9">نهم</option></select>
    <label>کلاس (برای پایه نهم: ۱ یا ۲)</label>
    <select name="section"><option value="">—</option><option value="1">نهم ۱</option><option value="2">نهم ۲</option></select>
    <label>دانش‌آموز مرتبط با حساب والدین</label>
    <select name="student_id"><option value="">بدون اتصال</option>
    {% for s in students %}<option value="{{ s.id }}">{{ s.full_name }} - شناسه {{ s.id }}</option>{% endfor %}
    </select>
    <button>ایجاد حساب</button>
    </form></div>
    <div class="card"><h2>فهرست کاربران</h2>
    <table><tr><th>شناسه</th><th>نام</th><th>نام کاربری</th><th>شماره موبایل</th><th>نقش</th><th>پایه/کلاس</th><th>دانش‌آموز مرتبط</th><th>وضعیت/عملیات</th></tr>
    {% for u in all_users %}
    <tr><td>{{ u.id }}</td><td>{{ u.full_name }}</td>
    <td>{{ u.username }}</td><td dir="ltr">{{ u.phone or "ثبت نشده" }}</td><td>{{ roles[u.role] }}</td>
    <td>{{ (u.grade|string if u.grade else '—') }} {{ ('کلاس '+u.section) if u.section else '' }}</td>
    <td>{{ u.student_name or '—' }}</td><td>
    {% if u.disabled %}<span>غیرفعال</span><form method="post" action="{{ url_for('enable_user', user_id=u.id) }}"><input type="hidden" name="csrf" value="{{ csrf }}"><button>فعال‌سازی</button></form>
    {% else %}<span>فعال</span>{% if u.role != 'admin' or u.id != user.id %}<form method="post" action="{{ url_for('disable_user', user_id=u.id) }}"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="gray">غیرفعال‌سازی</button></form>{% endif %}{% endif %}
    </td></tr>
    {% endfor %}</table></div>
    """, students=students, all_users=all_users)


# ---------------- کد ثبت‌نام معلم ----------------

@app.route("/codes", methods=["GET", "POST"])
@login_required("admin")
def codes():
    conn = db()
    if request.method == "POST":
        code = secrets.token_urlsafe(12)
        conn.execute("INSERT INTO teacher_codes(code) VALUES(?)", (code,))
        conn.commit()
        flash("کد جدید: " + code)

    items = conn.execute(
        "SELECT * FROM teacher_codes ORDER BY id DESC"
    ).fetchall()

    return render("کدهای معلم", """
    <div class="card"><h2>ساخت کد یک‌بارمصرف</h2>
    <form method="post"><input type="hidden" name="csrf" value="{{ csrf }}">
    <button>ساخت کد</button></form></div>
    <div class="card"><h2>کدهای ثبت‌نام</h2>
    <table><tr><th>کد</th><th>وضعیت</th><th>تاریخ</th></tr>
    {% for c in items %}<tr><td dir="ltr">{{ c.code }}</td>
    <td>{{ 'استفاده شده' if c.used else 'استفاده نشده' }}</td>
    <td>{{ c.created_at }}</td></tr>{% endfor %}
    </table></div>
    """, items=items)


@app.route("/teacher-register", methods=["GET", "POST"])
def teacher_register():
    conn = db()
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        phone = normalize_phone(request.form.get("phone", ""))
        code = request.form.get("code", "").strip()

        c = conn.execute(
            "SELECT * FROM teacher_codes WHERE code=? AND used=0",
            (code,)
        ).fetchone()

        if not c:
            flash("کد نامعتبر یا استفاده‌شده است.")
        elif not name or not username or not phone or len(password) < 10:
            flash("اطلاعات کامل نیست یا رمز کمتر از ۱۰ نویسه است.")
        else:
            try:
                conn.execute(
                    """INSERT INTO users(username,password,full_name,phone,role)
                    VALUES(?,?,?,?,'teacher')""",
                    (username, generate_password_hash(password), name, phone)
                )
                conn.execute(
                    "UPDATE teacher_codes SET used=1 WHERE id=?",
                    (c["id"],)
                )
                conn.commit()
                flash("ثبت‌نام انجام شد؛ اکنون وارد شو.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("این نام کاربری قبلاً انتخاب شده است.")

    return render("ثبت‌نام معلم", """
    <div class="card" style="max-width:480px;margin:auto">
    <h2>ثبت‌نام معلم</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>نام کامل</label><input name="full_name" required>
    <label>نام کاربری</label><input name="username" required>
    <label>شماره موبایل (اجباری)</label><input name="phone" type="tel" required>
    <label>رمز عبور (حداقل ۱۰ نویسه)</label>
    <input name="password" type="password" minlength="10" required>
    <label>کد مدیر</label><input name="code" required>
    <button>ثبت‌نام</button>
    </form></div>
    """)


# ---------------- نمرات و حضور و غیاب ----------------

@app.route("/grade/add", methods=["POST"])
@login_required("admin", "teacher")
def add_grade():
    try:
        sid = int(request.form.get("student_id", ""))
        score = float(request.form.get("score", ""))
    except ValueError:
        flash("شناسه یا نمره نامعتبر است.")
        return redirect(url_for("dashboard"))

    subject = request.form.get("subject", "").strip()
    note = request.form.get("note", "").strip()
    student = db().execute(
        "SELECT id FROM users WHERE id=? AND role='student'", (sid,)
    ).fetchone()

    if not student or not subject or not 0 <= score <= 20:
        flash("اطلاعات نمره معتبر نیست.")
    else:
        db().execute(
            """INSERT INTO grades(student_id,teacher_id,subject,score,note)
            VALUES(?,?,?,?,?)""",
            (sid, get_user()["id"], subject, score, note)
        )
        db().commit()
        flash("نمره ثبت شد.")
    return redirect(url_for("dashboard"))


@app.route("/attendance/add", methods=["POST"])
@login_required("admin", "teacher", "supervisor")
def add_attendance():
    try:
        sid = int(request.form.get("student_id", ""))
        day = date.fromisoformat(request.form.get("day", ""))
    except ValueError:
        flash("شناسه یا تاریخ نامعتبر است.")
        return redirect(url_for("dashboard"))

    status = request.form.get("status", "")
    note = request.form.get("note", "").strip()
    allowed = ["حاضر", "غایب", "تأخیر", "غیبت موجه", "غیبت غیرموجه"]

    student = db().execute(
        "SELECT id FROM users WHERE id=? AND role='student'", (sid,)
    ).fetchone()

    if not student or status not in allowed:
        flash("اطلاعات حضور و غیاب معتبر نیست.")
    else:
        db().execute(
            """INSERT INTO attendance(student_id,teacher_id,day,status,note)
            VALUES(?,?,?,?,?)""",
            (sid, get_user()["id"], day.isoformat(), status, note)
        )
        db().commit()
        flash("حضور و غیاب ثبت شد.")
    return redirect(url_for("dashboard"))


# ---------------- کارنامه ----------------

def report(student_id):
    conn = db()
    student = conn.execute(
        "SELECT * FROM users WHERE id=? AND role='student'", (student_id,)
    ).fetchone()
    if not student:
        abort(404)

    grades = conn.execute(
        """SELECT g.*,u.full_name AS teacher
        FROM grades g JOIN users u ON u.id=g.teacher_id
        WHERE g.student_id=? ORDER BY g.id DESC""", (student_id,)
    ).fetchall()

    attendance = conn.execute(
        """SELECT * FROM attendance WHERE student_id=?
        ORDER BY day DESC,id DESC""", (student_id,)
    ).fetchall()

    average = round(sum(x["score"] for x in grades) / len(grades), 2) if grades else None
    level = (
        "الماس" if average is not None and average >= 19 else
        "طلایی" if average is not None and average >= 17 else
        "نقره‌ای" if average is not None and average >= 14 else
        "برنزی" if average is not None else "تعیین نشده"
    )

    return render("کارنامه", """
    <div class="hero"><h1>کارنامه دانش‌آموز</h1>
    <p>{{ student.full_name }}</p></div>
    <div class="grid">
    <div class="stat"><strong>{{ average if average is not none else '—' }}</strong><span>میانگین</span></div>
    <div class="stat"><strong>{{ level }}</strong><span>سطح آموزشی</span></div>
    <div class="stat"><strong>{{ grades|length }}</strong><span>تعداد نمرات</span></div>
    </div>
    <div class="card"><h2>نمرات</h2>
    <table><tr><th>درس</th><th>نمره</th><th>توضیحات</th><th>تاریخ</th></tr>
    {% for x in grades %}<tr><td>{{ x.subject }}</td><td>{{ x.score }}</td>
    <td>{{ x.note or '—' }}</td><td>{{ x.created_at }}</td></tr>
    {% else %}<tr><td colspan="4">نمره‌ای ثبت نشده است.</td></tr>{% endfor %}
    </table></div>
    <div class="card"><h2>حضور و غیاب</h2>
    <table><tr><th>تاریخ</th><th>وضعیت</th><th>توضیحات</th></tr>
    {% for x in attendance %}<tr><td>{{ x.day }}</td><td>{{ x.status }}</td>
    <td>{{ x.note or '—' }}</td></tr>
    {% else %}<tr><td colspan="3">موردی ثبت نشده است.</td></tr>{% endfor %}
    </table></div>
    """, student=student, grades=grades, attendance=attendance,
    average=average, level=level)


@app.route("/report/<int:student_id>")
@login_required("admin", "teacher", "supervisor", "parent")
def student_report(student_id):
    u = get_user()
    if u["role"] == "parent" and u["student_id"] != student_id:
        abort(403)
    return report(student_id)


@app.route("/my-report")
@login_required("student")
def my_report():
    return report(get_user()["id"])


# ---------------- اخبار ----------------

def news_html():
    items = db().execute(
        """SELECT n.*,u.full_name FROM news n
        JOIN users u ON u.id=n.author_id ORDER BY n.id DESC LIMIT 30"""
    ).fetchall()
    return render_template_string("""
    <div class="card"><h2>اخبار و اطلاعیه‌های مدرسه</h2>
    {% for n in items %}
    <article style="border-bottom:1px solid #eee;padding:12px 0">
    <h3>{{ n.title }}</h3><p>{{ n.body }}</p>
    <small class="muted">{{ n.full_name }} | {{ n.created_at }}</small>
    </article>
    {% else %}<p>هنوز خبری منتشر نشده است.</p>{% endfor %}
    </div>
    """, items=items)


@app.route("/news", methods=["GET", "POST"])
@login_required("admin")
def news_page():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        if title and body:
            db().execute(
                "INSERT INTO news(author_id,title,body) VALUES(?,?,?)",
                (get_user()["id"], title, body)
            )
            db().commit()
            flash("خبر منتشر شد.")
        else:
            flash("عنوان و متن خبر را وارد کن.")
        return redirect(url_for("news_page"))

    return render("اخبار", """
    <div class="card"><h2>انتشار خبر</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>عنوان</label><input name="title" required>
    <label>متن خبر</label><textarea name="body" required></textarea>
    <button>انتشار</button>
    </form></div>
    {{ news|safe }}
    """, news=news_html())


# ---------------- داشبورد ----------------

@app.route("/dashboard")
@login_required()
def dashboard():
    u = get_user()
    conn = db()

    if u["role"] == "admin":
        counts = {
            ROLES[r]: conn.execute(
                "SELECT COUNT(*) FROM users WHERE role=?", (r,)
            ).fetchone()[0]
            for r in ROLES
        }
        return render("پنل مدیریت", """
        <div class="hero"><h1>پنل مدیریت مدرسه</h1>
        <p>خوش آمدی، {{ u.full_name }}</p></div>
        <div class="grid">
        {% for k,v in counts.items() %}
        <div class="stat"><strong>{{ v }}</strong><span>{{ k }}</span></div>
        {% endfor %}
        </div>
        <div class="grid" style="margin-top:18px">
        <div class="card"><h2>مدیریت کاربران</h2>
        <a class="btn" href="{{ url_for('users') }}">ورود</a></div>
        <div class="card"><h2>کدهای معلم</h2>
        <a class="btn gold" href="{{ url_for('codes') }}">ورود</a></div>
        <div class="card"><h2>اخبار</h2>
        <a class="btn" href="{{ url_for('news_page') }}">ورود</a></div>
        <div class="card"><h2>کد ناظم</h2><a class="btn" href="{{url_for('supervisor_codes')}}">ساخت کد</a></div>
        <div class="card"><h2>مدیریت آزمون</h2><a class="btn" href="{{url_for('exam_admin')}}">مدیریت سؤال‌ها</a></div>
        <div class="card"><h2>کلاس آنلاین</h2><a class="btn" href="{{url_for('classrooms')}}">اتاق‌ها</a></div>
        </div>{{ news|safe }}
        """, u=u, counts=counts, news=news_html())

    if u["role"] == "student":
        return redirect(url_for("my_report"))

    if u["role"] == "parent":
        if not u["student_id"]:
            return render("پنل والدین", """
            <div class="card"><h2>هنوز دانش‌آموزی متصل نشده است.</h2>
            <p>با مدیر مدرسه تماس بگیر.</p></div>""")
        return redirect(url_for("student_report", student_id=u["student_id"]))

    students = conn.execute(
        "SELECT id,full_name,username FROM users WHERE role='student' ORDER BY full_name"
    ).fetchall()

    return render("پنل آموزشی", """
    <div class="hero"><h1>پنل {{ role_name }}</h1>
    <p>خوش آمدی، {{ u.full_name }}</p></div>
    <div class="grid">
    <div class="card"><h2>ثبت نمره</h2>
    <form method="post" action="{{ url_for('add_grade') }}">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>دانش‌آموز</label><select name="student_id" required>
    {% for s in students %}<option value="{{ s.id }}">{{ s.full_name }}</option>{% endfor %}
    </select>
    <label>درس</label><input name="subject" required>
    <label>نمره از ۲۰</label><input name="score" type="number" min="0" max="20" step="0.25" required>
    <label>توضیحات</label><textarea name="note"></textarea>
    <button>ثبت نمره</button></form></div>
    <div class="card"><h2>ثبت حضور و غیاب</h2>
    <form method="post" action="{{ url_for('add_attendance') }}">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>دانش‌آموز</label><select name="student_id" required>
    {% for s in students %}<option value="{{ s.id }}">{{ s.full_name }}</option>{% endfor %}
    </select>
    <label>تاریخ</label><input type="date" name="day" value="{{ today }}" required>
    <label>وضعیت</label><select name="status">
    <option>حاضر</option><option>غایب</option><option>تأخیر</option>
    <option>غیبت موجه</option><option>غیبت غیرموجه</option>
    </select>
    <label>توضیحات</label><textarea name="note"></textarea>
    <button>ثبت حضور و غیاب</button></form></div>
    </div>
    <div class="card"><h2>فهرست دانش‌آموزان</h2>
    <table><tr><th>نام</th><th>نام کاربری</th><th>کارنامه</th></tr>
    {% for s in students %}
    <tr><td>{{ s.full_name }}</td><td>{{ s.username }}</td>
    <td><a href="{{ url_for('student_report',student_id=s.id) }}">مشاهده</a></td></tr>
    {% endfor %}</table></div>
    {{ news|safe }}
    """, u=u, role_name=ROLES[u["role"]], students=students, news=news_html())



# ---------------- اتاق‌های کلاس آنلاین و آزمون یکپارچه ----------------
ROOMS = {
    "grade7": {"title":"اتاق پایه هفتم", "grade":7, "section":None},
    "grade8": {"title":"اتاق پایه هشتم", "grade":8, "section":None},
    "grade9_1": {"title":"اتاق پایه نهم - کلاس ۱", "grade":9, "section":"1"},
    "grade9_2": {"title":"اتاق پایه نهم - کلاس ۲", "grade":9, "section":"2"},
    "grade9_all": {"title":"اتاق مشترک نهم ۱ و ۲", "grade":9, "section":"all"},
}

def room_allowed(u, key):
    if u["role"] in ("admin", "supervisor"): return True
    if u["role"] == "student":
        r=ROOMS[key]
        if u["grade"] != r["grade"]: return False
        return r["section"] in (None,"all") or u["section"] == r["section"]
    if u["role"] == "parent":
        if not u["student_id"]: return False
        child=db().execute("SELECT grade,section FROM users WHERE id=?",(u["student_id"],)).fetchone()
        if not child or child["grade"] != ROOMS[key]["grade"]: return False
        return ROOMS[key]["section"] in (None,"all") or child["section"] == ROOMS[key]["section"]
    # Teachers can access rooms; role-level access can be further restricted by admin.
    return u["role"] == "teacher"

@app.route("/setup", methods=["GET","POST"])
def setup_admin():
    exists=db().execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone()
    if exists: abort(404)
    if request.method=="POST":
        name=request.form.get("full_name","").strip(); username=request.form.get("username","").strip(); password=request.form.get("password",""); phone=normalize_phone(request.form.get("phone",""))
        if not name or not username or not phone or len(password)<12: flash("رمز باید دست‌کم ۱۲ نویسه باشد.")
        else:
            try:
                db().execute("INSERT INTO users(username,password,full_name,phone,role) VALUES(?,?,?,?, 'admin')",(username,generate_password_hash(password),name,phone)); db().commit(); flash("مدیر اصلی ساخته شد؛ اکنون وارد شوید."); return redirect(url_for("login"))
            except sqlite3.IntegrityError: flash("نام کاربری تکراری است.")
    return render("راه‌اندازی مدیر اصلی", """<div class='card'><h2>ساخت مدیر اصلی</h2><p>این صفحه فقط تا پیش از ساخت اولین مدیر فعال است.</p><form method='post'><input type='hidden' name='csrf' value='{{ csrf }}'><label>نام کامل</label><input name='full_name' required><label>نام کاربری</label><input name='username' required><label>شماره موبایل</label><input name='phone' type='tel' required><label>رمز قوی (حداقل ۱۲ نویسه)</label><input name='password' type='password' minlength='12' required><button>ساخت مدیر اصلی</button></form></div>""")

@app.route("/supervisor-register", methods=["GET","POST"])
def supervisor_register():
    if request.method=="POST":
        f=request.form; code=f.get("code","").strip(); name=f.get("full_name","").strip(); username=f.get("username","").strip(); password=f.get("password",""); phone=normalize_phone(f.get("phone",""))
        row=db().execute("SELECT * FROM supervisor_codes WHERE code=? AND used=0",(code,)).fetchone()
        if not row or not name or not username or not phone or len(password)<10: flash("کد یا اطلاعات ثبت‌نام معتبر نیست.")
        else:
            try:
                db().execute("INSERT INTO users(username,password,full_name,phone,role) VALUES(?,?,?,?,'supervisor')",(username,generate_password_hash(password),name,phone)); db().execute("UPDATE supervisor_codes SET used=1 WHERE id=?",(row["id"],)); db().commit(); flash("ثبت‌نام ناظم انجام شد."); return redirect(url_for("login"))
            except sqlite3.IntegrityError: flash("نام کاربری تکراری است.")
    return render("ثبت‌نام ناظم", """<div class='card'><h2>ثبت‌نام ناظم</h2><form method='post'><input type='hidden' name='csrf' value='{{ csrf }}'><label>نام کامل</label><input name='full_name' required><label>نام کاربری</label><input name='username' required><label>شماره موبایل</label><input name='phone' type='tel' required><label>رمز عبور</label><input name='password' type='password' minlength='10' required><label>کد ناظم</label><input name='code' required><button>ثبت‌نام</button></form></div>""")

@app.route("/supervisor-codes", methods=["GET","POST"])
@login_required("admin")
def supervisor_codes():
    if request.method=="POST":
        code=secrets.token_urlsafe(12); db().execute("INSERT INTO supervisor_codes(code) VALUES(?)",(code,)); db().commit(); flash("کد یک‌بارمصرف: "+code)
    items=db().execute("SELECT * FROM supervisor_codes ORDER BY id DESC").fetchall()
    return render("کدهای ناظم", """<div class='card'><h2>ساخت کد ناظم</h2><form method='post'><input type='hidden' name='csrf' value='{{ csrf }}'><button>ساخت کد</button></form></div><div class='card'><h2>کدها</h2>{% for x in items %}<p dir='ltr'>{{x.code}} — {{'مصرف‌شده' if x.used else 'فعال'}}</p>{% endfor %}</div>""",items=items)

@app.route("/classrooms")
@login_required()
def classrooms():
    u=get_user(); available=[(k,v) for k,v in ROOMS.items() if room_allowed(u,k)]
    return render("اتاق‌های کلاس آنلاین", """<div class='hero'><h1>پنج اتاق کلاس آنلاین</h1><p>ورود دانش‌آموز بر اساس پایه و کلاس ثبت‌شده در حساب کاربری کنترل می‌شود.</p></div><div class='grid'>{% for k,r in rooms %}<div class='card'><h2>{{r.title}}</h2><p class='muted'>دسترسی محدود به دانش‌آموزان مجاز این اتاق</p><a class='btn' href='{{url_for("classroom",key=k)}}'>ورود به اتاق</a></div>{% else %}<div class='card'>برای حسابت اتاقی تعریف نشده؛ پایه و کلاس را از مدیر مدرسه بخواه.</div>{% endfor %}</div>""",rooms=available)

@app.route("/classroom/<key>")
@login_required()
def classroom(key):
    if key not in ROOMS: abort(404)
    u=get_user()
    if not room_allowed(u,key): abort(403)
    room=ROOMS[key]
    board=db().execute("SELECT state FROM room_board WHERE room=?",(key,)).fetchone()
    state=board["state"] if board else "[]"
    imgs=db().execute("SELECT filename FROM room_images WHERE room=? ORDER BY id",(key,)).fetchall()
    chat=db().execute("SELECT c.message,c.created_at,u.full_name FROM room_chat c JOIN users u ON u.id=c.user_id WHERE c.room=? ORDER BY c.id DESC LIMIT 30",(key,)).fetchall()
    can_teach=u["role"] in ("admin","teacher","supervisor")
    return render(room["title"], r"""<div class="hero"><h1>{{room.title}}</h1><p>تخته تعاملی، بارگذاری تصویر و گفت‌وگوی کلاسی</p></div>
    <div class="card"><p class="muted">تخته برای کاربران مجاز این اتاق ذخیره می‌شود. ابزار صدا/تصویر در این نسخه پیش‌نمایش دستگاه است؛ تماس زنده چندنفره پس از اتصال سرویس WebRTC/SFU فعال می‌شود.</p>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px"><button type="button" onclick="setTool('pen')">قلم</button><button type="button" onclick="setTool('erase')">پاک‌کن</button><input id="color" type="color" value="#174d37" style="width:55px;margin:0"><button type="button" onclick="clearBoard()">پاک‌کردن تخته</button><label class="btn gray" for="imageFile">بارگذاری تصویر</label><input id="imageFile" type="file" accept="image/png,image/jpeg,image/webp" hidden></div>
    <canvas id="board" width="1200" height="650" style="width:100%;height:auto;background:white;border:1px solid #ccd8ce;border-radius:12px;touch-action:none"></canvas>
    <div id="boardImages">{% for im in imgs %}<img src="{{url_for('uploaded_image',filename=im.filename)}}" style="max-width:180px;max-height:140px;margin:8px;border-radius:8px">{% endfor %}</div>
    </div><div class="grid"><div class="card"><h2>صدا و تصویر</h2><video id="localVideo" autoplay muted playsinline style="width:100%;background:#17251d;border-radius:10px"></video><div style="display:flex;gap:8px;flex-wrap:wrap"><button onclick="startMedia()">فعال‌کردن دوربین و میکروفن</button><button class="gray" onclick="stopMedia()">خاموش‌کردن</button></div><p id="mediaStatus" class="muted">برای اجازه مرورگر، دکمه را بزن.</p></div>
    <div class="card"><h2>گفت‌وگوی اتاق</h2><div id="chatLog" style="height:230px;overflow:auto">{% for c in chat|reverse %}<p><b>{{c.full_name}}:</b> {{c.message}}</p>{% endfor %}</div><form id="chatForm"><input id="chatMessage" maxlength="500" placeholder="پیام..." required><button>ارسال</button></form></div></div>
    <script>
    const ROOM={{key|tojson}}, CSRF={{csrf|tojson}}, CAN_EDIT={{can_teach|tojson}}; const canvas=document.getElementById('board'),ctx=canvas.getContext('2d'); let drawing=false,tool='pen',last=null,stream=null,dirty=false;
    function setTool(t){tool=t} function point(e){let r=canvas.getBoundingClientRect();return {x:(e.clientX-r.left)*canvas.width/r.width,y:(e.clientY-r.top)*canvas.height/r.height}}
    canvas.addEventListener('pointerdown',e=>{if(!CAN_EDIT)return; drawing=true;last=point(e);canvas.setPointerCapture(e.pointerId)});
    canvas.addEventListener('pointermove',e=>{if(!drawing||!CAN_EDIT)return;let p=point(e);ctx.beginPath();ctx.moveTo(last.x,last.y);ctx.lineTo(p.x,p.y);ctx.lineWidth=tool==='erase'?28:4;ctx.lineCap='round';ctx.strokeStyle=tool==='erase'?'#ffffff':document.getElementById('color').value;ctx.stroke();last=p;dirty=true});
    canvas.addEventListener('pointerup',()=>{drawing=false;if(dirty)saveBoard()});
    function clearBoard(){if(!CAN_EDIT)return;ctx.clearRect(0,0,canvas.width,canvas.height);saveBoard()}
    async function saveBoard(){dirty=false;await fetch('/api/board/'+ROOM,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':CSRF},body:JSON.stringify({image:canvas.toDataURL('image/png')})})}
    async function loadBoard(){let r=await fetch('/api/board/'+ROOM);let d=await r.json();if(d.image){let im=new Image();im.onload=()=>ctx.drawImage(im,0,0);im.src=d.image}}
    document.getElementById('imageFile').addEventListener('change',async e=>{if(!CAN_EDIT)return;let f=e.target.files[0];if(!f)return;let fd=new FormData();fd.append('image',f);fd.append('csrf',CSRF);let r=await fetch('/api/image/'+ROOM,{method:'POST',body:fd});let d=await r.json();if(d.url){let im=new Image();im.onload=()=>{ctx.drawImage(im,30,30,Math.min(500,im.width),Math.min(350,im.height));saveBoard()};im.src=d.url;document.getElementById('boardImages').insertAdjacentHTML('beforeend',`<img src="${d.url}" style="max-width:180px;max-height:140px;margin:8px">`)}});
    async function startMedia(){try{stream=await navigator.mediaDevices.getUserMedia({video:true,audio:true});document.getElementById('localVideo').srcObject=stream;document.getElementById('mediaStatus').textContent='پیش‌نمایش محلی فعال است؛ برای تماس زنده چندنفره باید سرویس ارتباطی نصب و پیکربندی شود.'}catch(e){document.getElementById('mediaStatus').textContent='دسترسی دوربین/میکروفن داده نشد یا دستگاه در دسترس نیست.'}}
    function stopMedia(){if(stream)stream.getTracks().forEach(t=>t.stop());stream=null;document.getElementById('localVideo').srcObject=null}
    async function refreshChat(){let r=await fetch('/api/chat/'+ROOM);let d=await r.json();document.getElementById('chatLog').innerHTML=d.messages.map(x=>`<p><b>${esc(x.name)}:</b> ${esc(x.message)}</p>`).join('');}
    function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
    document.getElementById('chatForm').addEventListener('submit',async e=>{e.preventDefault();let m=document.getElementById('chatMessage').value;await fetch('/api/chat/'+ROOM,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':CSRF},body:JSON.stringify({message:m})});document.getElementById('chatMessage').value='';refreshChat()});
    loadBoard();setInterval(refreshChat,3500);setInterval(async()=>{let r=await fetch('/api/board/'+ROOM);let d=await r.json();if(d.updated&&d.updated!==window.lastBoardUpdate&&!drawing){window.lastBoardUpdate=d.updated;if(d.image){let im=new Image();im.onload=()=>ctx.drawImage(im,0,0);im.src=d.image}}},5000);
    </script>""", room=room,key=key,csrf=session["csrf"],can_teach=can_teach,imgs=imgs,chat=chat)

@app.get("/api/board/<key>")
@login_required()
def api_board_get(key):
    if key not in ROOMS or not room_allowed(get_user(),key): abort(403)
    row=db().execute("SELECT state,updated_at FROM room_board WHERE room=?",(key,)).fetchone()
    return {"image":row["state"] if row and row["state"] != "[]" else "", "updated":row["updated_at"] if row else ""}

@app.post("/api/board/<key>")
@login_required("admin","teacher","supervisor")
def api_board_save(key):
    if key not in ROOMS or not room_allowed(get_user(),key): abort(403)
    data=request.get_json(silent=True) or {}; img=data.get("image","")
    if not isinstance(img,str) or not img.startswith("data:image/png;base64,") or len(img)>5_500_000: abort(400)
    db().execute("INSERT INTO room_board(room,state,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(room) DO UPDATE SET state=excluded.state,updated_at=CURRENT_TIMESTAMP",(key,img));db().commit();return {"ok":True}

@app.get("/api/chat/<key>")
@login_required()
def api_chat_get(key):
    if key not in ROOMS or not room_allowed(get_user(),key): abort(403)
    rows=db().execute("SELECT u.full_name name,c.message FROM room_chat c JOIN users u ON u.id=c.user_id WHERE c.room=? ORDER BY c.id DESC LIMIT 40",(key,)).fetchall()
    return {"messages":[dict(x) for x in reversed(rows)]}

@app.post("/api/chat/<key>")
@login_required()
def api_chat_send(key):
    if key not in ROOMS or not room_allowed(get_user(),key): abort(403)
    data=request.get_json(silent=True) or {}; msg=str(data.get("message","")).strip()[:500]
    if not msg: abort(400)
    db().execute("INSERT INTO room_chat(room,user_id,message) VALUES(?,?,?)",(key,get_user()["id"],msg));db().commit();return {"ok":True}

@app.post("/api/image/<key>")
@login_required("admin","teacher","supervisor")
def api_image_upload(key):
    if key not in ROOMS or not room_allowed(get_user(),key): abort(403)
    f=request.files.get("image")
    if not f or "." not in f.filename: abort(400)
    ext=f.filename.rsplit(".",1)[1].lower()
    if ext not in ALLOWED_IMAGES: abort(400)
    name=secrets.token_hex(16)+"."+ext; f.save(os.path.join(UPLOAD_DIR,name))
    db().execute("INSERT INTO room_images(room,user_id,filename) VALUES(?,?,?)",(key,get_user()["id"],name));db().commit()
    return {"url":url_for("uploaded_image",filename=name)}

@app.get("/uploads/<filename>")
@login_required()
def uploaded_image(filename):
    from flask import send_from_directory
    row=db().execute("SELECT room FROM room_images WHERE filename=?",(filename,)).fetchone()
    if not row or not room_allowed(get_user(),row["room"]): abort(404)
    return send_from_directory(UPLOAD_DIR,filename,as_attachment=False)

@app.route("/exams")
@login_required()
def exam_home():
    u=get_user(); grade=u["grade"] if u["role"]=="student" else None
    if u["role"]=="student" and not grade: return render("آزمون‌ها","<div class='card'>پایه حساب شما توسط مدیر مشخص نشده است.</div>")
    subjects=db().execute("SELECT DISTINCT grade,subject FROM school_questions WHERE (? IS NULL OR grade=?) ORDER BY grade,subject",(grade,grade)).fetchall()
    return render("آزمون‌های مدرسه", """<div class='hero'><h1>آزمون‌های یکپارچه مدرسه</h1><p>آزمون‌ها با حساب دانش‌آموز ثبت می‌شوند.</p></div><div class='card'><h2>انتخاب درس</h2>{% for s in subjects %}<p>پایه {{s.grade}} — {{s.subject}} <a class='btn' href='{{url_for("take_exam",grade=s.grade,subject=s.subject)}}'>شروع آزمون</a></p>{% else %}<p>هنوز پرسشی توسط مدیر اضافه نشده است.</p>{% endfor %}</div>""",subjects=subjects)

@app.route("/exam/<int:grade>/<path:subject>",methods=["GET","POST"])
@login_required("student")
def take_exam(grade,subject):
    u=get_user()
    if u["grade"]!=grade: abort(403)
    qs=db().execute("SELECT * FROM school_questions WHERE grade=? AND subject=? ORDER BY RANDOM() LIMIT 10",(grade,subject)).fetchall()
    if not qs: abort(404)
    if request.method=="POST":
        correct=0; answers={}
        for q in qs:
            a=request.form.get(str(q["id"]),"")[:200];answers[str(q["id"])]=a
            if secrets.compare_digest(a,q["answer"]):correct+=1
        score=round(20*correct/len(qs),2)
        db().execute("INSERT INTO school_attempts(student_id,question_ids,answers,score) VALUES(?,?,?,?)",(u["id"],str([q["id"] for q in qs]),__import__('json').dumps(answers,ensure_ascii=False),score));db().commit()
        return render("نتیجه آزمون",f"<div class='card'><h2>نتیجه آزمون</h2><p>نمره: {score} از ۲۰</p><p>پاسخ درست: {correct} از {len(qs)}</p></div>")
    import json
    return render("آزمون", """<div class='card'><h2>آزمون {{subject}} — پایه {{grade}}</h2><form method='post'><input type='hidden' name='csrf' value='{{csrf}}'>{% for q in qs %}<h3>{{loop.index}}. {{q.prompt}}</h3>{% for opt in q.options %}<label style='display:block'><input style='width:auto' type='radio' name='{{q.id}}' value='{{opt}}' required>{{opt}}</label>{% endfor %}{% endfor %}<button>ثبت و پایان آزمون</button></form></div>""",subject=subject,grade=grade,qs=[dict(q,options=__import__('json').loads(q["options"])) for q in qs],csrf=session["csrf"])

@app.route("/exam-admin",methods=["GET","POST"])
@login_required("admin")
def exam_admin():
    if request.method=="POST":
        f=request.form; opts=[x.strip() for x in f.get("options","").splitlines() if x.strip()]; grade=int(f.get("grade",0)); ans=f.get("answer","").strip()
        if grade not in (7,8,9) or not f.get("subject","").strip() or not f.get("prompt","").strip() or len(opts)<2 or ans not in opts: flash("اطلاعات سؤال معتبر نیست.")
        else: db().execute("INSERT INTO school_questions(grade,subject,prompt,options,answer,explanation) VALUES(?,?,?,?,?,?)",(grade,f["subject"].strip(),f["prompt"].strip(),__import__('json').dumps(opts,ensure_ascii=False),ans,f.get("explanation","")[:1000]));db().commit();flash("سؤال ثبت شد.")
    rows=db().execute("SELECT id,grade,subject,prompt FROM school_questions ORDER BY id DESC").fetchall()
    return render("مدیریت آزمون", """<div class='card'><h2>افزودن سؤال چهارگزینه‌ای</h2><form method='post'><input type='hidden' name='csrf' value='{{csrf}}'><label>پایه</label><select name='grade'><option>7</option><option>8</option><option>9</option></select><label>درس</label><input name='subject' required><label>متن سؤال</label><textarea name='prompt' required></textarea><label>گزینه‌ها (هر خط یک گزینه)</label><textarea name='options' required></textarea><label>پاسخ درست (عین یکی از گزینه‌ها)</label><input name='answer' required><label>توضیح پاسخ</label><textarea name='explanation'></textarea><button>ذخیره سؤال</button></form></div><div class='card'><h2>سؤال‌های ثبت‌شده: {{rows|length}}</h2>{% for q in rows %}<p>پایه {{q.grade}} | {{q.subject}} | {{q.prompt}}</p>{% endfor %}</div>""",rows=rows,csrf=session["csrf"])

# Public visitor mode: mock data only, no real records and no write operations.
@app.route("/visitor")
def visitor():
    return render("بازدیدکننده (نمایشی)", """<div class='hero'><h1>محیط نمایشی سامانه</h1><p>این اطلاعات ساختگی است و هیچ داده واقعی دانش‌آموزان نمایش داده نمی‌شود.</p></div><div class='grid'>{% for x in panels %}<div class='card'><h2>{{x}}</h2><p>نمونه اطلاعات نمایشی</p><button disabled>عملیات غیرفعال</button></div>{% endfor %}</div><a class='btn' href='{{url_for("classrooms_demo")}}'>نمایش اتاق‌ها</a> <a class='btn gray' href='{{url_for("login")}}'>ورود اعضا</a>""",panels=["مدیر اصلی","دانش‌آموز","والدین","معلم","ناظم","کلاس آنلاین","آزمون"])

@app.route("/visitor/classrooms")
def classrooms_demo():
    return render("نمایش اتاق‌ها", """<div class='card'><h2>پنج اتاق (نمایشی و فقط خواندنی)</h2>{% for r in rooms %}<p>{{r}}</p>{% endfor %}<p>برای حفظ حریم خصوصی، محتوای واقعی کلاس‌ها نمایش داده نمی‌شود.</p></div>""",rooms=[r["title"] for r in ROOMS.values()])


# ---------------- امکانات تکمیلی آموزشی ----------------
def init_features_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys=ON")
    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    if "disabled" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS teacher_subjects(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      teacher_id INTEGER NOT NULL REFERENCES users(id),
      grade INTEGER NOT NULL CHECK(grade IN (7,8,9)),
      subject TEXT NOT NULL,
      UNIQUE(teacher_id,grade,subject)
    );
    CREATE TABLE IF NOT EXISTS subject_rooms(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      grade INTEGER NOT NULL CHECK(grade IN (7,8,9)),
      subject TEXT NOT NULL,
      teacher_id INTEGER NOT NULL REFERENCES users(id),
      helper_id INTEGER REFERENCES users(id),
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(grade,subject)
    );
    CREATE TABLE IF NOT EXISTS subject_messages(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      room_id INTEGER NOT NULL REFERENCES subject_rooms(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id),
      body TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS direct_messages(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id INTEGER NOT NULL REFERENCES users(id),
      receiver_id INTEGER NOT NULL REFERENCES users(id),
      body TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS assignments(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      room_id INTEGER NOT NULL REFERENCES subject_rooms(id) ON DELETE CASCADE,
      teacher_id INTEGER NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      due_date TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS submissions(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      assignment_id INTEGER NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
      student_id INTEGER NOT NULL REFERENCES users(id),
      body TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(assignment_id,student_id)
    );
    CREATE INDEX IF NOT EXISTS idx_subject_messages_room ON subject_messages(room_id,id);
    CREATE INDEX IF NOT EXISTS idx_direct_messages_pair ON direct_messages(sender_id,receiver_id,id);
    """)
    conn.commit()
    conn.close()


def feature_room_access(user, room):
    if not user or not room:
        return False
    if user["role"] in ("admin", "supervisor"):
        return True
    if user["role"] == "teacher":
        return user["id"] == room["teacher_id"]
    if user["role"] == "student":
        return user["grade"] == room["grade"] or user["id"] == room["helper_id"]
    return False


def feature_room(room_id):
    return db().execute("SELECT * FROM subject_rooms WHERE id=?", (room_id,)).fetchone()


@app.route("/teacher/subjects", methods=["GET", "POST"])
@login_required("teacher")
def teacher_subjects_page():
    u = get_user()
    if request.method == "POST":
        grade = request.form.get("grade", type=int)
        subject = request.form.get("subject", "").strip()[:80]
        if grade not in (7, 8, 9) or not subject:
            flash("پایه یا نام درس معتبر نیست.")
        else:
            db().execute("INSERT OR IGNORE INTO teacher_subjects(teacher_id,grade,subject) VALUES(?,?,?)", (u["id"], grade, subject))
            db().commit()
            flash("درس به فهرست شما اضافه شد.")
        return redirect(url_for("teacher_subjects_page"))
    rows = db().execute("SELECT * FROM teacher_subjects WHERE teacher_id=? ORDER BY grade,subject", (u["id"],)).fetchall()
    return render("درس‌های من", """<div class='card'><h2>افزودن درس و پایه</h2><form method='post'><input type='hidden' name='csrf' value='{{csrf}}'><label>پایه</label><select name='grade'><option value='7'>هفتم</option><option value='8'>هشتم</option><option value='9'>نهم</option></select><label>نام درس</label><input name='subject' maxlength='80' required><button>افزودن</button></form></div><div class='card'><h2>درس‌های ثبت‌شده</h2>{% for x in rows %}<p>پایه {{x.grade}} — {{x.subject}} <form method='post' action='{{url_for("remove_teacher_subject",subject_id=x.id)}}' style='display:inline'><input type='hidden' name='csrf' value='{{csrf}}'><button class='gray'>حذف</button></form></p>{% else %}<p>هنوز درسی ثبت نشده است.</p>{% endfor %}</div>""", rows=rows, csrf=session["csrf"])


@app.post("/teacher/subjects/<int:subject_id>/remove")
@login_required("teacher")
def remove_teacher_subject(subject_id):
    db().execute("DELETE FROM teacher_subjects WHERE id=? AND teacher_id=?", (subject_id, get_user()["id"]))
    db().commit()
    flash("درس حذف شد.")
    return redirect(url_for("teacher_subjects_page"))


@app.route("/subject-rooms", methods=["GET", "POST"])
@login_required("admin", "teacher", "supervisor")
def subject_rooms_page():
    u = get_user()
    if request.method == "POST":
        if u["role"] == "teacher":
            teacher_id = u["id"]
        elif u["role"] == "admin":
            teacher_id = request.form.get("teacher_id", type=int)
        else:
            abort(403)
        grade = request.form.get("grade", type=int)
        subject = request.form.get("subject", "").strip()[:80]
        valid = grade in (7,8,9) and subject and teacher_id and db().execute("SELECT 1 FROM users WHERE id=? AND role='teacher' AND disabled=0", (teacher_id,)).fetchone()
        allowed = valid and db().execute("SELECT 1 FROM teacher_subjects WHERE teacher_id=? AND grade=? AND subject=?", (teacher_id,grade,subject)).fetchone()
        if not allowed:
            flash("معلم باید این درس را برای همین پایه ثبت کرده باشد.")
        else:
            try:
                db().execute("INSERT INTO subject_rooms(grade,subject,teacher_id) VALUES(?,?,?)", (grade,subject,teacher_id))
                db().commit()
                flash("کانال درسی ساخته شد.")
            except sqlite3.IntegrityError:
                flash("برای این درس و پایه کانال وجود دارد.")
        return redirect(url_for("subject_rooms_page"))
    if u["role"] == "teacher":
        subjects = db().execute("SELECT grade,subject FROM teacher_subjects WHERE teacher_id=? ORDER BY grade,subject", (u["id"],)).fetchall()
        rooms = db().execute("SELECT r.*,u.full_name teacher_name FROM subject_rooms r JOIN users u ON u.id=r.teacher_id WHERE r.teacher_id=? ORDER BY r.grade,r.subject", (u["id"],)).fetchall()
    else:
        subjects = []
        rooms = db().execute("SELECT r.*,u.full_name teacher_name FROM subject_rooms r JOIN users u ON u.id=r.teacher_id ORDER BY r.grade,r.subject").fetchall()
    teachers = db().execute("SELECT id,full_name FROM users WHERE role='teacher' AND disabled=0 ORDER BY full_name").fetchall()
    return render("کانال‌های درسی", """<div class='card'><h2>ساخت کانال درسی</h2>{% if user.role=='teacher' or user.role=='admin' %}<form method='post'><input type='hidden' name='csrf' value='{{csrf}}'>{% if user.role=='admin' %}<label>معلم</label><select name='teacher_id' required>{% for t in teachers %}<option value='{{t.id}}'>{{t.full_name}}</option>{% endfor %}</select>{% endif %}<label>پایه</label><select name='grade'><option value='7'>هفتم</option><option value='8'>هشتم</option><option value='9'>نهم</option></select><label>درس (عیناً مطابق درس ثبت‌شده)</label><input name='subject' required><button>ساخت کانال</button></form>{% else %}<p>ناظم می‌تواند کانال‌ها را مشاهده کند.</p>{% endif %}</div><div class='card'><h2>فهرست کانال‌ها</h2>{% for r in rooms %}<p>پایه {{r.grade}} — {{r.subject}} | معلم: {{r.teacher_name}} <a class='btn' href='{{url_for("subject_room_page",room_id=r.id)}}'>ورود</a>{% if user.role=='admin' %}<a class='btn gray' href='{{url_for("set_subject_helper",room_id=r.id)}}'>انتخاب کمک‌دانش‌آموز</a>{% endif %}</p>{% else %}<p>کانالی ساخته نشده است.</p>{% endfor %}</div>""", subjects=subjects, rooms=rooms, teachers=teachers, csrf=session["csrf"])


@app.route("/subject-room/<int:room_id>/helper", methods=["GET", "POST"])
@login_required("admin")
def set_subject_helper(room_id):
    room = feature_room(room_id)
    if not room: abort(404)
    if request.method == "POST":
        sid = request.form.get("student_id", type=int)
        student = db().execute("SELECT id FROM users WHERE id=? AND role='student' AND grade=? AND disabled=0", (sid,room["grade"])).fetchone() if sid else None
        if sid and not student:
            flash("کمک‌دانش‌آموز باید حساب فعال و هم‌پایه داشته باشد.")
        else:
            db().execute("UPDATE subject_rooms SET helper_id=? WHERE id=?", (sid,room_id))
            db().commit()
            flash("کمک‌دانش‌آموز ذخیره شد.")
            return redirect(url_for("subject_rooms_page"))
    students = db().execute("SELECT id,full_name FROM users WHERE role='student' AND grade=? AND disabled=0 ORDER BY full_name", (room["grade"],)).fetchall()
    return render("انتخاب کمک‌دانش‌آموز", """<div class='card'><h2>کانال {{room.subject}} — پایه {{room.grade}}</h2><form method='post'><input type='hidden' name='csrf' value='{{csrf}}'><label>کمک‌دانش‌آموز (اختیاری)</label><select name='student_id'><option value=''>بدون کمک‌دانش‌آموز</option>{% for s in students %}<option value='{{s.id}}' {% if room.helper_id==s.id %}selected{% endif %}>{{s.full_name}}</option>{% endfor %}</select><button>ذخیره</button></form></div>""", room=room, students=students, csrf=session["csrf"])


@app.route("/subject-room/<int:room_id>", methods=["GET", "POST"])
@login_required()
def subject_room_page(room_id):
    room = feature_room(room_id)
    u = get_user()
    if not room: abort(404)
    if not feature_room_access(u, room): abort(403)
    if request.method == "POST":
        body = request.form.get("body", "").strip()[:2000]
        if body:
            db().execute("INSERT INTO subject_messages(room_id,user_id,body) VALUES(?,?,?)", (room_id,u["id"],body))
            db().commit()
        return redirect(url_for("subject_room_page",room_id=room_id))
    messages = db().execute("SELECT m.body,m.created_at,u.full_name,u.role FROM subject_messages m JOIN users u ON u.id=m.user_id WHERE m.room_id=? ORDER BY m.id DESC LIMIT 100", (room_id,)).fetchall()
    assignments = db().execute("SELECT * FROM assignments WHERE room_id=? ORDER BY id DESC", (room_id,)).fetchall()
    can_assign = u["role"] in ("admin","supervisor") or (u["role"]=="teacher" and u["id"]==room["teacher_id"])
    return render("کانال درسی", """<div class='hero'><h1>{{room.subject}} — پایه {{room.grade}}</h1><p>معلم: {{teacher_name}}</p></div><div class='card'><h2>گفت‌وگوی متنی</h2>{% for m in messages|reverse %}<p><b>{{m.full_name}}:</b> {{m.body}} <small class='muted'>{{m.created_at}}</small></p>{% else %}<p>هنوز پیامی نیست.</p>{% endfor %}<form method='post'><input type='hidden' name='csrf' value='{{csrf}}'><textarea name='body' maxlength='2000' required placeholder='پیام متنی...'></textarea><button>ارسال پیام</button></form><p class='muted'>این کانال فقط پیام متنی دارد؛ برای کمک‌دانش‌آموز امکان پیوست فایل وجود ندارد.</p></div><div class='card'><h2>تکالیف</h2>{% if can_assign %}<form method='post' action='{{url_for("create_assignment",room_id=room.id)}}'><input type='hidden' name='csrf' value='{{csrf}}'><label>عنوان</label><input name='title' required maxlength='150'><label>شرح تکلیف</label><textarea name='body' required></textarea><label>مهلت</label><input type='date' name='due_date'><button>ثبت تکلیف</button></form>{% endif %}{% for a in assignments %}<p><b>{{a.title}}</b> — {{a.due_date or 'بدون مهلت'}}<br>{{a.body}}</p>{% if user.role=='student' %}<form method='post' action='{{url_for("submit_assignment",assignment_id=a.id)}}'><input type='hidden' name='csrf' value='{{csrf}}'><textarea name='body' required placeholder='پاسخ تکلیف'></textarea><button>ارسال پاسخ</button></form>{% endif %}{% if can_assign %}<a class='btn gray' href='{{url_for("assignment_submissions",assignment_id=a.id)}}'>مشاهده پاسخ‌ها</a>{% endif %}<hr>{% endfor %}</div>""", room=room, teacher_name=db().execute("SELECT full_name FROM users WHERE id=?",(room["teacher_id"],)).fetchone()[0], messages=messages, assignments=assignments, can_assign=can_assign, csrf=session["csrf"])


@app.post("/subject-room/<int:room_id>/assignment")
@login_required("teacher","admin","supervisor")
def create_assignment(room_id):
    room=feature_room(room_id); u=get_user()
    if not room or not feature_room_access(u,room): abort(403)
    if u["role"]=="teacher" and u["id"]!=room["teacher_id"]: abort(403)
    title=request.form.get("title","").strip()[:150]; body=request.form.get("body","").strip()[:5000]; due=request.form.get("due_date","").strip() or None
    if not title or not body: flash("عنوان و شرح تکلیف الزامی است.")
    else:
        db().execute("INSERT INTO assignments(room_id,teacher_id,title,body,due_date) VALUES(?,?,?,?,?)",(room_id,u["id"],title,body,due));db().commit();flash("تکلیف ثبت شد.")
    return redirect(url_for("subject_room_page",room_id=room_id))


@app.post("/assignment/<int:assignment_id>/submit")
@login_required("student")
def submit_assignment(assignment_id):
    u=get_user(); row=db().execute("SELECT a.id,r.grade,r.helper_id FROM assignments a JOIN subject_rooms r ON r.id=a.room_id WHERE a.id=?",(assignment_id,)).fetchone()
    if not row or (u["grade"]!=row["grade"] and u["id"]!=row["helper_id"]): abort(403)
    body=request.form.get("body","").strip()[:5000]
    if not body: flash("پاسخ خالی است.")
    else:
        db().execute("INSERT INTO submissions(assignment_id,student_id,body) VALUES(?,?,?) ON CONFLICT(assignment_id,student_id) DO UPDATE SET body=excluded.body,created_at=CURRENT_TIMESTAMP",(assignment_id,u["id"],body));db().commit();flash("پاسخ تکلیف ثبت شد.")
    return redirect(url_for("subject_room_page",room_id=db().execute("SELECT room_id FROM assignments WHERE id=?",(assignment_id,)).fetchone()[0]))


@app.get("/assignment/<int:assignment_id>/submissions")
@login_required("teacher","admin","supervisor")
def assignment_submissions(assignment_id):
    u=get_user(); row=db().execute("SELECT a.*,r.teacher_id FROM assignments a JOIN subject_rooms r ON r.id=a.room_id WHERE a.id=?",(assignment_id,)).fetchone()
    if not row or (u["role"]=="teacher" and u["id"]!=row["teacher_id"]): abort(403)
    rows=db().execute("SELECT s.body,s.created_at,u.full_name FROM submissions s JOIN users u ON u.id=s.student_id WHERE s.assignment_id=? ORDER BY s.created_at DESC",(assignment_id,)).fetchall()
    return render("پاسخ‌های تکلیف", """<div class='card'><h2>{{a.title}}</h2>{% for x in rows %}<p><b>{{x.full_name}}</b> — {{x.created_at}}<br>{{x.body}}</p><hr>{% else %}<p>هنوز پاسخی ثبت نشده است.</p>{% endfor %}</div>""",a=row,rows=rows)


@app.route("/messages", methods=["GET","POST"])
@login_required()
def private_messages():
    u=get_user()
    if request.method=="POST":
        receiver=request.form.get("receiver_id",type=int); body=request.form.get("body","").strip()[:3000]
        target=db().execute("SELECT id,role FROM users WHERE id=? AND disabled=0",(receiver,)).fetchone() if receiver else None
        allowed=False
        if target and body:
            if u["role"] in ("admin","supervisor"):
                allowed=target["role"] in ("teacher","student")
            elif u["role"]=="teacher":
                allowed=target["role"]=="student"
            elif u["role"]=="student":
                allowed=target["role"]=="teacher"
        if allowed:
            db().execute("INSERT INTO direct_messages(sender_id,receiver_id,body) VALUES(?,?,?)",(u["id"],receiver,body));db().commit();flash("پیام خصوصی ارسال شد.")
        else: flash("گیرنده یا متن پیام معتبر نیست.")
        return redirect(url_for("private_messages"))
    if u["role"] in ("admin","supervisor"):
        contacts=db().execute("SELECT id,full_name,role FROM users WHERE role IN ('teacher','student') AND disabled=0 ORDER BY full_name").fetchall()
    elif u["role"]=="teacher":
        contacts=db().execute("SELECT id,full_name,role FROM users WHERE role='student' AND disabled=0 ORDER BY full_name").fetchall()
    elif u["role"]=="student":
        contacts=db().execute("SELECT id,full_name,role FROM users WHERE role='teacher' AND disabled=0 ORDER BY full_name").fetchall()
    else: contacts=[]
    rows=db().execute("SELECT d.*,s.full_name sender_name,r.full_name receiver_name FROM direct_messages d JOIN users s ON s.id=d.sender_id JOIN users r ON r.id=d.receiver_id WHERE d.sender_id=? OR d.receiver_id=? ORDER BY d.id DESC LIMIT 100",(u["id"],u["id"])).fetchall()
    return render("پیام خصوصی", """<div class='card'><h2>ارسال پیام خصوصی</h2><form method='post'><input type='hidden' name='csrf' value='{{csrf}}'><label>گیرنده</label><select name='receiver_id' required>{% for c in contacts %}<option value='{{c.id}}'>{{c.full_name}} — {{roles[c.role]}}</option>{% endfor %}</select><label>متن پیام</label><textarea name='body' maxlength='3000' required></textarea><button>ارسال</button></form></div><div class='card'><h2>پیام‌های شما</h2>{% for m in rows %}<p><b>{{m.sender_name}} ← {{m.receiver_name}}</b> — {{m.created_at}}<br>{{m.body}}</p><hr>{% else %}<p>پیامی ثبت نشده است.</p>{% endfor %}</div>""",contacts=contacts,rows=rows,csrf=session["csrf"],roles=ROLES)


@app.route("/teacher/exam-question", methods=["GET","POST"])
@login_required("teacher")
def teacher_exam_question():
    u=get_user()
    if request.method=="POST":
        grade=request.form.get("grade",type=int); subject=request.form.get("subject","").strip(); prompt=request.form.get("prompt","").strip(); opts=[x.strip() for x in request.form.get("options","").splitlines() if x.strip()]; ans=request.form.get("answer","").strip()
        allowed=db().execute("SELECT 1 FROM teacher_subjects WHERE teacher_id=? AND grade=? AND subject=?",(u["id"],grade,subject)).fetchone()
        if grade not in (7,8,9) or not allowed or not prompt or len(opts)<2 or ans not in opts:
            flash("پایه و درس باید در فهرست درس‌های شما باشد و سؤال/گزینه‌ها کامل باشند.")
        else:
            db().execute("INSERT INTO school_questions(grade,subject,prompt,options,answer,explanation) VALUES(?,?,?,?,?,?)",(grade,subject,prompt,json.dumps(opts,ensure_ascii=False),ans,request.form.get("explanation","")[:1000]));db().commit();flash("سؤال آزمون ثبت شد.")
        return redirect(url_for("teacher_exam_question"))
    subjects=db().execute("SELECT grade,subject FROM teacher_subjects WHERE teacher_id=? ORDER BY grade,subject",(u["id"],)).fetchall()
    return render("ثبت سؤال آزمون", """<div class='card'><h2>ثبت سؤال برای درس‌های خودتان</h2><form method='post'><input type='hidden' name='csrf' value='{{csrf}}'><label>پایه و درس</label><select name='grade_subject' id='gs' required>{% for s in subjects %}<option value='{{s.grade}}|{{s.subject}}'>پایه {{s.grade}} — {{s.subject}}</option>{% endfor %}</select><input type='hidden' name='grade' id='grade'><input type='hidden' name='subject' id='subject'><label>متن سؤال</label><textarea name='prompt' required></textarea><label>گزینه‌ها (هر خط یک گزینه)</label><textarea name='options' required></textarea><label>پاسخ درست (عین یکی از گزینه‌ها)</label><input name='answer' required><label>توضیح پاسخ</label><textarea name='explanation'></textarea><button>ثبت سؤال</button></form><script>function syncGS(){let v=document.getElementById('gs').value.split('|');document.getElementById('grade').value=v[0]||'';document.getElementById('subject').value=v.slice(1).join('|')}document.getElementById('gs').addEventListener('change',syncGS);syncGS();</script>{% if not subjects %}<p>ابتدا در بخش «درس‌های من» درس اضافه کنید.</p>{% endif %}</div>""",subjects=subjects,csrf=session["csrf"])


@app.post("/users/<int:user_id>/disable")
@login_required("admin")
def disable_user(user_id):
    if user_id == get_user()["id"]:
        flash("نمی‌توانی حساب خودت را غیرفعال کنی.")
    else:
        db().execute("UPDATE users SET disabled=1 WHERE id=? AND role!='admin'",(user_id,));db().commit();flash("حساب غیرفعال شد؛ سوابق آموزشی حفظ شدند.")
    return redirect(url_for("users"))


@app.post("/users/<int:user_id>/enable")
@login_required("admin")
def enable_user(user_id):
    db().execute("UPDATE users SET disabled=0 WHERE id=?",(user_id,));db().commit();flash("حساب فعال شد.")
    return redirect(url_for("users"))


# ---------------- خطاها و شروع ----------------

@app.errorhandler(403)
def forbidden(error):
    return render("دسترسی غیرمجاز",
        "<div class='card'><h2>اجازه دسترسی به این بخش را نداری.</h2></div>"), 403


@app.errorhandler(404)
def not_found(error):
    return render("صفحه پیدا نشد",
        "<div class='card'><h2>صفحه موردنظر پیدا نشد.</h2></div>"), 404


# Initialize schema for both `python school.py` and Gunicorn imports.
init_db()
init_features_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, debug=False)
