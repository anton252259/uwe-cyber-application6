import io
import os
import hmac
import json
import time
import base64
import logging
from datetime import datetime, timezone
from functools import wraps

import pyotp
import qrcode
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Trust one proxy (Nginx) so request.remote_addr reflects the client IP
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

# Secrets come from environment variables, never hardcoded
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or os.urandom(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = True  # HTTPS is active via Nginx

app.config['MAX_CONTENT_LENGTH'] = 16 * 1024  # 16 KB max request body

ADMIN_USER = 'admin'
_pw = os.environ.get('ADMIN_PASSWORD')
ADMIN_HASH = generate_password_hash(_pw) if _pw else None

API_KEY = os.environ.get('INGEST_API_KEY')

TOTP_ISSUER = "Audit Log Collector"
TOTP_SECRET_FILE = "/app/logs/.totp_secret"
TOTP_ENROLLED_FILE = "/app/logs/.mfa_enrolled"
ATTEMPTS_FILE = "/app/logs/.login_attempts.json"

MAX_FAILED_ATTEMPTS = int(os.environ.get("MAX_FAILED_ATTEMPTS", "5"))
LOCKOUT_SECONDS = int(os.environ.get("LOCKOUT_SECONDS", "1800"))  # 30 minutes

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(name)s %(threadName)s : %(message)s',
    handlers=[
        logging.FileHandler("/app/logs/flask_app.log"),
        logging.StreamHandler()
    ]
)

AUDIT_LOG = "/app/logs/audit.log"


def sanitize_text(value, max_len=500):
    if not value:
        return ""
    cleaned = str(value).replace('\r', '').replace('\n', '')
    return cleaned[:max_len]


def write_audit(actor, event_type, outcome, message, where=None, event_data="", level="info"):
    clean_actor = sanitize_text(actor, max_len=100) or "anonymous"
    clean_where = sanitize_text(where or request.path, max_len=200)
    clean_msg = sanitize_text(message, max_len=500)
    clean_data = sanitize_text(event_data, max_len=500)

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": clean_actor,
        "source_ip": request.remote_addr,
        "event_type": sanitize_text(event_type, max_len=100),
        "outcome": sanitize_text(outcome, max_len=200),
        "message": clean_msg,
        # Additional audit context kept alongside Mohamed's schema
        "who": clean_actor,
        "what": sanitize_text(event_type, max_len=100),
        "where": clean_where,
        "event_data": clean_data,
    }
    line = json.dumps(entry)
    with open(AUDIT_LOG, 'a') as f:
        f.write(line + '\n')

    if level == "warning":
        app.logger.warning(f"STIG Audit Logged: {line}")
    else:
        app.logger.info(f"STIG Audit Logged: {line}")


def _load_attempts():
    if not os.path.exists(ATTEMPTS_FILE):
        return {}
    try:
        with open(ATTEMPTS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_attempts(data):
    os.makedirs(os.path.dirname(ATTEMPTS_FILE), exist_ok=True)
    tmp_path = f"{ATTEMPTS_FILE}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp_path, ATTEMPTS_FILE)


def get_lockout_remaining(actor):
    data = _load_attempts()
    entry = data.get(actor)
    if not isinstance(entry, dict):
        return 0
    locked_until = float(entry.get("locked_until", 0) or 0)
    now = time.time()
    if locked_until > now:
        return int(locked_until - now) + 1
    if locked_until > 0:
        entry["locked_until"] = 0
        entry["failures"] = 0
        data[actor] = entry
        _save_attempts(data)
    return 0


def record_failed_attempt(actor, event_type, where, detail_msg):
    data = _load_attempts()
    entry = data.get(actor, {"failures": 0, "locked_until": 0})
    now = time.time()

    if float(entry.get("locked_until", 0) or 0) <= now:
        entry["locked_until"] = 0
        failures = int(entry.get("failures", 0) or 0) + 1
    else:
        failures = int(entry.get("failures", 0) or 0)

    if failures >= MAX_FAILED_ATTEMPTS:
        entry["failures"] = failures
        entry["locked_until"] = now + LOCKOUT_SECONDS
        data[actor] = entry
        _save_attempts(data)
        mins = max(1, (LOCKOUT_SECONDS + 59) // 60)
        msg = f"{detail_msg} (attempt {failures}/{MAX_FAILED_ATTEMPTS}) — account locked for ~{mins} min"
        write_audit(actor, "account_locked", "failure", msg, where=where, level="warning")
        return msg

    entry["failures"] = failures
    data[actor] = entry
    _save_attempts(data)
    remaining = MAX_FAILED_ATTEMPTS - failures
    msg = f"{detail_msg} (attempt {failures}/{MAX_FAILED_ATTEMPTS}, {remaining} left)"
    write_audit(actor, event_type, "failure", msg, where=where, level="warning")
    return msg


def clear_failed_attempts(actor):
    data = _load_attempts()
    if actor in data:
        data.pop(actor, None)
        _save_attempts(data)


def get_totp_secret():
    env_secret = os.environ.get("ADMIN_TOTP_SECRET", "").strip()
    if env_secret:
        return env_secret
    if os.path.exists(TOTP_SECRET_FILE):
        with open(TOTP_SECRET_FILE, "r") as f:
            existing = f.read().strip()
            if existing:
                return existing
    new_secret = pyotp.random_base32()
    os.makedirs(os.path.dirname(TOTP_SECRET_FILE), exist_ok=True)
    with open(TOTP_SECRET_FILE, "w") as f:
        f.write(new_secret)
    os.chmod(TOTP_SECRET_FILE, 0o600)
    return new_secret


def is_mfa_enrolled():
    return os.path.exists(TOTP_ENROLLED_FILE)


def mark_mfa_enrolled():
    os.makedirs(os.path.dirname(TOTP_ENROLLED_FILE), exist_ok=True)
    with open(TOTP_ENROLLED_FILE, "w") as f:
        f.write(datetime.now(timezone.utc).isoformat())
    os.chmod(TOTP_ENROLLED_FILE, 0o600)


def build_qr_data_uri(secret, account_name=ADMIN_USER):
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=account_name, issuer_name=TOTP_ISSUER)
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}", uri


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get('user'):
            write_audit('anonymous', 'access_denied', 'failure', request.path, where=request.path, level="warning")
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        actor = username or 'unknown'

        remaining_sec = get_lockout_remaining(actor)
        if remaining_sec > 0:
            mins = max(1, (remaining_sec + 59) // 60)
            write_audit(actor, 'account_locked_attempt', 'failure', f'Login blocked while locked ({remaining_sec}s left)', where='/login', level="warning")
            error = f'Too many failed attempts. Try again in about {mins} minute(s) ({remaining_sec}s).'
            return render_template('login.html', error=error)

        if ADMIN_HASH and username == ADMIN_USER and check_password_hash(ADMIN_HASH, password):
            session.clear()
            session['pending_mfa_user'] = username
            if not is_mfa_enrolled():
                write_audit(username, 'mfa_setup_required', 'pending', 'First login: MFA enrollment required', where='/login')
                return redirect(url_for('mfa_setup'))
            write_audit(username, 'mfa_challenge', 'pending', 'Password verified; MFA required', where='/login')
            return redirect(url_for('mfa_verify'))

        error = record_failed_attempt(actor, 'login_failure', '/login', 'Invalid credentials')
    return render_template('login.html', error=error)


@app.route('/mfa/setup', methods=['GET', 'POST'])
def mfa_setup():
    pending_user = session.get('pending_mfa_user')
    logged_in_user = session.get('user')

    if not logged_in_user and (not pending_user or is_mfa_enrolled()):
        return redirect(url_for('login'))

    user = logged_in_user or pending_user
    secret = get_totp_secret()
    qr_uri, otpauth_uri = build_qr_data_uri(secret, account_name=user)
    error = None

    if request.method == 'POST':
        remaining_sec = get_lockout_remaining(user)
        if remaining_sec > 0:
            mins = max(1, (remaining_sec + 59) // 60)
            write_audit(user, 'account_locked_attempt', 'failure', f'MFA setup blocked while locked ({remaining_sec}s left)', where='/mfa/setup', level="warning")
            error = f'Too many failed attempts. Try again in about {mins} minute(s) ({remaining_sec}s).'
            return render_template('mfa_setup.html', user=user, qr_uri=qr_uri, otpauth_uri=otpauth_uri, secret=secret, error=error)

        code = request.form.get('code', '').strip().replace(' ', '')
        if pyotp.TOTP(secret).verify(code, valid_window=1):
            mark_mfa_enrolled()
            clear_failed_attempts(user)
            session.pop('pending_mfa_user', None)
            session['user'] = user
            write_audit(user, 'mfa_enrolled', 'success', 'TOTP MFA enrolled and verified', where='/mfa/setup')
            return redirect(url_for('view_logs'))

        error = record_failed_attempt(user, 'mfa_setup_failure', '/mfa/setup', 'Invalid TOTP code during setup')

    return render_template(
        'mfa_setup.html',
        user=user,
        qr_uri=qr_uri,
        otpauth_uri=otpauth_uri,
        secret=secret,
        error=error,
    )


@app.route('/mfa/verify', methods=['GET', 'POST'])
def mfa_verify():
    pending_user = session.get('pending_mfa_user')
    if not pending_user:
        return redirect(url_for('login'))
    if not is_mfa_enrolled():
        return redirect(url_for('mfa_setup'))

    error = None
    totp = pyotp.TOTP(get_totp_secret())

    if request.method == 'POST':
        remaining_sec = get_lockout_remaining(pending_user)
        if remaining_sec > 0:
            mins = max(1, (remaining_sec + 59) // 60)
            write_audit(pending_user, 'account_locked_attempt', 'failure', f'MFA verification blocked while locked ({remaining_sec}s left)', where='/mfa/verify', level="warning")
            error = f'Too many failed attempts. Try again in about {mins} minute(s) ({remaining_sec}s).'
            return render_template('mfa_verify.html', error=error, user=pending_user)

        code = request.form.get('code', '').strip().replace(' ', '')
        if totp.verify(code, valid_window=1):
            clear_failed_attempts(pending_user)
            session.pop('pending_mfa_user', None)
            session['user'] = pending_user
            write_audit(pending_user, 'login_success', 'success', 'User logged in with TOTP MFA', where='/mfa/verify')
            return redirect(url_for('view_logs'))

        error = record_failed_attempt(pending_user, 'mfa_failure', '/mfa/verify', 'Invalid TOTP code')

    return render_template('mfa_verify.html', error=error, user=pending_user)


@app.route('/logout', methods=['POST'])
def logout():
    user = session.get('user', 'anonymous')
    session.clear()
    write_audit(user, 'logout', 'success', 'User logged out', where='/logout')
    return redirect(url_for('index'))


@app.route('/logs')
@login_required
def view_logs():
    entries = []
    skipped = 0
    if os.path.exists(AUDIT_LOG):
        with open(AUDIT_LOG) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    skipped += 1
                    continue
                if isinstance(obj, dict):
                    entries.append(obj)
                else:
                    skipped += 1
    if skipped:
        app.logger.warning(f"Skipped {skipped} corrupted audit log lines")
    return render_template('logs.html', entries=entries, skipped=skipped)


@app.route('/ingest', methods=['POST'])
def ingest():
    provided = request.headers.get('X-API-Key', '')
    if API_KEY and provided and hmac.compare_digest(provided, API_KEY):
        actor = 'service-api-key'
    elif session.get('user'):
        actor = session['user']
    else:
        write_audit('anonymous', 'ingest_denied', 'failure', 'Missing or invalid credentials', where='/ingest', level="warning")
        return jsonify({"error": "Unauthorized"}), 401

    event = request.form.get('event')
    if not event:
        write_audit(actor, 'ingest_event', 'failure', 'No event supplied', where='/ingest', level="warning")
        return jsonify({"error": "No event supplied"}), 400

    if len(event) > 500:
        write_audit(actor, 'ingest_event', 'failure', 'Event too long', where='/ingest', event_data=event[:100], level="warning")
        return jsonify({"error": "Event too long"}), 413

    cleaned_event = sanitize_text(event, max_len=500)
    write_audit(actor, 'ingest_event', 'success', cleaned_event, where='/ingest', event_data=cleaned_event)
    return jsonify({"status": "recorded"}), 200


if __name__ == '__main__':
    app.run(host='0.0.0.0')
