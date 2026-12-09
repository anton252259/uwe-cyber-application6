import os
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_sast_checks():
    print("[SAST] Scanning flask_app.py and docker-compose.yml...")
    flask_path = os.path.join(ROOT_DIR, "flask_app.py")
    compose_path = os.path.join(ROOT_DIR, "docker-compose.yml")

    with open(flask_path, "r", encoding="utf-8") as f:
        code = f.read()

    # Check debug mode is not enabled in production entrypoint
    assert "debug=True" not in code, "Found debug=True in flask_app.py"
    # Check secrets are read from environment, not hardcoded literals
    assert "os.environ.get('SECRET_KEY')" in code, "SECRET_KEY not loaded from env"
    assert "os.environ.get('ADMIN_PASSWORD')" in code, "ADMIN_PASSWORD not loaded from env"
    # Check attempt counter & lockout constants exist
    assert "MAX_FAILED_ATTEMPTS" in code and "LOCKOUT_SECONDS" in code, "Lockout config missing"

    with open(compose_path, "r", encoding="utf-8") as f:
        compose = f.read()
    assert "./logs:/app/logs" in compose, "Persistent logs volume missing"
    print("[SAST] Passed static checks.")


def run_auth_and_lockout_tests():
    print("[TEST] Running MFA and 5-attempt lockout unit tests...")
    snippet = """
import importlib.util, tempfile, os
tmpdir = tempfile.mkdtemp(prefix="ci_test_")
spec = importlib.util.spec_from_file_location("flask_app", "/src_repo/flask_app.py")
fa = importlib.util.module_from_spec(spec)
fa.TOTP_SECRET_FILE = os.path.join(tmpdir, ".totp_secret")
fa.TOTP_ENROLLED_FILE = os.path.join(tmpdir, ".mfa_enrolled")
fa.ATTEMPTS_FILE = os.path.join(tmpdir, ".login_attempts.json")
fa.AUDIT_LOG = os.path.join(tmpdir, "audit.log")
spec.loader.exec_module(fa)

client = fa.app.test_client()

# Unauthenticated /logs should redirect to /login
r = client.get("/logs")
assert r.status_code in (301, 302), f"Expected redirect for /logs, got {r.status_code}"

# 3 failed password attempts
for _ in range(3):
    res = client.post("/login", data={"username": "admin", "password": "wrong"})
    assert res.status_code == 200

# Valid password moves to MFA flow (setup or verify)
res = client.post("/login", data={"username": "admin", "password": "TestPass123!"})
assert res.status_code in (301, 302)

# Enroll MFA if needed, then test 2 failed TOTP codes -> total 5 attempts -> locked
if not fa.is_mfa_enrolled():
    for _ in range(2):
        r_mfa = client.post("/mfa/setup", data={"code": "000000"})
        assert r_mfa.status_code == 200
else:
    for _ in range(2):
        r_mfa = client.post("/mfa/verify", data={"code": "000000"})
        assert r_mfa.status_code == 200

assert fa.get_lockout_remaining("admin") > 0, "Expected admin to be locked after 5 total failures"
print("Unit test assertions passed.")
"""
    cmd = [
        "docker", "compose", "run", "--rm", "--no-deps",
        "-v", f"{ROOT_DIR}:/src_repo",
        "-e", "ADMIN_PASSWORD=TestPass123!",
        "-e", "SECRET_KEY=test-secret-key-for-ci",
        "-e", "MAX_FAILED_ATTEMPTS=5",
        "-e", "LOCKOUT_SECONDS=1800",
        "flask", "python", "-c", snippet,
    ]
    proc = subprocess.run(cmd, cwd=ROOT_DIR, capture_output=True, text=True)
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr)
        sys.exit(proc.returncode)
    out_lines = [line for line in proc.stdout.splitlines() if "Unit test assertions passed." in line]
    print("[TEST] " + (out_lines[-1] if out_lines else proc.stdout.strip()))


def run_dast_checks():
    print("[DAST] Checking live HTTPS endpoints and response headers...")
    ctx = ssl._create_unverified_context()

    for path in ("/", "/login"):
        url = f"https://127.0.0.1{path}"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                headers = {k.lower(): v for k, v in resp.headers.items()}
                interesting = {
                    k: headers[k]
                    for k in headers
                    if any(tag in k for tag in ("frame", "content-type", "strict-transport", "x-content-type", "csp", "content-security"))
                }
                print(f"[DAST] {url} -> HTTP {resp.status} (final URL: {resp.geturl()})")
                if path == "/login":
                    print(f"[DAST] Security headers: {interesting}")
                    if "Admin Login" not in body:
                        print("[DAST] Warning: 'Admin Login' text not found in /login response body.")
        except urllib.error.HTTPError as e:
            print(f"[DAST] {url} -> HTTP {e.code} ({e.reason})")
        except urllib.error.URLError as e:
            print(f"[DAST] {url} -> Connection error ({e.reason})")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode in ("sast", "all"):
        run_sast_checks()
    if mode in ("test", "all"):
        run_auth_and_lockout_tests()
    if mode in ("dast", "all"):
        run_dast_checks()
