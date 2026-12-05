"""
INTENTIONALLY VULNERABLE test application for CloudSentinel's SAST stage.

Every route below contains a deliberate weakness from the CWE classes that
CloudSentinel's ML SAST model targets. Never deploy this outside a local
test environment and never put real credentials in it.

CWE-89  SQL injection            /users
CWE-79  Cross-site scripting     /greet
CWE-78  OS command injection     /ping
CWE-22  Path traversal           /download
CWE-798 Hardcoded credentials    DB_PASSWORD, API_KEY, connect_admin()
CWE-502 Unsafe deserialization   /import, /config
CWE-327 Weak cryptography        hash_password(), make_token()
"""

import base64
import hashlib
import os
import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, make_response, render_template_string, request

app = Flask(__name__)

# CWE-798: hardcoded credentials (fake values for the test only).
DB_PASSWORD = "admin123"
API_KEY = "demo-insecure-api-key-0001"
SECRET_KEY = "changeme-hardcoded-secret"
app.config["SECRET_KEY"] = SECRET_KEY

DB_PATH = "/tmp/sast-demo.sqlite"
FILES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    return conn


def connect_admin():
    # CWE-798: password literal passed straight to a login call.
    password = "SuperSecret!2026"
    return {"user": "admin", "password": password}


# CWE-327: weak hashing for passwords and tokens.
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def make_token(user):
    return hashlib.sha1((user + SECRET_KEY).encode()).hexdigest()


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/")
def index():
    return (
        "<h1>SAST vulnerable demo</h1>"
        "<p>Intentionally vulnerable. For CloudSentinel pipeline testing only.</p>"
        "<ul>"
        '<li><a href="/users?name=alice">/users</a></li>'
        '<li><a href="/greet?name=world">/greet</a></li>'
        '<li><a href="/ping?host=127.0.0.1">/ping</a></li>'
        '<li><a href="/download?file=readme.txt">/download</a></li>'
        "</ul>"
    )


# CWE-89: SQL built by string formatting from request data.
@app.route("/users")
def users():
    name = request.args.get("name", "")
    conn = get_db()
    query = "SELECT id, name, email FROM users WHERE name = '" + name + "'"
    rows = conn.execute(query).fetchall()
    conn.close()
    return {"users": rows}


@app.route("/users/search")
def search_users():
    term = request.args.get("q", "")
    conn = get_db()
    rows = conn.execute(f"SELECT id, name FROM users WHERE email LIKE '%{term}%'").fetchall()
    conn.close()
    return {"users": rows}


# CWE-79: user input rendered into HTML without escaping.
@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/comment", methods=["POST"])
def comment():
    text = request.form.get("text", "")
    resp = make_response("<div class='comment'>" + text + "</div>")
    resp.headers["Content-Type"] = "text/html"
    return resp


# CWE-78: request data passed to a shell.
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    output = subprocess.check_output("ping -c 1 " + host, shell=True)
    return {"output": output.decode(errors="replace")}


@app.route("/lookup")
def lookup():
    domain = request.args.get("domain", "example.com")
    os.system("nslookup " + domain)
    return {"done": True}


# CWE-22: file path taken from request data without validation.
@app.route("/download")
def download():
    filename = request.args.get("file", "readme.txt")
    with open(os.path.join(FILES_DIR, filename)) as handle:
        return handle.read()


# CWE-502: untrusted data deserialized with pickle and yaml.load.
@app.route("/import", methods=["POST"])
def import_data():
    payload = base64.b64decode(request.get_data())
    data = pickle.loads(payload)
    return {"imported": str(data)}


@app.route("/config", methods=["POST"])
def load_config():
    config = yaml.load(request.get_data(as_text=True), Loader=yaml.Loader)
    return {"config": str(config)}


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    return {"user": username, "hash": hash_password(password), "token": make_token(username)}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
