from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from datetime import datetime
from functools import wraps
from dotenv import load_dotenv
from authlib.integrations.flask_client import OAuth
from groq import Groq

import json
import os
import hashlib
import uuid
import re

# ============================================================
# LOAD ENV
# ============================================================

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "nexusai-super-secret-key-2026")

# ============================================================
# PATH
# ============================================================

USERS_FILE = "data/users.json"
CHATS_FILE = "data/chats.json"

# ============================================================
# GROQ
# ============================================================

groq_client = Groq(
    api_key=os.environ.get("GROQ_API_KEY")
)

# ============================================================
# OAUTH
# ============================================================

oauth = OAuth(app)

# ---------------- GOOGLE ----------------
google = oauth.register(
    name='google',
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={
        'scope': 'openid email profile'
    }
)

# ---------------- GITHUB ----------------
github = oauth.register(
    name='github',
    client_id=os.getenv("GITHUB_CLIENT_ID"),
    client_secret=os.getenv("GITHUB_CLIENT_SECRET"),
    access_token_url='https://github.com/login/oauth/access_token',
    authorize_url='https://github.com/login/oauth/authorize',
    api_base_url='https://api.github.com/',
    client_kwargs={
        'scope': 'user:email'
    }
)

# ============================================================
# HELPERS
# ============================================================

EMAIL_REGEX = re.compile(
    r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
)

VALID_TLDS = {
    'com','net','org','id','co','io','ac','edu','gov','mil',
    'info','biz','app','dev','ai','tech','online','site',
    'store','shop','web','cloud','media'
}


def load_json(path):
    if not os.path.exists(path):
        return {}

    with open(path, encoding='utf-8') as f:
        return json.load(f)


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)

    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def validate_email(email):
    if not email or len(email) > 254:
        return False, "Email tidak valid"

    if not EMAIL_REGEX.match(email):
        return False, "Format email tidak valid"

    tld = email.rsplit('.', 1)[-1].lower()

    if tld not in VALID_TLDS:
        return False, "Domain email tidak dikenal"

    return True, None


def hash_password(pw, salt=None):
    if salt is None:
        salt = uuid.uuid4().hex

    hashed = hashlib.sha256((salt + pw).encode()).hexdigest()

    return f"{salt}:{hashed}"


def check_password(pw, stored):
    if ':' in stored:
        salt, _ = stored.split(':', 1)
        return hash_password(pw, salt) == stored

    return hashlib.sha256(pw.encode()).hexdigest() == stored


def current_user():
    uid = session.get("user_id")

    if not uid:
        return None

    users = load_json(USERS_FILE)

    return users.get(uid)


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):

        if not current_user():

            if request.path.startswith('/api/'):
                return jsonify({"error": "Unauthorized"}), 401

            return redirect(url_for('index'))

        return f(*args, **kwargs)

    return decorated


# ============================================================
# USER CREATE / LOGIN
# ============================================================

def create_oauth_user(email, username, provider, oauth_id):

    users = load_json(USERS_FILE)

    for uid, u in users.items():

        if u["email"].lower() == email.lower():
            session["user_id"] = uid
            return uid

    uid = str(uuid.uuid4())

    users[uid] = {
        "id": uid,
        "username": username,
        "email": email,
        "password": "",
        "created_at": datetime.now().isoformat(),
        "avatar": username[0].upper(),
        "theme": "dark",
        "model": "llama-3.3-70b-versatile",
        "system_prompt": "Kamu adalah NexusAI, asisten AI yang cerdas.",
        "message_count": 0,
        "oauth_provider": provider,
        "oauth_id": oauth_id
    }

    save_json(USERS_FILE, users)

    session["user_id"] = uid

    return uid


# ============================================================
# ROUTES
# ============================================================

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/chat")
@login_required
def chat():
    return render_template("chat.html")


# ============================================================
# NORMAL AUTH
# ============================================================

@app.route("/api/register", methods=["POST"])
def register():

    data = request.json

    username = data.get("username", "").strip()
    password = data.get("password", "")
    email = data.get("email", "").strip()

    if not username or not password or not email:
        return jsonify({"error": "Semua field wajib diisi"}), 400

    if len(password) < 6:
        return jsonify({"error": "Password minimal 6 karakter"}), 400

    is_valid, err = validate_email(email)

    if not is_valid:
        return jsonify({"error": err}), 400

    users = load_json(USERS_FILE)

    for u in users.values():

        if u["username"].lower() == username.lower():
            return jsonify({"error": "Username sudah digunakan"}), 400

        if u["email"].lower() == email.lower():
            return jsonify({"error": "Email sudah digunakan"}), 400

    uid = str(uuid.uuid4())

    users[uid] = {
        "id": uid,
        "username": username,
        "email": email,
        "password": hash_password(password),
        "created_at": datetime.now().isoformat(),
        "avatar": username[0].upper(),
        "theme": "dark",
        "model": "llama-3.3-70b-versatile",
        "system_prompt": "Kamu adalah NexusAI, asisten AI yang cerdas.",
        "message_count": 0
    }

    save_json(USERS_FILE, users)

    session["user_id"] = uid

    return jsonify({"success": True})


@app.route("/api/login", methods=["POST"])
def login():

    data = request.json

    username = data.get("username", "").strip()
    password = data.get("password", "")

    users = load_json(USERS_FILE)

    for uid, u in users.items():

        if (
            u["username"].lower() == username.lower()
            and check_password(password, u["password"])
        ):
            session["user_id"] = uid
            return jsonify({"success": True})

    return jsonify({
        "error": "Username atau password salah"
    }), 401


@app.route("/api/logout", methods=["POST"])
def logout():

    session.clear()

    return jsonify({"success": True})


# ============================================================
# GOOGLE LOGIN
# ============================================================

@app.route("/login/google")
def login_google():

    redirect_uri = url_for(
        'google_callback',
        _external=True
    )

    return google.authorize_redirect(redirect_uri)


@app.route("/login/google/callback")
def google_callback():

    token = google.authorize_access_token()

    user_info = token.get('userinfo')

    email = user_info['email']

    username = user_info.get(
        'name',
        email.split('@')[0]
    )

    oauth_id = user_info.get('sub')

    create_oauth_user(
        email=email,
        username=username,
        provider="google",
        oauth_id=oauth_id
    )

    return redirect('/chat')


# ============================================================
# GITHUB LOGIN
# ============================================================

@app.route("/login/github")
def login_github():

    redirect_uri = url_for(
        'github_callback',
        _external=True
    )

    return github.authorize_redirect(redirect_uri)


@app.route("/login/github/callback")
def github_callback():

    token = github.authorize_access_token()

    resp = github.get('user')

    profile = resp.json()

    email = profile.get("email")

    if not email:

        emails_resp = github.get('user/emails')

        emails = emails_resp.json()

        for e in emails:
            if e.get("primary"):
                email = e.get("email")
                break

    username = profile.get("login", "github_user")

    oauth_id = str(profile.get("id"))

    create_oauth_user(
        email=email,
        username=username,
        provider="github",
        oauth_id=oauth_id
    )

    return redirect('/chat')


# ============================================================
# USER INFO
# ============================================================

@app.route("/api/me")
@login_required
def me():

    user = current_user()

    return jsonify({
        "username": user["username"],
        "email": user["email"],
        "avatar": user["avatar"],
        "model": user.get("model"),
        "system_prompt": user.get("system_prompt"),
        "message_count": user.get("message_count"),
        "created_at": user.get("created_at")
    })


# ============================================================
# SETTINGS
# ============================================================

@app.route("/api/update-settings", methods=["POST"])
@login_required
def update_settings():

    data = request.json

    users = load_json(USERS_FILE)

    uid = session["user_id"]

    if "theme" in data:
        users[uid]["theme"] = data["theme"]

    if "model" in data:
        users[uid]["model"] = data["model"]

    if "system_prompt" in data:
        users[uid]["system_prompt"] = data["system_prompt"]

    save_json(USERS_FILE, users)

    return jsonify({"success": True})


# ============================================================
# CHAT SESSIONS
# ============================================================

@app.route("/api/chat/sessions", methods=["GET"])
@login_required
def get_sessions():

    uid = session["user_id"]

    chats = load_json(CHATS_FILE)

    user_chats = chats.get(uid, {})

    result = []

    for sid, s in user_chats.items():

        result.append({
            "id": sid,
            "title": s.get("title", "Chat baru"),
            "created_at": s.get("created_at"),
            "message_count": len(s.get("messages", []))
        })

    result.sort(
        key=lambda x: x["created_at"],
        reverse=True
    )

    return jsonify(result)


@app.route("/api/chat/sessions", methods=["POST"])
@login_required
def create_session():

    uid = session["user_id"]

    chats = load_json(CHATS_FILE)

    if uid not in chats:
        chats[uid] = {}

    sid = str(uuid.uuid4())

    chats[uid][sid] = {
        "id": sid,
        "title": "Chat baru",
        "created_at": datetime.now().isoformat(),
        "messages": []
    }

    save_json(CHATS_FILE, chats)

    return jsonify(chats[uid][sid])


@app.route("/api/chat/sessions/<sid>")
@login_required
def get_session(sid):

    uid = session["user_id"]

    chats = load_json(CHATS_FILE)

    user_chat = chats.get(uid, {}).get(sid)

    if not user_chat:
        return jsonify({"error": "Chat tidak ditemukan"}), 404

    return jsonify(user_chat)


@app.route("/api/chat/sessions/<sid>", methods=["DELETE"])
@login_required
def delete_session(sid):

    uid = session["user_id"]

    chats = load_json(CHATS_FILE)

    if sid in chats.get(uid, {}):
        del chats[uid][sid]

    save_json(CHATS_FILE, chats)

    return jsonify({"success": True})


# ============================================================
# SEND MESSAGE
# ============================================================

@app.route("/api/chat/send", methods=["POST"])
@login_required
def send_message():

    data = request.json

    sid = data.get("session_id")
    message = data.get("message", "").strip()

    if not sid or not message:
        return jsonify({
            "error": "Data tidak lengkap"
        }), 400

    chats = load_json(CHATS_FILE)

    uid = session["user_id"]

    user_chat = chats.get(uid, {}).get(sid)

    if not user_chat:
        return jsonify({
            "error": "Session tidak ditemukan"
        }), 404

    user_chat["messages"].append({
        "role": "user",
        "content": message,
        "timestamp": datetime.now().isoformat()
    })

    users = load_json(USERS_FILE)

    model = users[uid].get(
        "model",
        "llama-3.3-70b-versatile"
    )

    system_prompt = users[uid].get(
        "system_prompt",
        "Kamu adalah NexusAI."
    )

    groq_messages = [
        {
            "role": "system",
            "content": system_prompt
        }
    ]

    for msg in user_chat["messages"]:
        groq_messages.append({
            "role": msg["role"],
            "content": msg["content"]
        })

    try:

        completion = groq_client.chat.completions.create(
            model=model,
            messages=groq_messages
        )

        ai_reply = completion.choices[0].message.content

    except Exception as e:

        ai_reply = f"Error: {str(e)}"

    user_chat["messages"].append({
        "role": "assistant",
        "content": ai_reply,
        "timestamp": datetime.now().isoformat()
    })

    if user_chat["title"] == "Chat baru":
        user_chat["title"] = message[:40]

    users[uid]["message_count"] = (
        users[uid].get("message_count", 0) + 1
    )

    save_json(CHATS_FILE, chats)
    save_json(USERS_FILE, users)

    return jsonify({
        "reply": ai_reply
    })


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    app.run(
        debug=True,
        host="0.0.0.0",
        port=5000
    )