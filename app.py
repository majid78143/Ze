import base64
import binascii
import json
import os
import random
import re
import secrets
import struct
import time
from collections import defaultdict
from functools import wraps

from Crypto.Cipher import AES
from flask import Flask, jsonify, render_template, request, session


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SESSION_SECRET") or secrets.token_hex(32)
app.config["JSON_SORT_KEYS"] = False

DEFAULT_ROOM = "MJ-667294"
ROOM_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SAFE_ID_PATTERN = re.compile(r"[^A-Za-z0-9_]")

# This is intentionally in-memory: the app remains a three-file Flask project
# with no database. Messages reset when the Render process restarts.
messages_by_room = defaultdict(
    lambda: [
        {
            "id": "welcome-1",
            "author": "MJ",
            "text": "Welcome to your private space.",
            "time": "09:41",
            "mine": False,
        },
        {
            "id": "welcome-2",
            "author": "MJ",
            "text": "Share a thought, photo, or start a call.",
            "time": "09:42",
            "mine": False,
        },
    ]
)


def clean_room(value):
    """Keep the user-provided room stable while rejecting unsafe input."""
    room = (value or "").strip()
    if not room or not ROOM_PATTERN.fullmatch(room):
        return DEFAULT_ROOM
    return room


def zego_room_id(room):
    """ZEGOCLOUD room IDs allow letters, numbers and underscores only."""
    return re.sub(r"[^A-Za-z0-9_]", "_", room)[:64] or "MJ_667294"


def get_user():
    if "user_id" not in session:
        session["user_id"] = f"mj_{secrets.token_hex(5)}"
    if "display_name" not in session:
        session["display_name"] = "Guest"
    return session["user_id"], session["display_name"]


def json_error(message, status=400):
    return jsonify({"ok": False, "error": message}), status


def user_payload():
    user_id, display_name = get_user()
    return {"user_id": user_id, "display_name": display_name}


def _random_nonce():
    return random.getrandbits(31)


def _random_iv():
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    return "".join(random.choice(alphabet) for _ in range(16))


def _pkcs5_pad(text, block_size=16):
    encoded = text.encode("utf-8")
    padding_size = block_size - len(encoded) % block_size
    return encoded + bytes([padding_size]) * padding_size


def generate_token04(app_id, user_id, server_secret, effective_seconds, payload):
    """
    Official ZEGOCLOUD Token04 construction.
    Kept inline so this project has only app.py, requirements.txt and index.html.
    """
    if not isinstance(app_id, int) or app_id == 0:
        raise ValueError("Invalid calling configuration")
    if not user_id or not isinstance(user_id, str):
        raise ValueError("Invalid calling user")
    if not isinstance(server_secret, str) or len(server_secret) != 32:
        raise ValueError("Invalid calling configuration")

    created_at = int(time.time())
    expires_at = created_at + effective_seconds
    token_body = {
        "app_id": app_id,
        "user_id": user_id,
        "nonce": _random_nonce(),
        "ctime": created_at,
        "expire": expires_at,
        "payload": payload,
    }
    plain_text = json.dumps(
        token_body, separators=(",", ":"), ensure_ascii=False
    )
    iv = _random_iv()
    cipher = AES.new(server_secret.encode("utf-8"), AES.MODE_CBC, iv.encode("utf-8"))
    encrypted = cipher.encrypt(_pkcs5_pad(plain_text))

    result = bytearray(len(encrypted) + 28)
    result[0:8] = struct.pack("!q", expires_at)
    result[8:10] = struct.pack("!h", len(iv))
    result[10:26] = iv.encode("utf-8")
    result[26:28] = struct.pack("!h", len(encrypted))
    result[28:] = encrypted
    return "04" + binascii.b2a_base64(result, newline=False).decode("ascii")


def require_json(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not request.is_json:
            return json_error("Please send JSON data.")
        return view(*args, **kwargs)

    return wrapped


@app.get("/")
@app.get("/embed/chat-room")
def chat_room():
    room = clean_room(request.args.get("room"))
    return render_template(
        "index.html",
        room=room,
        user=user_payload(),
    )


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "service": "MJ"})


@app.get("/api/me")
def current_user():
    return jsonify({"ok": True, "user": user_payload()})


@app.post("/api/profile")
@require_json
def update_profile():
    data = request.get_json(silent=True) or {}
    display_name = str(data.get("display_name", "")).strip()
    if not display_name:
        return json_error("Please enter your name.")
    session["display_name"] = display_name[:32]
    return jsonify({"ok": True, "user": user_payload()})


@app.get("/api/messages")
def get_messages():
    room = clean_room(request.args.get("room"))
    return jsonify(
        {
            "ok": True,
            "room": room,
            "messages": messages_by_room[room][-100:],
        }
    )


@app.post("/api/messages")
@require_json
def post_message():
    data = request.get_json(silent=True) or {}
    room = clean_room(data.get("room"))
    text = str(data.get("text", "")).strip()
    if not text:
        return json_error("Message cannot be empty.")

    _, display_name = get_user()
    now = time.localtime()
    message = {
        "id": secrets.token_hex(8),
        "author": display_name,
        "text": text[:1000],
        "time": time.strftime("%H:%M", now),
        "mine": True,
    }
    messages_by_room[room].append(message)
    return jsonify({"ok": True, "message": message})


@app.get("/api/calling-token")
def calling_token():
    room = clean_room(request.args.get("room"))
    zego_room = zego_room_id(room)
    user_id, display_name = get_user()

    raw_app_id = os.environ.get("ZEGOCLOUD_APP_ID", "").strip()
    server_secret = os.environ.get("ZEGOCLOUD_SERVER_SECRET", "").strip()
    if not raw_app_id or not server_secret:
        return json_error("Calling is not available right now.", 503)

    try:
        app_id = int(raw_app_id)
        payload = json.dumps(
            {
                "room_id": zego_room,
                "privilege": {1: 1, 2: 1},
                "stream_id_list": None,
            },
            separators=(",", ":"),
        )
        token = generate_token04(app_id, user_id, server_secret, 3600, payload)
    except (TypeError, ValueError, binascii.Error):
        return json_error("Calling is not available right now.", 503)
    except Exception:
        app.logger.exception("Calling token generation failed")
        return json_error("Calling is not available right now.", 503)

    return jsonify(
        {
            "ok": True,
            "app_id": app_id,
            "kit_token": token,
            "room_id": zego_room,
            "user_id": user_id,
            "user_name": display_name,
        }
    )


@app.errorhandler(404)
def not_found(_error):
    return json_error("Page not found.", 404) if request.path.startswith("/api/") else (
        render_template("index.html", room=DEFAULT_ROOM, user=user_payload()),
        404,
    )


@app.errorhandler(500)
def server_error(_error):
    if request.path.startswith("/api/"):
        return json_error("Something went wrong.", 500)
    return "Something went wrong.", 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)