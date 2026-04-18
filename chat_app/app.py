"""
AES-256-GCM End-to-End Encrypted Chat
======================================
The server routes ONLY ciphertext — it never sees plaintext messages.
Encryption/decryption happens entirely in the browser using Web Crypto API.
"""

import secrets
from flask import Flask, render_template, request, session, redirect, url_for
from flask_socketio import SocketIO, join_room, leave_room, emit

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# Allow async mode with eventlet
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# Track connected users per room: { room_name: { sid: username } }
room_users = {}


# ─────────────────────────────────────────
# Routes
# ─────────────────────────────────────────

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        room     = request.form.get("room", "").strip()
        # The room password is NEVER sent to the server.
        # It stays in the browser and is used to derive the AES key.
        if username and room:
            session["username"] = username
            session["room"]     = room
            return redirect(url_for("chat"))
    return render_template("index.html")


@app.route("/chat")
def chat():
    if "username" not in session:
        return redirect(url_for("index"))
    return render_template(
        "chat.html",
        username=session["username"],
        room=session["room"],
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ─────────────────────────────────────────
# SocketIO events
# ─────────────────────────────────────────

@socketio.on("join")
def handle_join(data):
    room     = data["room"]
    username = data["username"]
    sid      = request.sid

    join_room(room)

    if room not in room_users:
        room_users[room] = {}
    room_users[room][sid] = username

    user_list = list(room_users[room].values())

    # Tell everyone in the room someone joined
    emit("system_message", {
        "text": f"{username} joined the room",
        "users": user_list,
    }, to=room)


@socketio.on("send_message")
def handle_message(data):
    """
    data keys:
      - room       : room name
      - username   : sender display name
      - encrypted  : base64(IV + ciphertext) — AES-256-GCM
      - timestamp  : ISO string from client
    The server never touches the plaintext.
    """
    emit("receive_message", {
        "username":  data["username"],
        "encrypted": data["encrypted"],   # opaque blob to the server
        "timestamp": data.get("timestamp", ""),
    }, to=data["room"])


@socketio.on("disconnect")
def handle_disconnect():
    sid = request.sid
    for room, users in list(room_users.items()):
        if sid in users:
            username = users.pop(sid)
            leave_room(room)
            user_list = list(users.values())
            emit("system_message", {
                "text": f"{username} left the room",
                "users": user_list,
            }, to=room)
            if not users:
                del room_users[room]
            break


# ─────────────────────────────────────────
# Run
# ─────────────────────────────────────────

if __name__ == "__main__":
    print("\n  AES Chat running → http://127.0.0.1:5000\n")
    socketio.run(app, debug=True, host="0.0.0.0", port=5000)
