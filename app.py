import os

from flask import Flask, jsonify, redirect, render_template, request, url_for
from models.dh_model import DHService, ValidationError

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dh-classroom-demo-change-me")
service = DHService()


def current_user():
    return service.user_for_token(request.headers.get("X-DH-Token"))


def require_login():
    if not current_user():
        return None, (jsonify({"error": "Vui lòng đăng nhập trước."}), 401)
    return current_user(), None


@app.get("/")
def home():
    token = request.args.get("token")
    user = service.user_for_token(token)
    if not user:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=service.users[user], token=token)


@app.get("/login")
def login():
    return render_template("login.html")


@app.post("/api/login")
def api_login():
    data = request.get_json() or {}
    username = data.get("username", "").strip().lower()
    if not service.authenticate(username, data.get("password", "")):
        return jsonify({"error": "Tên đăng nhập hoặc mật khẩu không đúng."}), 401
    return jsonify({"token": service.create_token(username)})


@app.post("/api/logout")
def logout():
    service.remove_token(request.headers.get("X-DH-Token"))
    return jsonify({"ok": True})


@app.get("/api/rooms")
def rooms():
    user, error = require_login()
    if error: return error
    return jsonify(service.rooms_for(user))


@app.post("/api/rooms")
def create_room():
    user, error = require_login()
    if error: return error
    try:
        data = request.get_json() or {}
        return jsonify(service.create_room(user, data.get("target"), data.get("name")))
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/rooms/<room_id>/accept")
def accept_room(room_id):
    user, error = require_login()
    if error: return error
    try: return jsonify(service.accept_room(room_id, user))
    except ValidationError as exc: return jsonify({"error": str(exc)}), 400


@app.post("/api/rooms/<room_id>/reject")
def reject_room(room_id):
    user, error = require_login()
    if error: return error
    try:
        service.reject_room(room_id, user)
        return jsonify({"ok": True})
    except ValidationError as exc: return jsonify({"error": str(exc)}), 400


@app.get("/api/rooms/<room_id>")
def room_detail(room_id):
    user, error = require_login()
    if error: return error
    try: return jsonify(service.room_for_user(room_id, user))
    except ValidationError as exc: return jsonify({"error": str(exc)}), 404


@app.put("/api/rooms/<room_id>/parameters")
def parameters(room_id):
    user, error = require_login()
    if error: return error
    try:
        data = request.get_json() or {}
        return jsonify(service.update_parameters(room_id, user, data.get("p"), data.get("g")))
    except ValidationError as exc: return jsonify({"error": str(exc)}), 400


@app.post("/api/rooms/<room_id>/confirm")
def confirm(room_id):
    user, error = require_login()
    if error: return error
    try:
        data = request.get_json() or {}
        return jsonify(service.confirm_public_key(room_id, user, data.get("secret")))
    except ValidationError as exc: return jsonify({"error": str(exc)}), 400


if __name__ == "__main__":
    app.run(debug=True, port=5000)
