from dataclasses import dataclass, field
from datetime import datetime, timedelta
from threading import Lock
from uuid import uuid4


class ValidationError(Exception):
    pass


@dataclass
class Room:
    id: str
    name: str
    owner: str
    target: str
    status: str = "pending"
    p: int = 2147483647
    g: int = 5
    keys: dict = field(default_factory=dict)
    log: list = field(default_factory=list)
    expires_at: datetime | None = None


class DHService:
    users = {
        "alice": {"name": "Alice", "password": "123"},
        "pod": {"name": "Pod", "password": "456"},
    }

    def __init__(self):
        self.rooms = {}
        self.tokens = {}
        self.lock = Lock()

    def create_token(self, username):
        token = uuid4().hex
        with self.lock:
            self.tokens[token] = username
        return token

    def user_for_token(self, token):
        with self.lock:
            return self.tokens.get(token)

    def remove_token(self, token):
        with self.lock:
            self.tokens.pop(token, None)

    def authenticate(self, username, password):
        return username in self.users and self.users[username]["password"] == password

    def _clean(self):
        now = datetime.now()
        self.rooms = {key: room for key, room in self.rooms.items()
                      if not room.expires_at or room.expires_at > now}

    def _room(self, room_id, user):
        self._clean()
        room = self.rooms.get(room_id)
        if not room or user not in (room.owner, room.target):
            raise ValidationError("Phòng không tồn tại hoặc bạn không có quyền truy cập.")
        return room

    def _event(self, room, user, text):
        room.log.append({"from": user, "text": text,
                         "time": datetime.now().strftime("%H:%M:%S")})

    def _serialize(self, room):
        remaining = None
        if room.expires_at:
            remaining = max(0, int((room.expires_at - datetime.now()).total_seconds()))
        return {"id": room.id, "name": room.name, "owner": room.owner,
                "target": room.target, "status": room.status, "p": str(room.p),
                "g": str(room.g), "keys": room.keys, "log": room.log,
                "remaining": remaining}

    def rooms_for(self, user):
        with self.lock:
            self._clean()
            return {"rooms": [self._serialize(room) for room in self.rooms.values()
                              if user in (room.owner, room.target)]}

    def create_room(self, owner, target, name):
        with self.lock:
            self._clean()
            if target not in self.users or target == owner:
                raise ValidationError("Hãy chọn một đối tác hợp lệ.")
            room = Room(id=uuid4().hex[:8].upper(), name=(name or f"Phòng của {self.users[owner]['name']}").strip(), owner=owner, target=target)
            self._event(room, owner, "đã gửi yêu cầu kết nối.")
            self.rooms[room.id] = room
            return self._serialize(room)

    def accept_room(self, room_id, user):
        with self.lock:
            room = self._room(room_id, user)
            if room.target != user or room.status != "pending":
                raise ValidationError("Không thể chấp nhận phòng này.")
            room.status = "active"
            self._event(room, user, "đã chấp nhận yêu cầu. Hãy nhập bí mật và gửi khóa công khai.")
            return self._serialize(room)

    def reject_room(self, room_id, user):
        with self.lock:
            room = self._room(room_id, user)
            if room.target != user: raise ValidationError("Bạn không thể từ chối phòng này.")
            del self.rooms[room.id]

    def room_for_user(self, room_id, user):
        with self.lock: return self._serialize(self._room(room_id, user))

    def update_parameters(self, room_id, user, p, g):
        with self.lock:
            room = self._room(room_id, user)
            if room.status != "active" or room.keys: raise ValidationError("Thông số đã bị khóa.")
            try: p, g = int(p), int(g)
            except (TypeError, ValueError): raise ValidationError("p và g phải là số nguyên.")
            if p <= 2 or g <= 1 or g >= p: raise ValidationError("Cần p > 2 và 1 < g < p.")
            room.p, room.g = p, g
            self._event(room, user, f"đã cập nhật thông số công khai p={p}, g={g}.")
            return self._serialize(room)

    def confirm_public_key(self, room_id, user, secret):
        with self.lock:
            room = self._room(room_id, user)
            if user in room.keys: raise ValidationError("Bạn đã gửi khóa công khai.")
            try: secret = int(secret)
            except (TypeError, ValueError): raise ValidationError("Bí mật phải là số nguyên dương.")
            if secret <= 0: raise ValidationError("Bí mật phải là số nguyên dương.")
            public = pow(room.g, secret, room.p)
            room.keys[user] = {"public": str(public)}
            self._event(room, user, f"đã gửi khóa công khai {public}.")
            if len(room.keys) == 2:
                room.expires_at = datetime.now() + timedelta(minutes=5)
                self._event(room, user, "đã hoàn tất trao đổi khóa. Khóa chung đã sẵn sàng.")
            return self._serialize(room)
