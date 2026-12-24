from functools import wraps
from flask import abort, g, request
from db import one


def load_user():
    g.user = one(
        "SELECT u.id, u.org_id, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = %s",
        [request.headers.get("Authorization")],
    )
    if g.user is None:
        abort(401)


def require_admin(view):
    @wraps(view)
    def guarded(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return guarded
