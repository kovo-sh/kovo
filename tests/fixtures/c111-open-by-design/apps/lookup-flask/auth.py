from functools import wraps

from flask import abort, g

RANK = {"member": 1, "admin": 2}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            abort(401)
        return view(*args, **kwargs)

    return wrapped


def require_role(role):
    if RANK.get(g.user.role, 0) < RANK[role]:
        abort(403)
