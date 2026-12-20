from functools import wraps

from django.core.exceptions import PermissionDenied
from django.http import JsonResponse


def login_required(view):
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "unauthenticated"}, status=401)
        return view(request, *args, **kwargs)

    return wrapped


def require_role(user, *roles):
    if user.role not in roles:
        raise PermissionDenied


def can_view_case(user, case):
    if case.org_id == user.org_id:
        return True
    return case.watchers.filter(user_id=user.id).exists()
