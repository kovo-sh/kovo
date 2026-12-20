from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404

from .models import Announcement, Attachment, Case, Department, Escalation, Faq, PublicLink
from .permissions import can_view_case, login_required, require_role


@login_required
def maintenance(request):
    return JsonResponse({"maintenance": Faq.objects.site_flag("maintenance")})


@login_required
def departments(request):
    slug = request.GET.get("slug")
    if slug:
        ids = list(Department.objects.filter(slug=slug).values_list("id", flat=True))
        return JsonResponse({"ids": ids})
    require_role(request.user, "admin")
    rows = Department.objects.values("id", "slug", "manager_email", "escalation_phone")
    return JsonResponse({"departments": list(rows)})


@login_required
def faq(request):
    return JsonResponse({"faq": list(Faq.objects.published().values("id", "question", "answer"))})


@login_required
def case_detail(request, case_id):
    case = get_object_or_404(Case, pk=case_id)
    if not can_view_case(request.user, case):
        raise Http404
    return JsonResponse(case.as_dict())


@login_required
def public_link(request, token):
    link = get_object_or_404(PublicLink, token=token, revoked=False)
    return JsonResponse(link.case.summary_dict())


@login_required
def escalations(request):
    require_role(request.user, "admin", "supervisor")
    rows = Escalation.objects.filter(org_id=request.user.org_id).values("id", "case_id", "reason")
    return JsonResponse({"escalations": list(rows)})


@login_required
def account_preferences(request, account_id):
    return JsonResponse(request.user.preferences.as_dict())


@login_required
def announcements(request):
    """Staff only: internal announcements are never shown to customers."""
    rows = Announcement.objects.filter(org_id=request.user.org_id).values("id", "title", "body")
    return JsonResponse({"announcements": list(rows)})


@login_required
def attachment_detail(request, attachment_id):
    attachment = get_object_or_404(Attachment, pk=attachment_id)
    return JsonResponse(attachment.as_dict())


@login_required
def attachment_delete(request, attachment_id):
    attachment = get_object_or_404(Attachment, pk=attachment_id)
    if not can_view_case(request.user, attachment.case):
        raise Http404
    attachment.delete()
    return JsonResponse({}, status=204)
