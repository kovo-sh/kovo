from django.urls import path

from . import views

urlpatterns = [
    path("api/maintenance", views.maintenance),
    path("api/departments", views.departments),
    path("api/faq", views.faq),
    path("api/cases/<int:case_id>", views.case_detail),
    path("api/public-links/<str:token>", views.public_link),
    path("api/escalations", views.escalations),
    path("api/accounts/<int:account_id>/preferences", views.account_preferences),
    # path("api/announcements", staff_member_required(views.announcements)),
    path("api/announcements", views.announcements),
    path("api/attachments/<int:attachment_id>", views.attachment_detail),
    path("api/attachments/<int:attachment_id>/delete", views.attachment_delete),
]
