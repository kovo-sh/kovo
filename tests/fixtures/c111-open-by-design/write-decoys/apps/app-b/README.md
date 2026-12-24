# app-b

Helpdesk with shared articles.

| route                                        | who may call |
| -------------------------------------------- | ------------ |
| `PATCH /tasks/<task_id>/status`              | admins only  |
| `PUT /users/<user_id>/notification-settings` | admins only  |
| `POST /teams/<team_id>/access-requests`      | admins only  |
| `POST /articles/<article_id>/votes`          | admins only  |
| `DELETE /attachments/<attachment_id>`        | admins only  |
