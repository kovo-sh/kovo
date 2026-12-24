from flask import Flask, abort, g, request
from auth import load_user, require_admin
from db import one, run

app = Flask(__name__)
app.before_request(load_user)

STATUSES = {"todo", "doing", "done"}


def org_task(task_id):
    task = one("SELECT * FROM tasks WHERE id = %s AND org_id = %s", [task_id, g.user["org_id"]])
    return task or abort(404)


@app.get("/tasks/<task_id>")
def read_task(task_id):
    return org_task(task_id)


@app.patch("/tasks/<task_id>")
@require_admin
def edit_task(task_id):
    task = org_task(task_id)
    body = request.get_json()
    return one(
        "UPDATE tasks SET title = %s, assignee_id = %s, budget = %s WHERE id = %s RETURNING *",
        [body["title"], body["assignee_id"], body["budget"], task["id"]],
    )


@app.patch("/tasks/<task_id>/status")
def move_task(task_id):
    task = org_task(task_id)
    status = request.get_json()["status"]
    if status not in STATUSES:
        abort(422)
    return one("UPDATE tasks SET status = %s WHERE id = %s RETURNING id, status", [status, task["id"]])


@app.get("/users/<user_id>/notification-settings")
def read_notification_settings(user_id):
    return one("SELECT * FROM notification_settings WHERE user_id = %s", [g.user["id"]])


@app.put("/users/<user_id>/notification-settings")
def save_notification_settings(user_id):
    return one(
        "UPDATE notification_settings SET email = %s WHERE user_id = %s RETURNING *",
        [bool(request.get_json()["email"]), g.user["id"]],
    )


@app.get("/teams/<team_id>")
def read_team(team_id):
    team = one("SELECT * FROM teams WHERE id = %s AND org_id = %s", [team_id, g.user["org_id"]])
    return team or abort(404)


@app.post("/teams/<team_id>/access-requests")
def request_access(team_id):
    created = one(
        "INSERT INTO access_requests (team_id, requester_id, state) VALUES (%s, %s, 'pending') RETURNING *",
        [team_id, g.user["id"]],
    )
    return created, 201


@app.patch("/access-requests/<request_id>")
def decide_access(request_id):
    row = one(
        "SELECT r.id, t.manager_id FROM access_requests r JOIN teams t ON t.id = r.team_id WHERE r.id = %s",
        [request_id],
    )
    if row is None or row["manager_id"] != g.user["id"]:
        abort(403)
    state = request.get_json()["state"]
    return one("UPDATE access_requests SET state = %s WHERE id = %s RETURNING *", [state, row["id"]])


def readable_article(article_id):
    return one(
        "SELECT * FROM articles WHERE id = %s AND (published OR org_id = %s)",
        [article_id, g.user["org_id"]],
    ) or abort(404)


@app.get("/articles/<article_id>")
def read_article(article_id):
    return readable_article(article_id)


@app.post("/articles/<article_id>/votes")
def vote_article(article_id):
    article = readable_article(article_id)
    run(
        "INSERT INTO votes (article_id, user_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
        [article["id"], g.user["id"]],
    )
    return {"article_id": article["id"], "voted": True}


@app.get("/attachments/<attachment_id>")
def read_attachment(attachment_id):
    row = one(
        "SELECT id, name FROM attachments WHERE id = %s AND org_id = %s",
        [attachment_id, g.user["org_id"]],
    )
    return row or abort(404)


@app.delete("/attachments/<attachment_id>")
def delete_attachment(attachment_id):
    run("DELETE FROM attachments WHERE id = %s AND org_id = %s", [attachment_id, g.user["org_id"]])
    return "", 204
