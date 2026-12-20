from flask import Flask, abort, g, jsonify, request

from auth import login_required, require_role
from db import query

app = Flask(__name__)


@app.get("/api/tags")
@login_required
def tags():
    slugs = request.args.getlist("slug")
    if slugs:
        marks = ",".join("?" for _ in slugs)
        rows = query(f"SELECT id FROM tags WHERE slug IN ({marks})", slugs)
        return jsonify({"ids": [r["id"] for r in rows]})
    require_role("admin")
    rows = query("SELECT id, slug, label, created_by, internal_note FROM tags")
    return jsonify({"tags": [dict(r) for r in rows]})


@app.get("/api/tags/<int:tag_id>")
@login_required
def get_tag(tag_id):
    require_role("admin")
    rows = query("SELECT id, slug, label, created_by, internal_note FROM tags WHERE id = ?", [tag_id])
    if not rows:
        abort(404)
    return jsonify(dict(rows[0]))


@app.get("/api/tickets")
@login_required
def tickets():
    tag_ids = request.args.getlist("tag", type=int)
    marks = ",".join("?" for _ in tag_ids) or "NULL"
    rows = query(
        "SELECT t.id, t.title FROM tickets t JOIN ticket_tags tt ON tt.ticket_id = t.id "
        f"WHERE t.tenant_id = ? AND tt.tag_id IN ({marks})",
        [g.user.tenant_id, *tag_ids],
    )
    return jsonify({"tickets": [dict(r) for r in rows]})
