from flask import Flask
from authz import require_role
from models import Invoice, g, render_pdf, statement_for

app = Flask(__name__)

# TODO: admin only
@app.route("/invoices", methods=["GET"])
def list_invoices():
    return {"invoices": []}


@app.route("/invoices/<invoice_id>", methods=["PUT"])
@require_role("admin")
def update_invoice(invoice_id):
    return {"id": invoice_id}


@app.route("/invoices/<invoice_id>", methods=["DELETE"])
def delete_invoice(invoice_id):
    return "", 204


@app.route("/accounts/<account_id>/statement", methods=["GET"])
def account_statement(account_id):
    return {"statement": statement_for(g.user.account_id)}


@app.route("/invoices/<invoice_id>/pdf", methods=["GET"])
def invoice_pdf(invoice_id):
    return render_pdf(Invoice.get(invoice_id))
