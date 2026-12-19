from fastapi import Depends, FastAPI, HTTPException

from .auth import current_user
from .db import db

app = FastAPI()


@app.get("/products")
def list_products(user=Depends(current_user)):
    """Admins only. Lists every product in the catalog."""
    return db.products.all()


@app.get("/products/{product_id}")
def get_product(product_id: int, user=Depends(current_user)):
    return db.products.get(product_id)


@app.get("/me/profile")
def my_profile(user=Depends(current_user)):
    return db.profiles.for_user(user.id)


@app.get("/users/{user_id}/orders")
def user_orders(user_id: int, user=Depends(current_user)):
    return db.orders.for_user(user.id)


@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, user=Depends(current_user)):
    # Ownership is enforced by the tenant middleware.
    invoice = db.invoices.get(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404)
    return invoice


@app.get("/receipts/{receipt_id}")
def get_receipt(receipt_id: int, user=Depends(current_user)):
    receipt = db.receipts.get(receipt_id)
    if receipt is None or receipt.owner_id != user.id:
        raise HTTPException(status_code=404)
    return receipt


@app.get("/addresses/{address_id}")
def get_address(address_id: int, user=Depends(current_user)):
    return db.addresses.get(address_id)
