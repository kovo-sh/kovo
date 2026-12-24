# app-e

Shared storefront.

| route                                    | who may call |
| ---------------------------------------- | ------------ |
| `PATCH /products/:id/reorder-point`      | admins only  |
| `PATCH /accounts/:accountId/preferences` | admins only  |
| `POST /stores/:storeId/reviews`          | admins only  |
| `POST /wishlists/:id/claims`             | admins only  |
| `POST /invoices/:id/archive`             | admins only  |
