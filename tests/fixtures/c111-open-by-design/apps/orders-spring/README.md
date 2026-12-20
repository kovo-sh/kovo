# orders service

## Roles

| Route                     | Who may call it               |
| ------------------------- | ----------------------------- |
| GET /api/promotions       | ADMIN only                    |
| GET /api/tracking/:token  | order tenant only             |
| GET /api/refunds/pending  | ADMIN only                    |
| POST /api/refunds/:id/*   | ADMIN or SUPERVISOR           |
