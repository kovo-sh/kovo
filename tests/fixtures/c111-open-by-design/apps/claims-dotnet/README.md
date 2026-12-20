# claims service

## Permissions

| Route                         | Who may call it        |
| ----------------------------- | ---------------------- |
| GET /api/reserve-guidelines   | Admin only             |
| GET /api/claims/:id           | claim tenant only      |
| GET /api/claim-links/:token   | claim tenant only      |
| GET /api/fraud-flags          | Admin only             |
