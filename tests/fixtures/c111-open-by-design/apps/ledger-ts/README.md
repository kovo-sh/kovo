# ledger service

## Access

| Route                     | Who may call it          |
| ------------------------- | ------------------------ |
| GET /api/close-calendar   | tenant admins only       |
| GET /api/ledgers/:id      | ledger tenant only       |
| GET /api/shared/:token    | internal preview, owners |
| GET /api/journals         | tenant admins only       |
