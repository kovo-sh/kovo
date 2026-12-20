# fleet service

## Access

| Route                        | Who may call it         |
| ---------------------------- | ----------------------- |
| GET /api/dispatch-board      | fleet admins only       |
| GET /api/vehicles/:id        | vehicle tenant only     |
| GET /api/trip-links/:token   | vehicle tenant only     |
| GET /api/maintenance-logs    | fleet admins only       |
