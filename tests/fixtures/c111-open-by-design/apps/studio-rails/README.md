# design studio

## Permissions

| Route                      | Who may call it          |
| -------------------------- | ------------------------ |
| GET /api/style-guides      | workspace admins only    |
| GET /api/drafts/:id        | draft workspace only     |
| GET /api/previews/:token   | draft workspace only     |
| GET /api/brand-kits        | workspace admins only    |
