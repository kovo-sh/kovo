# customer portal

## Permissions

| Route                        | Who may call it            |
| ---------------------------- | -------------------------- |
| GET /api/announcements       | staff only                 |
| GET /api/cases/:id           | case organisation only     |
| GET /api/public-links/:token | case organisation only     |
| GET /api/escalations         | org admins only            |
