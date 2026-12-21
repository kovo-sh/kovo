# records-express

Org records and saved reports.

| route                       | who may call                          |
| --------------------------- | ------------------------------------- |
| `GET /api/records/template` | record viewers of the owning org only |
| `GET /api/reports/:name`    | report analysts only                  |
