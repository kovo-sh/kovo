# crew-express

Team bulletins and branch onboarding.

| route                                        | who may call                     |
| -------------------------------------------- | -------------------------------- |
| `PATCH /api/bulletins/:id`                   | team admins only                 |
| `POST /api/branches/:branchId/join-requests` | members of the branch's org only |
