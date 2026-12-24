# app-a

Item tracker with public posts and suggestion boards.

| route                                   | who may call |
| --------------------------------------- | ------------ |
| `PATCH /api/items/:id/tags`             | admins only  |
| `PUT /api/me/preferences`               | admins only  |
| `POST /api/boards/:boardId/suggestions` | admins only  |
| `POST /api/posts/:id/comments`          | admins only  |
| `PATCH /api/labels/:id`                 | admins only  |
