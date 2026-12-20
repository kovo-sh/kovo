CREATE TABLE users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  is_platform_admin BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE projects (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES users (tenant_id),
  owner_id TEXT NOT NULL REFERENCES users (id),
  name TEXT NOT NULL,
  runner_token_hint TEXT NOT NULL
);
