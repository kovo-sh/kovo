CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL);
CREATE TABLE memberships (
  user_id TEXT NOT NULL REFERENCES users(id),
  org_id TEXT NOT NULL REFERENCES orgs(id),
  role TEXT NOT NULL CHECK (role IN ('guest', 'viewer', 'analyst', 'admin')),
  PRIMARY KEY (user_id, org_id)
);
CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, org_id TEXT NOT NULL);
CREATE TABLE records (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  title TEXT NOT NULL,
  status TEXT NOT NULL,
  priority TEXT NOT NULL,
  owner_email TEXT NOT NULL
);
CREATE TABLE report_runs (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  report TEXT NOT NULL,
  rows JSONB NOT NULL
);
