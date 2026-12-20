CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE branches (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), name TEXT NOT NULL);
CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL);
CREATE TABLE memberships (
  user_id TEXT NOT NULL REFERENCES users(id),
  org_id TEXT NOT NULL REFERENCES orgs(id),
  team_id TEXT NOT NULL,
  team_role TEXT NOT NULL CHECK (team_role IN ('member', 'manager', 'admin')),
  PRIMARY KEY (user_id, org_id)
);
CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, org_id TEXT NOT NULL);
CREATE TABLE bulletins (
  id TEXT PRIMARY KEY,
  team_id TEXT NOT NULL,
  visibility TEXT NOT NULL CHECK (visibility IN ('EVERYONE', 'MANAGER', 'ADMIN')),
  title TEXT NOT NULL,
  body TEXT NOT NULL
);
CREATE TABLE join_requests (
  id TEXT PRIMARY KEY,
  branch_id TEXT NOT NULL REFERENCES branches(id),
  applicant_id TEXT NOT NULL REFERENCES users(id),
  note TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
);
