// The scripts the one-shot services of the lab's Supabase stack (`lab-supabase.mjs`) run in their containers, and the error
// lines they print, which `lab-supabase-reports.mjs` reads. A running lab holds them in its override, byte for byte.

/** Where the app's `supabase` folder is mounted in the migrate and seed services. */
export const APP_DIR = '/supabase'
/** Where the migrate service has each of `supabase.schemaFiles`, at its repo path: psql names a failing file by it. */
export const REPO_DIR = '/repo'

/** What a one-shot's own error line starts with. */
export const ERROR_MARK = 'kovo error: '
/** Healthy means Storage has run its own migrations (`depends_on`), so this is Kovo's fault and no migration's. */
export const NO_STORAGE_TABLES = 'Supabase Storage has not created its tables'
/** The recorded schema files are not the ones asked for: neither they nor the migrations can run on what is there. */
export const OTHER_SCHEMA = 'this database was made with other `supabase.schemaFiles`'
/** psql that stops at the first error; the connection comes from the libpq variables. */
const PSQL = 'psql -X -q -v ON_ERROR_STOP=1'
/** The roles the services sign in as, which the image creates without a password. Not logged: `log_statement` is `ddl`. */
export const ROLES_SCRIPT = `${PSQL} <<'SQL'
\\set password \`printf %s "$PGPASSWORD"\`
set log_statement = 'none';
alter role authenticator with password :'password';
alter role supabase_auth_admin with password :'password';
alter role supabase_storage_admin with password :'password';
SQL`
/**
 * Apply each migration the database has not recorded, in the CLI's own history table. One transaction per file, like the
 * CLI; a file Postgres refuses to run in one (SQLSTATE 25001, such as CREATE INDEX CONCURRENTLY) runs again without.
 * First it makes sure Storage has created its tables: apps put policies on them, and every later migration may build on those.
 * An argument that is a whole path is one of `supabase.schemaFiles`: it runs the same way, recorded in Kovo's own table.
 */
export const MIGRATE_SCRIPT = `set -eu
if [ "$(${PSQL} -At -c "select count(*) from pg_tables where schemaname = 'storage' and tablename in ('buckets', 'objects')")" != 2 ]; then
  echo "${ERROR_MARK}${NO_STORAGE_TABLES}" >&2
  exit 1
fi
${PSQL} <<'SQL'
create schema if not exists supabase_migrations;
create table if not exists supabase_migrations.schema_migrations (version text not null primary key);
alter table supabase_migrations.schema_migrations add column if not exists statements text[];
alter table supabase_migrations.schema_migrations add column if not exists name text;
create table if not exists supabase_migrations.seed_files (path text not null primary key, hash text not null);
create table if not exists supabase_migrations.kovo_schema_files (path text not null primary key, hash text not null);
SQL
schema=
for file in "$@"; do
  case "$file" in /*) schema="$schema\${schema:+
}\${file#${REPO_DIR}/}" ;; esac
done
other=$(${PSQL} -At -v wanted="$schema" <<'SQL'
with wanted as (select unnest(string_to_array(:'wanted', chr(10))) as path)
select exists (select path from supabase_migrations.kovo_schema_files except select path from wanted)
  or (exists (select from supabase_migrations.schema_migrations)
    and exists (select path from wanted except select path from supabase_migrations.kovo_schema_files));
SQL
)
if [ "$other" != f ]; then
  echo '${ERROR_MARK}${OTHER_SCHEMA}' >&2
  exit 1
fi
if [ "$KOVO_AUTO_EXPOSE" = false ] && [ "$(${PSQL} -At -c 'select (select count(*) from supabase_migrations.schema_migrations) +
  (select count(*) from supabase_migrations.kovo_schema_files)')" = 0 ]; then
  ${PSQL} <<'SQL'
alter default privileges for role postgres in schema public
  revoke select, insert, update, delete on tables from anon, authenticated, service_role;
alter default privileges for role postgres in schema public
  revoke usage, select on sequences from anon, authenticated, service_role;
alter default privileges for role postgres in schema public
  revoke execute on functions from anon, authenticated, service_role;
SQL
fi
echo "reset role; insert into supabase_migrations.schema_migrations(version, name) values (:'version', :'name');" > /tmp/record.sql
echo "reset role; insert into supabase_migrations.kovo_schema_files(path, hash) values (:'version', :'name');" > /tmp/record-schema.sql
for file in "$@"; do
  case "$file" in
  /*)
    version=\${file#${REPO_DIR}/}
    name=$(sha256sum "$file" | cut -d ' ' -f 1)
    path=$file record=/tmp/record-schema.sql known='kovo_schema_files where path'
    what="schema file $version" failed="schema file $version failed"
    ;;
  *)
    version=\${file%%_*}
    name=\${file#*_}
    name=\${name%.sql}
    path="${APP_DIR}/migrations/$file" record=/tmp/record.sql known='schema_migrations where version'
    what=$file failed="migration $file failed\${schema:+ after the schema files}"
    ;;
  esac
  apply() { ${PSQL} -v VERBOSITY=verbose -v version="$version" -v name="$name" "$@" -f "$path" -f "$record"; }
  recorded=$(echo "select count(*) from supabase_migrations.$known = :'version'" |
    ${PSQL} -At -v version="$version")
  [ "$recorded" = 0 ] || continue
  if ! apply --single-transaction 2>/tmp/error; then
    if ! grep -q 'ERROR:  25001:' /tmp/error || ! apply 2>/tmp/error; then
      cat /tmp/error >&2
      echo "${ERROR_MARK}$failed" >&2
      exit 1
    fi
  fi
  echo "kovo: applied $what"
done
${PSQL} -c "notify pgrst, 'reload schema'"`
/** Run the seed files once per database, in one transaction with the record that they ran. */
export const SEED_SCRIPT = `set -eu
[ "$#" -gt 0 ] || exit 0
if [ "$(${PSQL} -At -c 'select count(*) from supabase_migrations.seed_files')" != 0 ]; then
  echo 'kovo: this database is already seeded'
  exit 0
fi
echo 'reset role;' > /tmp/record.sql
files=$#
for file in "$@"; do
  hash=$(sha256sum "${APP_DIR}/$file" | cut -d ' ' -f 1)
  echo "insert into supabase_migrations.seed_files(path, hash) values ('$file', '$hash');" >> /tmp/record.sql
  set -- "$@" -f "${APP_DIR}/$file"
done
shift "$files"
if ! ${PSQL} --single-transaction "$@" -f /tmp/record.sql; then
  echo 'kovo error: the seed failed' >&2
  exit 1
fi
echo 'kovo: seeded'`
/**
 * Create or update the lab's accounts through Auth's admin API. An unchanged password is left alone: setting it again
 * would sign the account out everywhere. Prints no password and no key.
 */
export const BOOTSTRAP_SCRIPT = `
const { AUTH_URL, SERVICE_ROLE_KEY, ACCOUNTS } = process.env
const ask = async (method, path, body) => {
  const headers = { authorization: 'Bearer ' + SERVICE_ROLE_KEY, 'content-type': 'application/json' }
  const res = await fetch(AUTH_URL + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
  return { status: res.status, body: JSON.parse((await res.text()) || 'null') }
}
const fail = (account, why) => {
  console.error('kovo error: account ' + account.email + ': ' + why)
  process.exit(1)
}
const must = (account, what, res) => {
  if (res.status !== 200) fail(account, what + ' answered ' + res.status + ' ' + (res.body?.error_code ?? '') + ' ' + (res.body?.msg ?? ''))
  return res.body
}
const find = async account => {
  for (let page = 1; ; page++) {
    const { users } = must(account, 'listing the users', await ask('GET', '/admin/users?per_page=1000&page=' + page))
    if ((users ?? []).length === 0) return undefined
    const user = users.find(u => u.email === account.email)
    if (user !== undefined) return user
  }
}
for (const account of JSON.parse(ACCOUNTS)) {
  const { email, password, id, appMetadata } = account
  const user = await find(account)
  const wanted = { email_confirm: true, app_metadata: appMetadata }
  if (user === undefined) {
    must(account, 'creating it', await ask('POST', '/admin/users', { email, password, ...(id === null ? {} : { id }), ...wanted }))
    continue
  }
  if (id !== null && user.id !== id.toLowerCase())
    fail(account, 'it already exists with another id. Run kovo lab down --json, then boot again, to create it with that id')
  const signedIn = await ask('POST', '/token?grant_type=password', { email, password })
  must(account, 'updating it', await ask('PUT', '/admin/users/' + user.id, signedIn.status === 200 ? wanted : { ...wanted, password }))
}
`

/**
 * Create or update the buckets of the app's config through Storage's own API. After the seed, as the CLI does: the app's
 * SQL may insert the same buckets.
 */
export const BUCKETS_SCRIPT = `
const { STORAGE_URL, SERVICE_ROLE_KEY, BUCKETS } = process.env
const ask = async (method, path, body) => {
  const headers = { authorization: 'Bearer ' + SERVICE_ROLE_KEY, 'content-type': 'application/json' }
  const res = await fetch(STORAGE_URL + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
  const text = await res.text()
  if (res.ok) return JSON.parse(text)
  console.error('kovo error: ' + method + ' ' + path + ' of Supabase Storage answered ' + res.status + ' ' + text)
  process.exit(1)
}
const wanted = JSON.parse(BUCKETS)
const have = new Set(wanted.length === 0 ? [] : (await ask('GET', '/bucket')).map(b => b.id))
for (const { id, ...bucket } of wanted) {
  if (have.has(id)) await ask('PUT', '/bucket/' + encodeURIComponent(id), bucket)
  else await ask('POST', '/bucket', { id, name: id, ...bucket })
}
`
