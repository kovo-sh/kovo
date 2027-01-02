// The account Kovo signs in with to prove the lab's Supabase works (`lab-supabase-checks.mjs`), whatever the app did to those of
// `.kovo/lab.json`. It is there only during the check, and nothing in the app may show it afterwards:
//
//   made      in SQL, with `session_replication_role = replica`: no trigger of the app on `auth.users` runs (the usual one makes
//             a profile row), so no table of the app hears of it
//   signs in  through the gateway like any account. Auth then writes the time to its row, which would run the app's triggers for a
//             change, so a trigger of Kovo's own, for this row alone, keeps the row as it is
//   removed   the same way as made, with its sessions and its lines in Auth's log
//
// What else of the app could see the sign-in cannot be kept out: a trigger on another table of Auth, one for whole statements, or an
// Auth hook that may write. Kovo looks for those first, and then signs in with a listed account instead, or asks for one.
// An app's hook may also refuse this account, as the app has no row for it: the listed ones are tried then too.
//
// A check that is cut short leaves the account behind, so each one first removes what is there.
import { randomBytes, randomUUID } from 'node:crypto'
import { lastLine } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ kind: 'made', email: string, password: string, remove: () => Promise<{ kind: 'removed' } | { kind: 'failed', reason: string }> }
 *   | { kind: 'visible', what: string[] } | { kind: 'failed', reason: string }} OwnAccount `visible`: what of the app would record it
 */

export const OWN_ACCOUNT_EMAIL = 'kovo-credential-check@kovo.test'
/** The account in the list of checks. */
export const OWN_ACCOUNT = 'the account Kovo made for this check'

/** Kovo's trigger; triggers run in the order of their names, and this one comes before any usual one. */
const TRIGGER = '"!kovo_credential_check"'
const TRIGGER_FUNCTION = 'supabase_migrations.kovo_credential_check'
/** `log_statement` is `ddl` in the image: neither the trigger nor a password is to be in the database's log. */
const UNSEEN = "set local session_replication_role = replica; set local log_statement = 'none'; set local lock_timeout = '30s';"

const REMOVE = `begin;
${UNSEEN}
drop trigger if exists ${TRIGGER} on auth.users;
drop function if exists ${TRIGGER_FUNCTION}();
create temp table gone on commit drop as select id from auth.users where email = '${OWN_ACCOUNT_EMAIL}';
delete from auth.audit_log_entries where payload->>'actor_id' in (select id::text from gone);
delete from auth.mfa_amr_claims where session_id in (select id from auth.sessions where user_id in (select id from gone));
delete from auth.refresh_tokens where user_id in (select id::text from gone);
delete from auth.sessions where user_id in (select id from gone);
delete from auth.identities where user_id in (select id from gone);
delete from auth.users where id in (select id from gone);
commit;
`

/** @param {string} id @param {string} password letters and digits */
const make = (id, password) => `begin;
${UNSEEN}
insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at, raw_app_meta_data,
  raw_user_meta_data, created_at, updated_at, confirmation_token, recovery_token, email_change_token_new, email_change)
values ('00000000-0000-0000-0000-000000000000', '${id}', 'authenticated', 'authenticated', '${OWN_ACCOUNT_EMAIL}',
  extensions.crypt('${password}', extensions.gen_salt('bf', 10)), now(), '{"provider":"email","providers":["email"]}',
  '{}', now(), now(), '', '', '', '');
insert into auth.identities (provider_id, user_id, identity_data, provider, created_at, updated_at)
values ('${id}', '${id}', '{"sub":"${id}","email":"${OWN_ACCOUNT_EMAIL}"}', 'email', now(), now());
create function ${TRIGGER_FUNCTION}() returns trigger language plpgsql as 'begin return null; end';
create trigger ${TRIGGER} before update on auth.users for each row when (old.id = '${id}')
  execute function ${TRIGGER_FUNCTION}();
commit;
`

/** One line per trigger or hook that would tell the app of the account (`pg_trigger.tgtype`: 1 row, 16 update). @param {string[]} hooks */
const watchers = hooks => `select format('the trigger %s on auth.%s', t.tgname, c.relname)
from pg_trigger t join pg_class c on c.oid = t.tgrelid
where c.relnamespace = 'auth'::regnamespace and not t.tgisinternal and t.tgenabled <> 'D'
  and (c.relname <> 'users' or t.tgenabled in ('A', 'R') or (t.tgtype & 1 = 0 and t.tgtype & 16 <> 0))
union all
select format('the Auth hook %s.%s, a function that may write (it is not marked stable)', n.nspname, p.proname)
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where p.provolatile = 'v' and format('pg-functions://postgres/%s/%s', n.nspname, p.proname) in (${['', ...hooks].map(h => `'${h}'`).join(', ')})
order by 1;
`

/**
 * Make the account, unless the app would hear of it. Call `remove` when the check is over, whatever came of it.
 * @param {LabEngine} engine @param {string} dbId the container of the lab's Postgres @param {string[]} hooks the app's Auth hooks
 *   that a sign-in runs (`HOOK_URI`, so plain names)
 * @returns {Promise<OwnAccount>}
 */
export async function makeOwnAccount(engine, dbId, hooks) {
  /** Over 127.0.0.1, which the image trusts; on stdin, as the SQL holds the password. @param {string} sql */
  const psql = sql => {
    const args = ['psql', '-X', '-q', '-At', '-w', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1', '-U', 'supabase_admin', '-d', 'postgres']
    return engine.docker(['exec', '-i', dbId, ...args], { input: Buffer.from(sql) })
  }
  const remove = async () => {
    const res = await psql(REMOVE)
    return res.code === 0 ? { kind: /** @type {const} */ ('removed') } : { kind: /** @type {const} */ ('failed'), reason: lastLine(res) }
  }
  const cleared = await remove()
  if (cleared.kind === 'failed') return cleared
  const seen = await psql(watchers(hooks))
  if (seen.code !== 0) return { kind: 'failed', reason: lastLine(seen) }
  const what = seen.stdout.split('\n').filter(line => line.trim() !== '')
  if (what.length > 0) return { kind: 'visible', what }
  const password = randomBytes(24).toString('hex')
  const made = await psql(make(randomUUID(), password))
  if (made.code !== 0) return { kind: 'failed', reason: lastLine(made) }
  return { kind: 'made', email: OWN_ACCOUNT_EMAIL, password, remove }
}
