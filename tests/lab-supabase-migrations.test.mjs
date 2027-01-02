/**
 * Why a migration failed in the lab's Supabase (`packages/cli/src/lab-supabase-migrations.mjs`): a skipped migration it builds
 * on, a part of Supabase the lab does not run, or the app's own SQL. No engine. The real Postgres is in
 * `lab-supabase-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  migrationFacts,
  migrationFailureHint,
  missingObject,
  skippedMigrations,
} from '../packages/cli/src/lab-supabase-migrations.mjs'
import { diagnoseSupabaseStart } from '../packages/cli/src/lab-supabase.mjs'
import { block, lab, override } from './helpers/lab-supabase-repo.mjs'

/** The install the update advice is for. */
const INSTALL = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }

const SKIPPED = `
  -- create table public.only_a_comment (id int);
  create table if not exists public.accounts (id uuid primary key, plan text not null);
  alter table public.members add column if not exists "Seat" int;
  do $$ begin create type mood as enum ('ok'); exception when duplicate_object then null; end $$;
  create or replace function public.is_member(a uuid) returns boolean language sql as $$ select true $$;`
const FILES = {
  'supabase/migrations/012_accounts.sql': SKIPPED,
  'supabase/migrations/055_rules.sql': 'select 1;',
}
const log = error => [
  `psql:/supabase/migrations/055_rules.sql:3: ERROR:  ${error}`,
  'LOCATION:  parserOpenTable, parse_relation.c:1449',
]
const hintFor = (error, skipped, realtime = []) =>
  migrationFailureHint('migration 055_rules.sql failed', log(error), { skipped, realtime })

test('a missing object that a skipped migration creates names that migration', t => {
  const { repo, read } = lab(t, block({ skipMigrations: ['012'] }), FILES)
  const skipped = skippedMigrations(repo, read())
  assert.deepEqual(skipped, [{ file: '012_accounts.sql', sql: SKIPPED }])
  for (const error of [
    '42P01: relation "public.accounts" does not exist',
    '42P01: relation "accounts" does not exist',
    '42703: column "plan" of relation "accounts" does not exist',
    '42703: column a.plan does not exist',
    '42703: column "Seat" of relation "members" does not exist',
    '42704: type "mood" does not exist',
    '42883: function public.is_member(uuid) does not exist',
  ]) {
    const hint = hintFor(error, skipped)
    assert.match(hint, /055_rules\.sql depends on skipped migration 012_accounts\.sql/, error)
    assert.doesNotMatch(hint, /Realtime/)
  }
})

test('any other missing object blames neither the skipped migration nor Realtime', t => {
  const { repo, read } = lab(t, block({ skipMigrations: ['012'] }), FILES)
  const skipped = skippedMigrations(repo, read())
  for (const error of [
    '42P01: relation "public.only_a_comment" does not exist',
    '42P01: relation "public.account" does not exist',
    '42703: column "plan" of relation "teams" does not exist',
    '42883: operator does not exist: uuid = text',
    '42601: syntax error at or near "accounts"',
  ]) {
    const hint = hintFor(error, skipped)
    assert.doesNotMatch(hint, /depends on|Realtime|skipMigrations/, error)
    assert.match(hint, /Find what it needs in the repo/)
  }
})

test('skipping is advised only for what the lab does not run', () => {
  for (const error of [
    '42P01: relation "realtime.messages" does not exist',
    '3F000: schema "realtime" does not exist',
    '42704: publication "supabase_realtime" does not exist',
  ])
    assert.match(hintFor(error, []), /no Supabase Realtime service yet.*`supabase\.skipMigrations`/)
  const storage = hintFor('42P01: relation "storage.vector_indexes" does not exist', [])
  assert.match(storage, /Supabase Storage does not have.*`supabase\.skipMigrations`/)
  assert.equal(missingObject(['no error line']), null)
})

test("the app's migrations start only once Storage is healthy and its tables are there", async t => {
  const { doc } = override(lab(t, block()))
  const migrate = doc.services['supabase-migrate']
  assert.equal(migrate.depends_on['supabase-storage'].condition, 'service_healthy')
  const script = migrate.entrypoint[2]
  const checked = script.indexOf("schemaname = 'storage'")
  assert.ok(checked > 0 && checked < script.indexOf('for file in'), 'checked before the first one')
  const said = 'kovo error: Supabase Storage has not created its tables'
  assert.ok(script.includes(said))
  const failed = [{ service: 'supabase-migrate', state: 'exited', health: '', exitCode: 1 }]
  const tail = async () => [said]
  const diagnosis = await diagnoseSupabaseStart(INSTALL, failed, tail, () =>
    assert.fail('no SQL is read'),
  )
  assert.equal(diagnosis.fixBy, 'kovo')
})

test('every migration the lab stops at for want of Realtime is named at once, with the setting that skips them', t => {
  const sql = {
    '010_plain.sql': `create table public.realtime_jobs (id int); -- realtime.messages
      comment on table public.realtime_jobs is 'read by realtime.messages';
      alter publication supabase_realtime add table public.realtime_jobs;`,
    // Postgres looks into this body only when the trigger runs.
    '020_trigger.sql': `create function public.tell() returns trigger language plpgsql as $$ begin
      perform realtime.send('{}', 'x', 'y'); return null; end $$;`,
    '030_guarded.sql': `do $$ begin if to_regclass('realtime.messages') is not null then
        create policy a on realtime.messages for select using (true); end if; end $$;
      drop policy if exists a on realtime.messages;`,
    '035_alias.sql':
      'create view public.v as select realtime.id from public.realtime_jobs realtime;',
    '040_policy.sql': 'create policy b on "realtime"."messages" for select using (true);',
    '055_rules.sql': 'alter table realtime.messages enable row level security;',
    '060_topic.sql':
      'create function public.topic() returns text language sql as $body$ select realtime.topic() $body$;',
  }
  const files = Object.fromEntries(
    Object.entries({ '012_accounts.sql': SKIPPED, ...sql }).map(([name, text]) => [
      `supabase/migrations/${name}`,
      text,
    ]),
  )
  const { repo, read } = lab(t, block({ skipMigrations: ['012'] }), files)
  const facts = migrationFacts(repo, read())
  assert.deepEqual(facts.realtime, ['040_policy.sql', '055_rules.sql', '060_topic.sql'])

  const missing = '42P01: relation "realtime.messages" does not exist'
  const hint = hintFor(missing, facts.skipped, facts.realtime)
  assert.match(hint, /migration 055_rules\.sql failed/)
  assert.match(hint, /would stop at 040_policy\.sql, 060_topic\.sql too/)
  assert.ok(
    hint.includes('`supabase.skipMigrations` in .kovo/lab.json to ["012","040","055","060"]'),
    hint,
  )

  const owner = hintFor('42501: must be owner of schema realtime', [], [])
  assert.match(owner, /no Supabase Realtime service yet.*to \["055"\]/)
  // Another part of Supabase says nothing about these.
  const storage = hintFor(
    '42P01: relation "storage.vector_indexes" does not exist',
    [],
    facts.realtime,
  )
  assert.match(storage, /lab\.json to \["055"\]/)
})
