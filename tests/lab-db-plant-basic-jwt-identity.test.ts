/**
 * Credential-derived persona identity (RFC 7617 `Basic` user-id / RFC 7519 JWT `sub`) for the lab DB plant and seed
 * adoption (Rung 1, hermetic, `$0`, < 5s, no Docker, no network beyond 127.0.0.1; neutral synthetic credentials).
 *
 * Codec + wire gate (`lab-db-plant-credential-principal.ts`): only a credentialed `2xx` non-redirect answer whose
 * carrier-less negative control was NOT `2xx` mints a principal; the password is dropped at decode and a principal
 * serializes without its value. Resolver (`lab-db-plant-identity.ts`, real SQLite): a principal names its row ONLY on a
 * principal table's text / uuid primary key or single-column UNIQUE text column, and a row two cross-tenant personas
 * both resolve refuses both. Real process (`scripts/kovo-db-plant.mts --auto`, PATH `docker` shim + 127.0.0.1 app
 * without any current-user route): wire-accepted static `Basic` personas resolve and plant; a rejected credential stays
 * `identity_unresolved`; nothing credential-valued reaches stdout / stderr.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { inspect } from 'node:util'
import { DatabaseSync } from 'node:sqlite'
import { plantPersonaOf, type WhoamiOutcome } from '../scripts/lib/db-plant-whoami.mts'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  type CredentialAcceptance,
  type CredentialControlWire,
  credentialCarrierOf,
  CredentialPrincipal,
} from '../src/server/runtime/lab/lab-db-plant-credential-principal.ts'
import { resolveIdentities } from '../src/server/runtime/lab/lab-db-plant-identity.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption.ts'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const PASSWORD = 'testpw'
const basic = (user: string, password = PASSWORD) =>
  `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`
const b64url = (doc: unknown) => Buffer.from(JSON.stringify(doc)).toString('base64url')
const jwt = (payload: Record<string, unknown>) =>
  `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url(payload)}.c2lnbmF0dXJl`
const DENIED: CredentialControlWire = { kind: 'status', status: 401 }

/** A wire-accepted principal of `headers` (2xx credentialed, 401 negative control). */
function principalOf(headers: Record<string, string>): CredentialPrincipal {
  const accepted = CredentialPrincipal.accept(credentialCarrierOf(headers), 200, DENIED)
  assert.equal(accepted.kind, 'accepted')
  if (accepted.kind !== 'accepted') throw new Error('unreachable')
  return accepted.principal
}

const credentialPersona = (
  handle: string,
  tenant: string | null,
  headers: Record<string, string>,
) => ({ handle, tenant, identities: [principalOf(headers)] }) satisfies LabPlantPersona

describe('credential codec and 2xx wire gate', () => {
  test('Basic user-id: only the text before the first colon; the control drops just the carrier', () => {
    const carrier = credentialCarrierOf({
      Authorization: basic('officer_a'),
      'X-Tenant': 'default',
    })
    assert.deepEqual(carrier, {
      kind: 'carrier',
      scheme: 'basic_userid',
      value: 'officer_a',
      controlHeaders: { 'X-Tenant': 'default' },
    })
    assert.ok(!JSON.stringify(carrier).includes(PASSWORD))
  })

  test('JWT sub from a Bearer token, a whole header value, or one cookie pair (signature ignored)', () => {
    const token = jwt({ sub: 'subject-7f3a' })
    for (const [headers, control] of [
      [{ authorization: `Bearer ${token}` }, {}],
      [{ 'X-Session': token }, {}],
      [{ Cookie: `theme=dark; sess=${token}` }, { Cookie: 'theme=dark' }],
    ] as const) {
      assert.deepEqual(credentialCarrierOf(headers), {
        kind: 'carrier',
        scheme: 'jwt_sub',
        value: 'subject-7f3a',
        controlHeaders: control,
      })
    }
  })

  test('no RFC carrier, malformed tokens, or two different values never yield a principal', () => {
    assert.deepEqual(credentialCarrierOf({ 'X-Api-Key': 'key-0001' }), { kind: 'none' })
    assert.deepEqual(credentialCarrierOf({ Authorization: 'Bearer opaque-token-0001' }), {
      kind: 'none',
    })
    const noColon = `Basic ${Buffer.from('officer_a').toString('base64')}`
    const emptyUser = `Basic ${Buffer.from(':pw').toString('base64')}`
    for (const raw of [noColon, emptyUser, 'Basic !!!notbase64', `Bearer ${jwt({ sub: 7 })}`])
      assert.deepEqual(credentialCarrierOf({ Authorization: raw }), { kind: 'none' }, raw)
    const unsigned = `${b64url({ typ: 'JWT' })}.${b64url({ sub: 'x' })}.sig`
    assert.deepEqual(credentialCarrierOf({ 'X-Session': unsigned }), { kind: 'none' })
    assert.deepEqual(
      credentialCarrierOf({
        Authorization: basic('officer_a'),
        'X-Session': jwt({ sub: 'other' }),
      }),
      { kind: 'ambiguous' },
    )
  })

  test('FP 1: a 401 / 403 / 302 credentialed answer, a 2xx control, or no control never accepts', () => {
    const carrier = credentialCarrierOf({ Authorization: basic('officer_a') })
    const reasons = (accepted: CredentialAcceptance) =>
      accepted.kind === 'rejected' ? accepted.reason : accepted.kind
    for (const status of [401, 403, 302, 500])
      assert.equal(
        reasons(CredentialPrincipal.accept(carrier, status, DENIED)),
        'credentialed_not_2xx',
      )
    const control = (status: number): CredentialControlWire => ({ kind: 'status', status })
    assert.equal(
      reasons(CredentialPrincipal.accept(carrier, 200, control(200))),
      'anonymous_control_2xx',
    )
    assert.equal(reasons(CredentialPrincipal.accept(carrier, 200, control(302))), 'accepted')
    assert.equal(
      reasons(CredentialPrincipal.accept(carrier, 200, { kind: 'not_sent' })),
      'anonymous_control_not_sent',
    )
    assert.equal(
      reasons(CredentialPrincipal.accept(carrier, 200, { kind: 'transport_error' })),
      'anonymous_control_transport_error',
    )
  })

  test('a principal serializes and inspects without its value or the password', () => {
    const principal = principalOf({ Authorization: basic('officer_a') })
    assert.equal(principal.value, 'officer_a')
    const persona = { handle: 'p', tenant: null, identities: [principal] }
    for (const text of [JSON.stringify(persona), inspect(persona, { depth: 9 })])
      for (const needle of ['officer_a', PASSWORD]) assert.ok(!text.includes(needle), text)
  })

  test('plantPersonaOf: an accepted principal replaces the handle; a rejected one keeps the handle', () => {
    const entry = loadPersonaBundleFile(
      bundle(mkdtempSync(join(root, 'entry-')), [
        headerPersona('persona_a', 'tenant-a', 'http://127.0.0.1:9', basic('officer_a')),
      ]),
    )[0]!
    const accepted = CredentialPrincipal.accept(
      credentialCarrierOf({ Authorization: basic('officer_a') }),
      200,
      DENIED,
    )
    const unreadable: WhoamiOutcome = {
      handle: entry.handle,
      kind: 'failed',
      reason: 'pointer_not_scalar',
      credential: accepted,
    }
    const [only] = plantPersonaOf(entry, unreadable).identities
    assert.ok(only instanceof CredentialPrincipal && only.value === 'officer_a')
    const denied: WhoamiOutcome = { handle: entry.handle, kind: 'failed', reason: 'status_401' }
    assert.deepEqual(plantPersonaOf(entry, denied).identities, ['persona_a'])
  })
})

// ------------------------------------------------------------------------------------------------ resolver (SQLite)

const CONTAINER_DB_FILE = '/srv/app/lab.db'
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const root = mkdtempSync(join(tmpdir(), 'kovo-db-basic-jwt-id-'))
after(() => rmSync(root, { recursive: true, force: true }))

function sqliteEngine(dbFile: string): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return argv.at(-1) === DOCKER_LABEL ? 'ctr-app\n' : ''
      if (argv[0] === 'inspect')
        return JSON.stringify([
          '/lab-app-1',
          [`DATABASE_URL=sqlite://${CONTAINER_DB_FILE}`],
          '/srv',
        ])
      if (argv[2] === 'find') return `${CONTAINER_DB_FILE}\n`
      assert.equal(argv[2], 'sqlite3')
      const db = new DatabaseSync(dbFile)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return String(Object.values(db.prepare(sql).get() ?? {})[0] ?? '')
      } finally {
        db.close()
      }
    },
  }
}

function seeded(schema: string): string {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  db.close()
  return file
}

/** Each persona's identity row (`table:pk`) or refusal reason. */
async function identitiesOf(schema: string, personas: readonly LabPlantPersona[]) {
  const conn = { engine: 'sqlite', container: 'ctr-app', file: CONTAINER_DB_FILE } as const
  const plant = createDbPlant(conn, sqliteEngine(seeded(schema)))
  const graph = await plant.introspect(signal)
  const resolved = await resolveIdentities(plant, graph, personas, signal)
  return resolved.map(o => (o.kind === 'row' ? `${o.row.table}:${o.row.pk}` : o.reason))
}

/** `m_appuser.username` is declared UNIQUE; `m_note` rows reference their creator and an assignee. */
const appuserSchema = (username = 'TEXT NOT NULL UNIQUE', extra = '') => `
  CREATE TABLE m_appuser (id INTEGER PRIMARY KEY, username ${username}, firstname TEXT);
  CREATE TABLE m_note (
    id INTEGER PRIMARY KEY,
    createdby_id INTEGER NOT NULL REFERENCES m_appuser(id),
    assigned_id INTEGER NOT NULL REFERENCES m_appuser(id),
    note TEXT
  );
  INSERT INTO m_appuser VALUES (1, 'mifos', 'App'), (2, 'officer_a', 'Ada'), (3, 'officer_b', 'Bo'), (9, 'staff', 'S');
  ${extra}
`

const OFFICERS = [
  credentialPersona('persona_m', 'tenant-m', { Authorization: basic('mifos') }),
  credentialPersona('persona_a', 'tenant-a', { Authorization: basic('officer_a') }),
  credentialPersona('persona_b', 'tenant-b', { Authorization: basic('officer_b') }),
]

describe('credential principal resolution (catalog keys only)', () => {
  test('TP 1: wire-accepted Basic user-ids resolve against UNIQUE(username)', async () => {
    assert.deepEqual(await identitiesOf(appuserSchema(), OFFICERS), [
      'm_appuser:1',
      'm_appuser:2',
      'm_appuser:3',
    ])
  })

  test('TP 2: a JWT sub resolves on a text primary key and on a UNIQUE text column', async () => {
    const schema = `
      CREATE TABLE konto (schluessel TEXT PRIMARY KEY, anzeige TEXT);
      CREATE TABLE nutzer (id INTEGER PRIMARY KEY, extern TEXT UNIQUE);
      CREATE TABLE eintrag (
        id INTEGER PRIMARY KEY, konto TEXT REFERENCES konto(schluessel), nutzer_id INTEGER REFERENCES nutzer(id)
      );
      INSERT INTO konto VALUES ('subject-k1', 'K'), ('subject-k2', 'L');
      INSERT INTO nutzer VALUES (5, 'subject-n5');
    `
    const personas = [
      credentialPersona('p1', 't1', { Authorization: `Bearer ${jwt({ sub: 'subject-k1' })}` }),
      credentialPersona('p2', 't2', { Cookie: `sess=${jwt({ sub: 'subject-n5' })}` }),
    ]
    assert.deepEqual(await identitiesOf(schema, personas), ['konto:subject-k1', 'nutzer:5'])
  })

  test('FP 2: a non-UNIQUE text column or an integer primary key never matches a principal', async () => {
    const plain = appuserSchema('TEXT NOT NULL')
    assert.deepEqual(await identitiesOf(plain, OFFICERS), [
      'identity_unresolved',
      'identity_unresolved',
      'identity_unresolved',
    ])
    const byId = [credentialPersona('persona_n', 'tenant-n', { Authorization: basic('9') })]
    assert.deepEqual(await identitiesOf(appuserSchema(), byId), ['identity_unresolved'])
  })

  test('FP 3: two cross-tenant personas resolving ONE row refuse both (identity_shared)', async () => {
    const shared = [
      credentialPersona('persona_x', 'tenant-x', { Authorization: basic('mifos') }),
      credentialPersona('persona_y', 'tenant-y', { Authorization: basic('mifos', 'other-pw') }),
      OFFICERS[1]!,
    ]
    assert.deepEqual(await identitiesOf(appuserSchema(), shared), [
      'identity_shared',
      'identity_shared',
      'm_appuser:2',
    ])
    // A plain exact value of another tenant naming the same row also vetoes the credential row.
    const mixed = [
      OFFICERS[1]!,
      { handle: 'persona_z', tenant: 'tenant-z', identities: ['officer_a'] },
    ]
    assert.deepEqual(await identitiesOf(appuserSchema(), mixed), [
      'identity_shared',
      'identity_shared',
    ])
  })

  test('FP 4: a password equal to a UNIQUE value never matches', async () => {
    const personas = [
      credentialPersona('persona_q', 'tenant-q', { Authorization: basic('nobody', 'officer_b') }),
    ]
    assert.deepEqual(await identitiesOf(appuserSchema(), personas), ['identity_unresolved'])
  })

  test('a principal and an exact value naming different rows refuse identity_ambiguous', async () => {
    const both = { ...OFFICERS[1]!, identities: ['officer_b', ...OFFICERS[1]!.identities] }
    assert.deepEqual(await identitiesOf(appuserSchema(), [both]), ['identity_ambiguous'])
  })

  test('rows of two tables settle only by declared FK dominance, else identity_ambiguous', async () => {
    const twoTables = (fk: string) => `
      CREATE TABLE haupt (id INTEGER PRIMARY KEY, kennung TEXT UNIQUE);
      CREATE TABLE neben (id INTEGER PRIMARY KEY, haupt_id INTEGER ${fk}, kennung TEXT UNIQUE);
      CREATE TABLE blatt (id INTEGER PRIMARY KEY, neben_id INTEGER REFERENCES neben(id), haupt_id INTEGER REFERENCES haupt(id));
      INSERT INTO haupt VALUES (1, 'officer_a');
      INSERT INTO neben VALUES (2, 1, 'officer_a');
    `
    const persona = [OFFICERS[1]!]
    assert.deepEqual(await identitiesOf(twoTables('REFERENCES haupt(id)'), persona), ['haupt:1'])
    assert.deepEqual(await identitiesOf(twoTables(''), persona), ['identity_ambiguous'])
  })
})

// ------------------------------------------------------------------------------------------------ seed adoption

const MARK = 'kovo_tc_3d4e5f60718293a4b5c6d7e8f90a1b2c'
/** officer_a's note, assigned to an unattributed staff user (the shape an unresolved outsider makes unprovable). */
const adoptSchema = appuserSchema(
  'TEXT NOT NULL UNIQUE',
  `INSERT INTO m_note VALUES (70, 2, 9, '${MARK}');`,
)
/** The clean twin: officer_a's note assigned to officer_a herself (no non-owner principal parent). */
const ownSchema = appuserSchema(
  'TEXT NOT NULL UNIQUE',
  `INSERT INTO m_note VALUES (70, 2, 2, '${MARK}');`,
)

async function adopt(personas: readonly LabPlantPersona[], schema = adoptSchema) {
  const outcome = await runLabSeedAdoption({
    exec: sqliteEngine(seeded(schema)),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas,
    requests: [{ persona: 'persona_a', plaintext: MARK }],
    signal,
  })
  assert.equal(outcome.kind, 'adopted')
  if (outcome.kind !== 'adopted') throw new Error('unreachable')
  return outcome.rows.map(r => (r.status === 'adopted' ? `adopted:${r.table}:${r.pk}` : r.reason))
}

describe('seed adoption over credential-resolved outsiders', () => {
  test('every outsider wire-resolved: the owner row adopts (no unresolved outsider)', async () => {
    assert.deepEqual(await adopt(OFFICERS, ownSchema), ['adopted:m_note:70'])
    // Rule 3: the note shared with the unattributed staff user (no owner anchor reaches it) is never officer_a's alone.
    assert.deepEqual(await adopt(OFFICERS), ['owner_fk_unproven'])
  })

  test('a rejected outsider credential keeps the row owner_fk_unproven (6561693ea0 preserved)', async () => {
    const rejected = { handle: 'persona_b', tenant: 'tenant-b', identities: ['persona_b'] }
    assert.deepEqual(await adopt([OFFICERS[0]!, OFFICERS[1]!, rejected]), ['owner_fk_unproven'])
  })
})

// ------------------------------------------------------------------------------------------------ real process

function headerPersona(handle: string, tenantRef: string, origin: string, secret: string) {
  return {
    handle,
    roleLabel: 'member',
    tenantRef,
    authKind: 'header',
    headerName: 'Authorization',
    originAllowlist: [origin],
    secret,
    extraHeaders: { 'X-Tenant': 'default' },
  }
}

function bundle(dir: string, personas: readonly unknown[]): string {
  const file = join(dir, 'personas.json')
  writeFileSync(file, JSON.stringify({ version: 1, personas }), { mode: 0o600 })
  chmodSync(file, 0o600)
  return file
}

/** PATH `docker` shim: `ps` lists one app container, `inspect` its SQLite URL, `exec sqlite3` runs node:sqlite. */
function installDockerShim(dir: string, dbFile: string): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write('ctr-app\\n'); process.exit(0) }
if (argv[0] === 'inspect') {
  process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv/app']))
  process.exit(0)
}
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3' || argv.at(-2) !== ${JSON.stringify(CONTAINER_DB_FILE)}) process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) process.stdout.write(String(Object.values(db.prepare(sql).get() || {})[0] ?? ''))
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
}

/** 127.0.0.1 app with NO current-user route: `GET /api/offices` answers 200 to an accepted Basic header, else 401. */
async function startApp(
  t: TestContext,
  accepted: ReadonlySet<string>,
  seen: string[],
): Promise<string> {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const auth = req.headers.authorization ?? null
    seen.push(`${req.method} ${req.url} ${auth === null ? 'anonymous' : 'credentialed'}`)
    if (req.url !== '/api/offices' || auth === null || !accepted.has(auth)) {
      res.writeHead(401).end()
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify([{ id: 1 }]))
  })
  return listener.origin
}

describe('kovo-db-plant --auto: static Basic personas without a current-user route', () => {
  test('wire-accepted user-ids plant FK-owned rows; a rejected credential stays unresolved', async t => {
    const dir = mkdtempSync(join(root, 'cli-'))
    const dbFile = seeded(appuserSchema())
    installDockerShim(dir, dbFile)
    const seen: string[] = []
    const good = [basic('mifos'), basic('officer_a')]
    const origin = await startApp(t, new Set(good), seen)
    const input = bundle(dir, [
      headerPersona('persona_m', 'tenant-m', origin, good[0]!),
      headerPersona('persona_a', 'tenant-a', origin, good[1]!),
      headerPersona('persona_b', 'tenant-b', origin, basic('officer_b', 'wrong-pw')),
    ])
    const args = [
      '--auto',
      '--plant',
      '--personas',
      input,
      '--write-personas',
      join(dir, 'out.json'),
    ]
    args.push(
      '--compose-project',
      'lab',
      '--json',
      '--whoami-path',
      '/api/offices',
      '--whoami-pointer',
      '',
    )
    const res = await spawnAsync(t, process.execPath, ['scripts/kovo-db-plant.mts', ...args], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: '',
        PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
        DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
      },
      signal: t.signal,
    })
    assert.equal(res.status, 0, res.stderr)
    const report = JSON.parse(res.stdout.trim().split('\n').at(-1)!) as Record<string, unknown>
    const accepted = { kind: 'accepted', principal: { scheme: 'basic_userid' } }
    assert.deepEqual(report['whoami'], [
      { handle: 'persona_m', kind: 'failed', reason: 'pointer_not_scalar', credential: accepted },
      { handle: 'persona_a', kind: 'failed', reason: 'pointer_not_scalar', credential: accepted },
      { handle: 'persona_b', kind: 'failed', reason: 'status_401' },
    ])
    // Each accepted credential was re-sent once without its carrier (the negative control); the rejected one never.
    assert.deepEqual(seen, [
      'GET /api/offices credentialed',
      'GET /api/offices anonymous',
      'GET /api/offices credentialed',
      'GET /api/offices anonymous',
      'GET /api/offices credentialed',
    ])
    const refusals = (report['databases'] as { identityRefusals: unknown[] }[])[0]!.identityRefusals
    assert.deepEqual(refusals, [{ persona: 'persona_b', reason: 'identity_unresolved' }])
    const db = new DatabaseSync(dbFile)
    const owners = db.prepare('SELECT createdby_id AS c FROM m_note ORDER BY id').all()
    db.close()
    assert.ok(owners.length > 0)
    assert.ok(
      owners.every(o => o['c'] === 1 || o['c'] === 2),
      JSON.stringify(owners),
    )
    for (const needle of [PASSWORD, 'wrong-pw', 'officer_a', 'mifos', ...good])
      assert.ok(!res.stdout.includes(needle) && !res.stderr.includes(needle), needle)
  })
})
