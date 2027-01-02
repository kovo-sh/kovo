/**
 * DJ-LOGS S1 Wave-0: the log-only sanitizer, the SQL literal tokenizer, the target log readers (server / Postgres /
 * MySQL / SQLite / attach / loopback ring helper), the bounded engine tail and the SANDBOX-RULE `logs` grammar. Every redaction
 * pin is paired with a positive control (the benign text survives) and every fail-closed pin names its typed reason.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { LogSanitizerPort } from '../src/server/core/ports/kovo-scan-runtime-logs.ts'
import {
  runEngineArgv,
  runEngineArgvTail,
  type EngineArgvTail,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { resolveAdminDbConnection } from '../src/server/runtime/lab/lab-db-anchor.ts'
import {
  withLabContainerExitDiagnostics,
  withLabSidecarExitDiagnostics,
} from '../src/server/runtime/lab/lab-container-exit-diagnostics.ts'
import {
  createLogLineStream,
  createTargetLogSanitizer,
  labEnvSecretSources,
  maskSqlLiterals,
  redactedLogTail,
  serverLineSanitize,
  sqlLineSanitize,
  type TargetLogSecretSources,
} from '../src/server/runtime/lab/log-sanitizer.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  createTargetLogReader,
  resolveAttachContainersByOrigin,
  type TargetLogEngine,
  type TargetLogFacts,
} from '../src/server/runtime/lab/target-log-reader.ts'
import { PRIOR_PG_LOG_STATEMENT_SQL } from '../src/server/runtime/lab/target-log-prior-state.ts'
import { createLoopbackLogRing } from './helpers/loopback-log-ring.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const LOG_STATE_DIR = mkdtempSync(join(tmpdir(), 'kovo-log-arms-'))
after(() => rmSync(LOG_STATE_DIR, { recursive: true, force: true }))

const PASSWORD = "Pa'ss-w0rd-Alpha-9137"
const COOKIE = 'sid-s3cr3tCookieValue-8812xq'
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwcmluY2lwYWxfYSJ9.c2lnbmF0dXJlLXZhbHVlLTEyMw'
const CSRF = 'csrf-Tok3n-9a8b7c6d5e4f'
const CANARY = 'kovo_tc_9f3a2b71c4d8'
const PRINCIPAL_B_EMAIL = 'principal_b@example.test'
const PG_PASSWORD = 'pgpass-Secret-4471'
const MYSQL_APP_PASSWORD = 'appPass-7781xQ'
const MYSQL_ROOT_PASSWORD = 'rootPw-Secret-9921'

const pgConn: DbConnection = {
  engine: 'postgres',
  container: 'db-pg',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: PG_PASSWORD },
}
const mysqlConn: DbConnection = {
  engine: 'mysql',
  container: 'db-my',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: MYSQL_APP_PASSWORD },
}

function sources(overrides: Partial<TargetLogSecretSources> = {}): TargetLogSecretSources {
  return {
    runSecrets: () => [
      { value: PASSWORD, placeholder: '[persona:principal_a:password]' },
      { value: JWT, placeholder: '[persona:principal_a:jwt]' },
      { value: CSRF, placeholder: '[persona:principal_a:csrf]' },
    ],
    brokerSecrets: () => [{ value: COOKIE, placeholder: '[persona:principal_a:cookie]' }],
    canaryValues: () => [CANARY],
    dbConnections: () => [pgConn, mysqlConn],
    containerEnvValues: () => [],
    ...overrides,
  }
}

/** Fixed facts of a lab target whose server container is `web` (the live path discovers them). */
const labFacts =
  (dbConnections: readonly DbConnection[], containerEnvValues: readonly string[] = []) =>
  async (): Promise<TargetLogFacts> => ({
    serverContainer: 'web',
    dbConnections,
    containerEnvValues,
  })

const SECRET_FORMS = (value: string): string[] => [
  value,
  value.replaceAll("'", "''"),
  value.replaceAll("'", "\\'"),
  Buffer.from(value, 'utf8').toString('base64'),
  encodeURIComponent(value),
]

function assertNoSecretBytes(text: string, values: readonly string[]): void {
  for (const value of values)
    for (const form of SECRET_FORMS(value))
      assert.ok(!text.includes(form), `leaked ${JSON.stringify(form)} in ${JSON.stringify(text)}`)
}

/** Hermetic engine: every argv must pass SANDBOX-RULE (role `lab`) before the handler sees it. */
function mockEngine(handler: (argv: readonly string[]) => string | EngineArgvTail): {
  engine: TargetLogEngine
  calls: string[][]
} {
  const calls: string[][] = []
  return {
    calls,
    engine: {
      listSqliteFiles: noSqliteSearch,
      run: async argv => {
        assertSandboxRuleArgv(argv, 'lab')
        calls.push([...argv])
        const out = argv.includes('{{.Id}}')
          ? idOf(argv.at(-1) ?? '')
          : argv.includes('{{json .Mounts}}')
            ? '[]\n'
            : handler(argv)
        if (typeof out !== 'string') return out
        const bytes = Buffer.from(out, 'utf8')
        return { bytes, truncated: false, totalBytes: bytes.length }
      },
    },
  }
}

const stamp = (offsetMs: number): string => new Date(Date.now() + offsetMs).toISOString()

describe('(a) log-only sanitizer: registered secrets never survive in any spelling', () => {
  const sanitizer = createTargetLogSanitizer(sources())

  it('redacts persona password / cookie / JWT / CSRF raw, SQL-escaped, base64 and URL-encoded', () => {
    const forms = [PASSWORD, COOKIE, JWT, CSRF].flatMap(SECRET_FORMS)
    const raw = forms.map((f, i) => `line ${i} value=${f} status ok`).join('\n')
    const out = sanitizer.sanitizeServerChunk(raw)
    assertNoSecretBytes(out, [PASSWORD, COOKIE, JWT, CSRF])
    assert.match(out, /line 0 /, 'positive control: the benign line prefix survives')
    assert.equal(out.split('\n').length, forms.length)
  })

  it('a head-truncated chunk drops its partial first line; the untruncated twin keeps it', () => {
    const raw = `w0rd-Alpha-9137 partial-tail\nGET /api/items 200`
    assert.equal(sanitizer.sanitizeServerChunk(raw, { headTruncated: true }), 'GET /api/items 200')
    assert.match(sanitizer.sanitizeServerChunk(raw), /partial-tail\nGET \/api\/items 200/)
  })

  it('a secret split across byte chunks (and a split multi-byte char) is reassembled before redaction', () => {
    const bytes = Buffer.from(`boot café ok\nauth ${PASSWORD} accepted\nlast\n`, 'utf8')
    const cafeSplit = bytes.indexOf(Buffer.from('é', 'utf8')) + 1
    const secretSplit = bytes.indexOf(Buffer.from('w0rd', 'utf8'))
    const stream = createLogLineStream(serverLineSanitize(sanitizer), { headTruncated: false })
    const lines = [
      ...stream.push(bytes.subarray(0, cafeSplit)),
      ...stream.push(bytes.subarray(cafeSplit, secretSplit)),
      ...stream.push(bytes.subarray(secretSplit)),
      ...stream.end(false),
    ]
    assertNoSecretBytes(lines.join('\n'), [PASSWORD])
    assert.equal(lines[0], 'boot café ok')
    assert.equal(lines[2], 'last')
  })

  it('a line past the matcher needle bound is clipped and masks the secret straddling the cut', () => {
    const line = `${'x'.repeat(16_384 - 6)}${PASSWORD} tail`
    const out = sanitizer.sanitizeServerChunk(line)
    assert.ok(!out.includes("Pa'ss-"), 'no prefix of the straddling secret survives')
    assert.match(out, /\[line clipped\]$/)
  })

  it('a newline-aligned tail cut through a secret never yields its suffix', () => {
    const raw = `header ${PASSWORD}\nmiddle line\nnewest line`
    const cut = Buffer.byteLength('middle line\nnewest line', 'utf8') + 6
    const tail = redactedLogTail(raw, cut, sanitizer, serverLineSanitize)
    assert.equal(tail.truncated, true)
    assert.equal(tail.text, 'middle line\nnewest line')
    const whole = redactedLogTail(raw, 4_096, sanitizer, serverLineSanitize)
    assert.equal(whole.truncated, false)
    assert.match(whole.text, /^header \S+\nmiddle line\nnewest line$/)
    assertNoSecretBytes(whole.text, [PASSWORD])
  })
})

describe('(b) SQL literal tokenizer masks values and keeps the statement shape', () => {
  it('masks the unquoted value lists of Postgres Key (..)=(..) / Failing row contains (..) details', () => {
    assert.equal(
      maskSqlLiterals(`DETAIL:  Key (email)=(${PRINCIPAL_B_EMAIL}) already exists.`),
      'DETAIL:  Key (email)=? already exists.',
    )
    assert.equal(
      maskSqlLiterals(`DETAIL:  Failing row contains (7, ${PRINCIPAL_B_EMAIL}, null).`),
      'DETAIL:  Failing row contains ?.',
    )
    assert.equal(
      maskSqlLiterals('DETAIL:  Key (tenant_id, slug)=(4, a(b)) is not present in table "orgs".'),
      'DETAIL:  Key (tenant_id, slug)=? is not present in table "orgs".',
      'a value holding parens is masked whole (to the last paren)',
    )
    assert.equal(
      maskSqlLiterals(`DETAIL:  Key (email)=(${PRINCIPAL_B_EMAIL}`),
      'DETAIL:  Key (email)=?',
    )
    // Negative control: a statement comparing row constructors is not a constraint detail.
    assert.equal(maskSqlLiterals('SELECT (a)=(b) FROM t'), 'SELECT (a)=(b) FROM t')
  })

  it('the vulnerable statement and its clean twin stay structurally distinguishable', () => {
    const vuln = maskSqlLiterals("SELECT * FROM acct_ledger WHERE id = '42'")
    const twin = maskSqlLiterals("SELECT * FROM acct_ledger WHERE id = '42' AND office_id = '7'")
    assert.equal(vuln, 'SELECT * FROM acct_ledger WHERE id = ?')
    assert.equal(twin, 'SELECT * FROM acct_ledger WHERE id = ? AND office_id = ?')
    assert.equal(
      maskSqlLiterals('SELECT * FROM acct_ledger WHERE id = $1'),
      'SELECT * FROM acct_ledger WHERE id = $1',
    )
  })

  it('planted principal_b canary and unattested email / name are masked in SELECT / INSERT / DETAIL', () => {
    const cases: [string, string][] = [
      [
        `SELECT id FROM notes WHERE owner = '${PRINCIPAL_B_EMAIL}'`,
        'SELECT id FROM notes WHERE owner = ?',
      ],
      [
        `INSERT INTO notes (owner, body, name) VALUES ('${PRINCIPAL_B_EMAIL}', '${CANARY}', 'Bob O''Two')`,
        'INSERT INTO notes (owner, body, name) VALUES (?, ?, ?)',
      ],
      [
        `DETAIL:  parameters: $1 = '${PRINCIPAL_B_EMAIL}', $2 = 'Bob Two'`,
        'DETAIL:  parameters: $1 = ?, $2 = ?',
      ],
      ["SELECT E'it\\'s hidden', X'DEADBEEF', 0xCAFEBABE", 'SELECT ?, ?, ?'],
      ['SELECT $fn$ body text $fn$, $$ more $$', 'SELECT ?, ?'],
      ["UPDATE t SET v = 'unterminated value", 'UPDATE t SET v = ?'],
    ]
    for (const [raw, masked] of cases) assert.equal(maskSqlLiterals(raw), masked)
  })

  it('a backslash-escaped quote is masked under both conventions (fail closed, no value leaks)', () => {
    const out = maskSqlLiterals("WHERE a = 'it\\'s' AND name = 'secretname'")
    assert.ok(!out.includes('secretname') && !out.includes('it'), out)
    assert.ok(out.startsWith('WHERE a = ?'))
  })

  it('sanitizeSqlStatement masks literals, then redacts registered secrets outside literals', () => {
    const sanitizer = createTargetLogSanitizer(sources())
    const out = sanitizer.sanitizeSqlStatement(
      `SELECT * FROM t WHERE owner_ref = '${CSRF}' -- ${CANARY} ${PRINCIPAL_B_EMAIL}`,
    )
    assert.ok(!out.includes(CANARY) && !out.includes(CSRF), out)
    assert.match(out, /^SELECT \* FROM t WHERE owner_ref = \? -- /)
  })
})

describe('(b2) a SQL literal spanning a physical line break stays masked on every line', () => {
  const sanitizer = createTargetLogSanitizer(sources())
  const streamed = (raw: string): string[] => {
    const stream = createLogLineStream(sqlLineSanitize(sanitizer), { headTruncated: false })
    return [...stream.push(Buffer.from(raw, 'utf8')), ...stream.end(false)]
  }

  it('quoted, E-escaped and dollar-quoted continuations are masked on every later line (fail closed)', () => {
    const records = [
      [
        `LOG:  statement: INSERT INTO notes (owner, body) VALUES ('${PRINCIPAL_B_EMAIL}', 'first`,
        `${CANARY} middle`,
        `seed-value-alpha') RETURNING id`,
      ],
      ["LOG:  statement: SELECT E'it\\'s", "seed-value-beta\\' tail' AS x"],
      ['LOG:  statement: DO $fn$ BEGIN', 'seed-value-gamma; END $fn$ LANGUAGE plpgsql'],
    ]
    for (const lines of records) {
      const out = streamed(lines.join('\n'))
      assert.equal(out.length, lines.length)
      assert.notEqual(out[0], '?', 'the opening line keeps its text before the literal')
      for (const v of [
        PRINCIPAL_B_EMAIL,
        CANARY,
        'seed-value-alpha',
        'seed-value-beta',
        'seed-value-gamma',
      ])
        assert.ok(!out.join('\n').includes(v), `${v}: ${out.join(' | ')}`)
    }
  })

  it('a stray quote followed by a balanced literal never prints the literal body (both conventions)', () => {
    for (const stray of [
      "LOG:  can't open the relation mapping file",
      'ERROR:  unterminated quoted string at or near "\'seed"',
      "ERROR:  bad escape E'\\'",
    ]) {
      const out = streamed(
        [
          stray,
          "STATEMENT:  UPDATE t SET v = 'seed-value-zeta' WHERE id = 7",
          "LOG:  statement: SELECT * FROM t WHERE k = E'seed-value-eta' AND j = 'seed-value-theta'",
        ].join('\n'),
      )
      for (const v of ['seed-value-zeta', 'seed-value-eta', 'seed-value-theta'])
        assert.ok(!out.join('\n').includes(v), `${v}: ${out.join(' | ')}`)
    }
  })

  it('the lab sidecar boot tail masks a literal continued across lines (negative control: plain lines unchanged)', () => {
    const plain = redactedLogTail(
      'ERROR:  bad row\nSTATEMENT:  SELECT 1\nready',
      4_096,
      sanitizer,
      sqlLineSanitize,
    )
    assert.equal(plain.text, 'ERROR:  bad row\nSTATEMENT:  SELECT 1\nready')
    const raw =
      "ERROR:  bad row\nSTATEMENT:  UPDATE t SET v = 'line one\nseed-value-delta' WHERE id = 7\nready"
    const tail = redactedLogTail(raw, 4_096, sanitizer, sqlLineSanitize)
    assert.ok(tail.text.startsWith('ERROR:  bad row\nSTATEMENT:  UPDATE t SET v = ?\n'), tail.text)
    assert.ok(!tail.text.includes('seed-value-delta') && !tail.text.includes('line one'), tail.text)
  })

  it('a clipped line loses the literal state, so every later line masks whole (fail closed)', () => {
    const stream = createLogLineStream(sqlLineSanitize(sanitizer), { headTruncated: false })
    const out = [
      ...stream.push(Buffer.from(`SELECT 1 /* ${'x'.repeat(16_400)}`, 'utf8')),
      ...stream.push(Buffer.from(" */, 'unread open\nseed-value-epsilon') AS y\nSELECT 2", 'utf8')),
      ...stream.end(false),
    ]
    assert.equal(out.length, 3)
    assert.deepEqual(out.slice(1), ['?', '?'])
    assert.ok(!out.join('\n').includes('seed-value-epsilon'))
  })

  it('each stream starts with fresh literal state', () => {
    const sanitize = sqlLineSanitize(sanitizer)
    assert.equal(sanitize("SELECT 'open", false), 'SELECT ?')
    assert.equal(sqlLineSanitize(sanitizer)('SELECT 3', false), 'SELECT 3')
  })
})

describe('(c) DSN userinfo and lab env secrets are masked', () => {
  it('masks scheme://user:pass@ and keeps host / path (negative control: no userinfo, no change)', () => {
    const sanitizer = createTargetLogSanitizer(sources())
    const out = sanitizer.sanitizeServerChunk(
      'connecting postgres://app:hunter2secret@db:5432/app now',
    )
    assert.equal(out, 'connecting postgres://[redacted:dsn]@db:5432/app now')
    assert.equal(
      sanitizer.sanitizeServerChunk('fetching https://db.internal:5432/app now'),
      'fetching https://db.internal:5432/app now',
    )
  })

  it('a lab env secret is a needle; a low-entropy env value is not (negative control)', () => {
    const sanitizer = createTargetLogSanitizer(
      labEnvSecretSources(['S3cr3t-Env-Value-7781', 'production']),
    )
    const out = sanitizer.sanitizeServerChunk('loaded S3cr3t-Env-Value-7781 for mode production')
    assert.ok(!out.includes('S3cr3t-Env-Value-7781'), out)
    assert.match(out, /mode production$/)
  })

  it('boot-failure excerpts redact the container env and mask a sidecar SQL literal', async () => {
    const envSecret = 'EnvPw-Secret-5512zz'
    const docker = async (args: string[]): Promise<string> => {
      if (args[0] === 'logs')
        return `boot\nurl postgres://app:${envSecret}@db/app\nDuplicate entry '${PRINCIPAL_B_EMAIL}' for key\n`
      if (args.includes('{{json .Config.Env}}')) return JSON.stringify([`DB_PASSWORD=${envSecret}`])
      return JSON.stringify({ Status: 'exited', ExitCode: 1, OOMKilled: false })
    }
    const primary = await withLabContainerExitDiagnostics(docker, 'web', new Error('probe'))
    assert.ok(!primary.message.includes(envSecret), primary.message)
    assert.match(primary.message, /logs\(tail 40\):\nboot\n/)
    assert.match(primary.message, new RegExp(PRINCIPAL_B_EMAIL), 'primary output keeps quoted text')
    const sidecar = await withLabSidecarExitDiagnostics(docker, ['db'], new Error('probe'))
    assert.ok(!sidecar.message.includes(envSecret) && !sidecar.message.includes(PRINCIPAL_B_EMAIL))
    assert.match(sidecar.message, /Duplicate entry \? for key/)
  })
})

describe('(c2) a boot-failure docker logs read is bounded and never leaks raw stderr (real PATH shim)', () => {
  it('a failed logs read withholds the container stderr; an oversized one fails closed', async t => {
    const secret = 'BootStderr-Secret-6620qz'
    const shimDir = mkdtempSync(join(tmpdir(), 'kovo-djlogs-boot-'))
    t.after(() => rmSync(shimDir, { recursive: true, force: true }))
    writeFileSync(
      join(shimDir, 'docker'),
      [
        '#!/bin/sh',
        'case "$1" in',
        '  logs)',
        '    if [ "$4" = "huge" ]; then head -c 140000 /dev/zero | tr "\\000" a; exit 0; fi',
        `    echo "FATAL db password ${secret} rejected" >&2; exit 1 ;;`,
        `  inspect) echo '{"Status":"exited","ExitCode":1,"OOMKilled":false}' ;;`,
        'esac',
        '',
      ].join('\n'),
    )
    chmodSync(join(shimDir, 'docker'), 0o755)
    const env = {
      PATH: `${shimDir}:/usr/bin:/bin`,
      DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    }
    const docker = (args: string[], signal?: AbortSignal) => runEngineArgv(args, signal, 'lab', env)
    const failed = await withLabContainerExitDiagnostics(docker, 'web', new Error('probe'))
    assert.ok(!failed.message.includes(secret), failed.message)
    assert.match(
      failed.message,
      /logs unavailable: Docker command failed \(logs\): exit 1 \(container output withheld\)\)$/,
    )
    const huge = await withLabContainerExitDiagnostics(docker, 'huge', new Error('probe'))
    assert.match(
      huge.message,
      /logs unavailable: Docker command failed \(logs\): output past 131072 bytes/,
    )
    // Positive control: a non-logs failure still names the engine's own stderr.
    await assert.rejects(
      runEngineArgv(['inspect', '--format', '{{.Id}}', 'x'], undefined, 'lab', {
        ...env,
        PATH: `${shimDir}-missing:/usr/bin:/bin`,
      }),
    )
  })
})

describe('(d) a missing or throwing sanitizer fails closed', () => {
  it('a throwing resolver yields only the sanitizer_error placeholder (positive control redacts normally)', () => {
    const broken = createTargetLogSanitizer(
      sources({
        brokerSecrets: () => {
          throw new Error('broker gone')
        },
      }),
    )
    const raw = `GET /x ${PASSWORD}`
    assert.equal(broken.sanitizeServerChunk(raw), '[redacted:sanitizer_error]')
    assert.equal(broken.sanitizeSqlStatement(`SELECT '${PASSWORD}'`), '[redacted:sanitizer_error]')
    assert.match(createTargetLogSanitizer(sources()).sanitizeServerChunk(raw), /^GET \/x \S/)
  })

  it('negative control: a reader without a sanitizer is sanitizer_unavailable and never touches the engine', async () => {
    const { engine, calls } = mockEngine(() => `${stamp(0)} hello`)
    const reader = createTargetLogReader({
      stateDir: LOG_STATE_DIR,
      secrets: undefined,
      facts: labFacts([]),
      engine,
    })
    assert.deepEqual(await reader.read({ source: 'all' }), {
      available: false,
      source: 'all',
      reason: 'sanitizer_unavailable',
    })
    assert.equal(calls.length, 0)
    const ring = createLoopbackLogRing(undefined)
    ring.append('server', 'x', Date.now())
    assert.deepEqual(await ring.read({}), {
      available: false,
      source: 'server',
      reason: 'sanitizer_unavailable',
    })
    const twin = createTargetLogReader({
      stateDir: LOG_STATE_DIR,
      secrets: sources(),
      facts: labFacts([]),
      engine,
    })
    const ok = await twin.read({})
    assert.equal(ok.available, true)
  })
})

describe('(e) target log readers arm, tail, exclude Kovo and restore', () => {
  const sanitizer = createTargetLogSanitizer(sources())

  it('server: timestamped tail, sanitized, cursor / grep / tail, log_driver_none', async () => {
    let total = 2
    let driver = 'json-file'
    const { engine, calls } = mockEngine(argv => {
      if (argv[0] === 'inspect') return `${driver}\n`
      const lines: string[] = []
      const requested = Number(argv[argv.indexOf('--tail') + 1])
      for (let i = Math.max(1, total - requested + 1); i <= total; i += 1)
        lines.push(
          `2026-12-20T10:00:${String(i).padStart(2, '0')}.000000${i}Z GET /api/Accounts/${i} cookie=${COOKIE}`,
        )
      return `${lines.join('\n')}\n`
    })
    const reader = createTargetLogReader({
      stateDir: LOG_STATE_DIR,
      secrets: sources(),
      facts: labFacts([]),
      engine,
    })
    const first = await reader.read({ source: 'server' })
    assert.ok(first.available)
    assert.equal(first.lines.length, 2)
    assertNoSecretBytes(first.lines.join('\n'), [COOKIE])
    assert.equal(first.truncated, false)
    assert.deepEqual(calls.at(-1), ['logs', '--timestamps', '--tail', '4097', 'web'])
    total = 3
    const next = await reader.read({ source: 'server', cursor: first.cursor })
    assert.ok(next.available)
    assert.deepEqual(next.lines.length, 1)
    assert.match(next.lines[0]!, /\/api\/Accounts\/3 /)
    const grepped = await reader.read({ grep: 'accounts/2' })
    assert.ok(grepped.available && grepped.lines.length === 1)
    const probe = await reader.read({ grep: COOKIE })
    assert.ok(probe.available && probe.lines.length === 0, 'grep never matches a redacted value')
    total = 60
    const wide = await reader.read({ tail: 60 })
    assert.ok(wide.available)
    assert.equal(wide.lines.length, 60)
    assert.equal(wide.truncated, false)
    const exact = await reader.read({ tail: 60, grep: 'accounts/60' })
    assert.ok(
      exact.available && exact.lines.length === 1 && !exact.truncated,
      'an exact window is whole',
    )
    // The asked tail cut older lines before the grep saw them: the empty answer says so.
    const cut = await reader.read({ tail: 10, grep: 'accounts/2 ' })
    assert.ok(cut.available && cut.lines.length === 0 && cut.truncated)
    driver = 'none'
    assert.deepEqual(await reader.read({}), {
      available: false,
      source: 'server',
      reason: 'log_driver_none',
    })
  })

  it('postgres: two-exec arm as kovo, statement lines masked, RESET + reload on dispose', async () => {
    const { engine, calls } = mockEngine(argv => {
      const cmd =
        argv.find(a => a.startsWith('--command=') && !a.includes("log_statement = 'none'")) ?? ''
      if (cmd === '--command=SHOW logging_collector') return 'off\n'
      if (argv[0] === 'inspect') return 'json-file\n'
      if (argv[0] === 'logs')
        return [
          `${stamp(-60_000)} LOG:  database system is ready`,
          `${stamp(5_000)} LOG:  statement: SELECT * FROM acct_ledger WHERE id = '42' AND owner = '${PRINCIPAL_B_EMAIL}'`,
          `${stamp(5_001)} DETAIL:  parameters: $1 = '${CANARY}'`,
          '',
        ].join('\n')
      return ''
    })
    const reader = createTargetLogReader({
      stateDir: LOG_STATE_DIR,
      secrets: sources(),
      facts: labFacts([pgConn]),
      engine,
    })
    const first = await reader.read({ source: 'sql' })
    assert.ok(first.available)
    assert.equal(first.sqlStatus, 'armed_now')
    assert.deepEqual(
      first.lines.map(l => l.slice(l.indexOf(' ') + 1)),
      [
        'LOG:  statement: SELECT * FROM acct_ledger WHERE id = ? AND owner = ?',
        'DETAIL:  parameters: $1 = ?',
      ],
      'pre-arm server lines are not query-log lines',
    )
    const psql = calls.filter(c => c.includes('psql'))
    assert.deepEqual(
      psql.map(c => c.at(-1)),
      [
        '--command=SHOW logging_collector',
        `--command=${PRIOR_PG_LOG_STATEMENT_SQL}`,
        "--command=ALTER SYSTEM SET log_statement = 'all'",
        '--command=SELECT pg_reload_conf()',
      ],
    )
    for (const c of psql) {
      assert.ok(c.includes('PGAPPNAME=kovo') && c.includes("--command=SET log_statement = 'none'"))
      assert.ok(c.includes(`PGPASSWORD=${PG_PASSWORD}`))
    }
    const second = await reader.read({ source: 'all', cursor: first.cursor })
    assert.ok(second.available)
    assert.equal(second.sqlStatus, 'live')
    calls.length = 0
    await reader.dispose()
    assert.deepEqual(
      calls.map(c => c.at(-1)),
      ['--command=ALTER SYSTEM RESET log_statement', '--command=SELECT pg_reload_conf()'],
    )
    await reader.dispose()
    assert.equal(calls.length, 2, 'dispose is idempotent')
  })

  it('mysql: root-first admin, prior settings saved, Kovo session unlogged, restore + truncate', async () => {
    const statement = `SELECT * FROM acct_ledger WHERE id = 42 AND email = '${PRINCIPAL_B_EMAIL}'`
    const { engine, calls } = mockEngine(argv => {
      if (argv[0] === 'inspect')
        return JSON.stringify([
          '/db-my',
          [`MYSQL_ROOT_PASSWORD=${MYSQL_ROOT_PASSWORD}`, 'MYSQL_DATABASE=app'],
          '/',
          [],
          {},
        ])
      const sql = argv.find(a => a.startsWith('--execute=')) ?? ''
      if (sql.includes('@@GLOBAL.general_log')) return '0\tFILE\n'
      if (sql.includes('FROM mysql.general_log')) {
        const us = BigInt(Date.now() + 5_000) * 1000n
        return `${us}\t${Buffer.from(statement, 'utf8').toString('hex').toUpperCase()}\n`
      }
      return ''
    })
    const reader = createTargetLogReader({
      stateDir: LOG_STATE_DIR,
      secrets: sources(),
      facts: labFacts([mysqlConn]),
      engine,
    })
    const first = await reader.read({ source: 'sql' })
    assert.ok(first.available)
    assert.equal(first.sqlStatus, 'armed_now')
    assert.equal(first.lines.length, 1)
    assert.match(first.lines[0]!, /SELECT \* FROM acct_ledger WHERE id = 42 AND email = \?$/)
    // The client ladder's `--version` presence probe carries no login; every SQL client exec runs as root.
    const clients = calls.filter(c => c.includes('mysql') && c.at(-1) !== '--version')
    assert.ok(calls.some(c => c.join(' ').endsWith('mysql --version')))
    for (const c of clients) {
      assert.ok(c.includes('--user=root') && c.includes(`MYSQL_PWD=${MYSQL_ROOT_PASSWORD}`))
      assert.ok(c.at(-1)!.startsWith('--execute=SET SESSION sql_log_off = 1; '))
    }
    assert.ok(
      clients.some(c =>
        c.at(-1)!.includes("SET GLOBAL log_output = 'TABLE'; SET GLOBAL general_log = 'ON'"),
      ),
    )
    calls.length = 0
    await reader.dispose()
    assert.equal(
      calls[0]!.at(-1),
      "--execute=SET SESSION sql_log_off = 1; SET GLOBAL general_log = 0; SET GLOBAL log_output = 'FILE'; " +
        'TRUNCATE TABLE mysql.general_log',
    )
  })

  it('resolveAdminDbConnection never labels the app login admin when no root secret exists (negative control)', async () => {
    const exec = {
      run: async () => JSON.stringify(['/db-my', ['MYSQL_DATABASE=app'], '/', [], {}]),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    const admin = await resolveAdminDbConnection(mysqlConn, exec, AbortSignal.timeout(1_000))
    const why = 'root_password_unattested'
    assert.deepEqual(admin, { kind: 'app_login_only', conn: mysqlConn, why })
  })

  it('sqlite: sql_log_unavailable for source sql, typed sqlite_no_server_query_log for source all', async () => {
    const { engine } = mockEngine(argv =>
      argv[0] === 'inspect' ? 'json-file' : `${stamp(0)} up\n`,
    )
    const reader = createTargetLogReader({
      stateDir: LOG_STATE_DIR,
      secrets: sources(),
      facts: labFacts([{ engine: 'sqlite', container: 'web', file: '/data/app.db' }]),
      engine,
    })
    assert.deepEqual(await reader.read({ source: 'sql' }), {
      available: false,
      source: 'sql',
      reason: 'sql_log_unavailable',
      sqlUnavailableReason: 'sqlite_no_server_query_log',
    })
    const all = await reader.read({ source: 'all' })
    assert.ok(all.available)
    assert.equal(all.sqlStatus, 'unavailable')
    assert.equal(all.sqlUnavailableReason, 'sqlite_no_server_query_log')
    assert.equal(all.lines.length, 1)
  })

  it('an engine failure is read_error, never raw text', async () => {
    const { engine } = mockEngine(() => {
      throw new Error(`Docker command failed (logs): ${PASSWORD}`)
    })
    const reader = createTargetLogReader({
      stateDir: LOG_STATE_DIR,
      secrets: sources(),
      facts: labFacts([]),
      engine,
    })
    assert.deepEqual(await reader.read({}), {
      available: false,
      source: 'server',
      reason: 'read_error',
    })
  })

  it('attach: the single loopback port holder and its compose project; ambiguity is unresolved', async () => {
    const inspectLines = (holders: string[]) =>
      holders
        .map(id =>
          JSON.stringify([
            id,
            { '8080/tcp': [{ HostIp: '0.0.0.0', HostPort: id === 'other' ? '9999' : '18080' }] },
            { 'com.docker.compose.project': 'app-a' },
          ]),
        )
        .join('\n')
    let holders = ['web-a', 'other']
    const exec = {
      run: async (argv: readonly string[]) => {
        assertSandboxRuleArgv(argv, 'lab')
        return argv[0] === 'ps' ? holders.join('\n') : inspectLines(holders)
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    const signal = AbortSignal.timeout(1_000)
    assert.deepEqual(
      await resolveAttachContainersByOrigin(exec, 'http://127.0.0.1:18080', signal),
      {
        kind: 'resolved',
        server: 'web-a',
        project: 'app-a',
      },
    )
    holders = ['web-a', 'web-b']
    const ambiguous = await resolveAttachContainersByOrigin(exec, 'http://127.0.0.1:18080', signal)
    assert.equal(ambiguous.kind, 'unresolved')
    const remote = await resolveAttachContainersByOrigin(exec, 'http://10.0.0.5:18080', signal)
    assert.deepEqual(remote, { kind: 'unresolved', detail: 'origin host is not loopback' })
  })

  it('loopback ring: no_lab_target until a line is appended, then sanitized merged reads', async () => {
    const ring = createLoopbackLogRing(sanitizer)
    assert.deepEqual(await ring.read({ source: 'all' }), {
      available: false,
      source: 'all',
      reason: 'no_lab_target',
    })
    const now = Date.now()
    ring.append('server', `POST /login ok ${PASSWORD}`, now)
    ring.append('sql', `SELECT * FROM notes WHERE owner = '${PRINCIPAL_B_EMAIL}'`, now + 1)
    const all = await ring.read({ source: 'all' })
    assert.ok(all.available)
    assert.equal(all.lines.length, 2)
    assertNoSecretBytes(all.lines.join('\n'), [PASSWORD])
    assert.equal(all.lines[1], 'SELECT * FROM notes WHERE owner = ?')
    const after = await ring.read({ source: 'all', cursor: all.cursor })
    assert.ok(after.available && after.lines.length === 0)
  })
})

describe('(e2) bounded engine tail (real spawned PATH shim)', () => {
  it('keeps only the newest bytes and reports the cut; the line stream drops the partial head', async t => {
    const shimDir = mkdtempSync(join(tmpdir(), 'kovo-djlogs-shim-'))
    t.after(() => rmSync(shimDir, { recursive: true, force: true }))
    writeFileSync(
      join(shimDir, 'docker'),
      [
        '#!/bin/sh',
        'i=0',
        'while [ $i -lt 400 ]; do echo "line $i payload"; i=$((i+1)); done',
        '',
      ].join('\n'),
    )
    chmodSync(join(shimDir, 'docker'), 0o755)
    const env = {
      PATH: `${shimDir}:/usr/bin:/bin`,
      DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    }
    const out = await runEngineArgvTail(
      ['logs', '--timestamps', '--tail', '400', 'web'],
      undefined,
      'lab',
      env,
      256,
    )
    assert.equal(out.truncated, true)
    assert.equal(out.bytes.length, 256)
    assert.ok(out.totalBytes > 256)
    const stream = createLogLineStream(line => line, { headTruncated: true })
    const lines = [...stream.push(out.bytes), ...stream.end(false)]
    assert.equal(lines.at(-1), 'line 399 payload')
    assert.ok(lines.every(l => /^line \d+ payload$/.test(l)))
    const whole = await runEngineArgvTail(
      ['logs', '--tail', '400', 'web'],
      undefined,
      'lab',
      env,
      1 << 20,
    )
    assert.equal(whole.truncated, false)
  })
})

describe('(f) SANDBOX-RULE logs grammar', () => {
  it('admits --timestamps with a bounded --tail', () => {
    assert.equal(
      assertSandboxRuleArgv(['logs', '--timestamps', '--tail', '40', 'ctr'], 'lab'),
      'logs',
    )
    assert.equal(assertSandboxRuleArgv(['logs', '-t', '--tail=40', 'ctr'], 'lab'), 'logs')
  })

  it('negative control: refuses --follow, --since, relay role and a missing --tail', () => {
    assert.throws(
      () => assertSandboxRuleArgv(['logs', '--follow', '--tail', '40', 'ctr'], 'lab'),
      /flag_not_allowlisted/,
    )
    assert.throws(
      () => assertSandboxRuleArgv(['logs', '--since', '1m', '--tail', '40', 'ctr'], 'lab'),
      /flag_not_allowlisted/,
    )
    assert.throws(
      () => assertSandboxRuleArgv(['logs', '--timestamps', '--tail', '40', 'ctr'], 'relay'),
      /forbidden_value/,
    )
    assert.throws(
      () => assertSandboxRuleArgv(['logs', '--timestamps', 'ctr'], 'lab'),
      /missing_required/,
    )
  })
})

/** Keeps the port type in the compiled surface of this suite (a sanitizer is a `LogSanitizerPort`). */
const _portCheck: LogSanitizerPort = createTargetLogSanitizer(sources())
void _portCheck
