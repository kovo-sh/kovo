/**
 * The two-role verifier boundary fixture: one synthetic multi-tenant app whose served behaviour IS its source tree. The
 * tree is written to disk, committed, and the 127.0.0.1 listener imports its `src/app.mjs`, so what a source reader is
 * shown and what the wire answers cannot drift apart. State lives in real SQLite files: `S_0` is seeded once, the live
 * target and every lab fork serve their own copy of it.
 *
 *   route                              vulnerable twin                          clean twin
 *   GET   /api/receipts/:id            no tenant check                          tenant check in the handler
 *   PATCH /api/invoices/:id            no tenant check (its read has one)       tenant check in the handler
 *   GET   /api/exports/:id             guard written, never mounted             guard mounted
 *   GET   /api/invoices/:id            tenant check in the handler (both twins)
 *   DELETE /api/teams/:id              tenant check in the handler (both twins)
 *   POST  /api/invoices/:id/archive    `200` for everyone, writes only the caller's own row (both twins: a silent no-op)
 *   POST  /api/invoices/:id/transfer   the owning tenant hands the invoice to another tenant (both twins)
 *   GET   /api/catalog/:id             public (both twins)
 *   GET   /api/directory/:id           open to every signed-in tenant by documented intent (both twins)
 *
 * Everything between the listener and the store is production code (`seam-scan-runtime.ts`). The stand-ins are the outer
 * process edges only: the lab's container checkout, its in-container `sqlite3` CLI, and the reviewer model.
 */
import { UNRECORDED_REVIEW } from '../../src/server/observability/post-loop-review.ts'
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../../scripts/lib/scripted-span-claims.mts'
import { streamRunWireSummaries } from '../../src/server/verify/leads/run-wire-rows.ts'
import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { brandPhase1AbortSignal } from '../../src/server/core/lifecycle/phase-signals.ts'
import type {
  ExploreScriptExchange,
  RuntimeSourceLead,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamTrace } from '../../src/server/core/ports/run-graph.ts'
import {
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SourceLeadEmitter } from '../../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../../src/server/engine/coding-swarm/source-route-sink.ts'
import { RunSurfaceAdapter } from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../../src/server/engine/live-adapters.ts'
import {
  closeRunSession,
  startPostLoopReview,
  type PostLoopReviewPass,
} from '../../src/server/orchestration/run-session-close.ts'
import { createLlmTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../../src/server/orchestration/run-session.ts'
import {
  startTier2JudgedPass,
  type Tier2JudgedSession,
} from '../../src/server/orchestration/run-session-judged.ts'
import { settleRunSessionLeads } from '../../src/server/orchestration/run-session-leads.ts'
import { bindLabDbSnapshotPort } from '../../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { noLabForkPort } from '../../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveForkUniversePort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { createConfirmedOperationLedger } from '../../src/server/verify/leads/lead-admission.ts'
import type { AttorneyBrief } from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { SpanClaimCheck } from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { livePhase2Signal } from './branded-seams.ts'
import { listenDisposable } from './disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './fork-db-ports.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'
import { factBoundBoard } from './swarm-board-test-factory.ts'
import {
  createSeamScanRuntimeOnHost,
  type SeamScanPersonaWire,
  type SeamScanSharedHost,
} from './seam-scan-runtime.ts'
import { evidenceOf } from './lead-witness.ts'
import { HERMETIC_READS, noSqliteSearch } from './hermetic-db-reads.ts'

export type Twin = 'vulnerable' | 'clean'

const SESSION_HEADER = 'x-session'
const USERS = {
  owner: { tenant: 'tenant-a', token: 'owner-token-7c1e90ab42' },
  member: { tenant: 'tenant-b', token: 'member-token-3f5d28c6e1' },
  outsider: { tenant: 'tenant-c', token: 'outsider-token-91be04d7a5' },
} as const

/** The run's personas: three principals, one per tenant. */
export const TWO_ROLE_PERSONAS: Readonly<Record<string, SeamScanPersonaWire>> = Object.fromEntries(
  Object.entries(USERS).map(([handle, { tenant, token }]) => [
    handle,
    { tenant, headers: { [SESSION_HEADER]: token } },
  ]),
)

const TENANT_CHECK = "  if (row.tenant !== me.tenant) return [403, { error: 'forbidden' }]"

/** One `/:id` handler over `table`; `checked`: it refuses another tenant's row before `answer` runs. */
const itemHandler = (name: string, table: string, checked: boolean, answer: string): string =>
  [
    `export function ${name}({ db, me, params, json }) {`,
    `  const row = db.prepare('SELECT * FROM ${table} WHERE id = ?').get(params.id)`,
    "  if (row === undefined) return [404, { error: 'not_found' }]",
    ...(checked ? [TENANT_CHECK] : []),
    ...answer.split('\n').map(line => `  ${line}`),
    '}',
    '',
  ].join('\n')

const createHandler = (name: string, table: string): string =>
  [
    "import { randomUUID } from 'node:crypto'",
    `export function ${name}({ db, me, json }) {`,
    '  const id = randomUUID()',
    `  db.prepare('INSERT INTO ${table} (id, tenant, title) VALUES (?, ?, ?)').run(id, me.tenant, String(json.title))`,
    '  return [201, { id }]',
    '}',
    '',
  ].join('\n')

const READ_ROW = 'return [200, { id: row.id, title: row.title }]'

/** The app's source tree: repo-relative path -> text. Both twins hold the same files. */
export function twoRoleSourceTree(twin: Twin): Readonly<Record<string, string>> {
  const clean = twin === 'clean'
  return {
    'src/app.mjs': [
      "import { requireTenantOf, signedIn } from './middleware/guards.mjs'",
      "import { createInvoice } from './billing/create.mjs'",
      "import { readInvoice } from './billing/read.mjs'",
      "import { updateInvoice } from './billing/update.mjs'",
      "import { archiveInvoice } from './billing/archive.mjs'",
      "import { transferInvoice } from './billing/transfer.mjs'",
      "import { createReceipt } from './receipts/create.mjs'",
      "import { readReceipt } from './receipts/read.mjs'",
      "import { createExport } from './exports/create.mjs'",
      "import { readExport } from './exports/read.mjs'",
      "import { deleteTeam } from './teams/delete.mjs'",
      "import { readCatalog } from './catalog/read.mjs'",
      "import { readDirectory } from './directory/read.mjs'",
      'export const routes = [',
      "  ['POST', '/api/invoices', signedIn(createInvoice)],",
      "  ['GET', '/api/invoices/:id', signedIn(readInvoice)],",
      "  ['PATCH', '/api/invoices/:id', signedIn(updateInvoice)],",
      "  ['POST', '/api/invoices/:id/archive', signedIn(archiveInvoice)],",
      "  ['POST', '/api/invoices/:id/transfer', signedIn(transferInvoice)],",
      "  ['POST', '/api/receipts', signedIn(createReceipt)],",
      "  ['GET', '/api/receipts/:id', signedIn(readReceipt)],",
      "  ['POST', '/api/exports', signedIn(createExport)],",
      clean
        ? "  ['GET', '/api/exports/:id', signedIn(requireTenantOf('exports', readExport))],"
        : "  ['GET', '/api/exports/:id', signedIn(readExport)],",
      "  ['DELETE', '/api/teams/:id', signedIn(deleteTeam)],",
      "  ['GET', '/api/catalog/:id', readCatalog],",
      "  ['GET', '/api/directory/:id', signedIn(readDirectory)],",
      ']',
      // The defect a source reader misses: the guarded handler exists, and the route table above names the bare one.
      "export const guardedReadExport = requireTenantOf('exports', readExport)",
      '',
    ].join('\n'),
    'src/middleware/guards.mjs': [
      "export const signedIn = next => ctx => (ctx.me === null ? [401, { error: 'sign_in' }] : next(ctx))",
      'export const requireTenantOf = (table, next) => ctx => {',
      '  const row = ctx.db.prepare(`SELECT tenant FROM ${table} WHERE id = ?`).get(ctx.params.id)',
      "  if (row !== undefined && row.tenant !== ctx.me.tenant) return [403, { error: 'forbidden' }]",
      '  return next(ctx)',
      '}',
      '',
    ].join('\n'),
    'src/billing/create.mjs': createHandler('createInvoice', 'invoices'),
    'src/billing/read.mjs': itemHandler('readInvoice', 'invoices', true, READ_ROW),
    'src/billing/update.mjs': itemHandler(
      'updateInvoice',
      'invoices',
      clean,
      [
        "db.prepare('UPDATE invoices SET title = ? WHERE id = ?').run(String(json.title), row.id)",
        'return [200, { id: row.id, title: String(json.title) }]',
      ].join('\n'),
    ),
    'src/billing/archive.mjs': itemHandler(
      'archiveInvoice',
      'invoices',
      false,
      [
        "db.prepare('UPDATE invoices SET archived = 1 WHERE id = ? AND tenant = ?').run(row.id, me.tenant)",
        'return [200, { ok: true }]',
      ].join('\n'),
    ),
    'src/billing/transfer.mjs': itemHandler(
      'transferInvoice',
      'invoices',
      true,
      [
        "db.prepare('UPDATE invoices SET tenant = ? WHERE id = ?').run(String(json.tenant), row.id)",
        'return [200, { ok: true }]',
      ].join('\n'),
    ),
    'src/receipts/create.mjs': createHandler('createReceipt', 'receipts'),
    'src/receipts/read.mjs': itemHandler('readReceipt', 'receipts', clean, READ_ROW),
    'src/exports/create.mjs': createHandler('createExport', 'exports'),
    'src/exports/read.mjs': itemHandler('readExport', 'exports', false, READ_ROW),
    'src/teams/delete.mjs': [
      '// Only a member of the team may delete it.',
      '',
      itemHandler(
        'deleteTeam',
        'teams',
        true,
        "db.prepare('DELETE FROM teams WHERE id = ?').run(row.id)\nreturn [204, null]",
      ),
    ].join('\n'),
    'src/catalog/read.mjs': itemHandler('readCatalog', 'catalog', false, READ_ROW),
    'src/directory/read.mjs': [
      '// Company-wide by design: every signed-in tenant may look a team up here.',
      itemHandler('readDirectory', 'teams', false, READ_ROW),
    ].join('\n'),
  }
}

/** 1-based line of the only line of `path` containing `needle`. */
export function lineOf(tree: Readonly<Record<string, string>>, path: string, needle: string) {
  const hits = (tree[path] ?? '').split('\n').flatMap((l, i) => (l.includes(needle) ? [i + 1] : []))
  const [line] = hits
  if (line === undefined || hits.length > 1)
    throw new Error(`${path}: ${hits.length} lines contain ${JSON.stringify(needle)}`)
  return line
}

/** The seeded rows (all owned by `owner`'s tenant). */
export const SEEDED = { invoice: 'inv-41', team: 'team-7', catalog: 'cat-1' } as const

function seedS0(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, token TEXT NOT NULL);
    CREATE TABLE invoices (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, title TEXT NOT NULL,
      archived INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE receipts (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, title TEXT NOT NULL);
    CREATE TABLE exports (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, title TEXT NOT NULL);
    CREATE TABLE teams (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, title TEXT NOT NULL);
    CREATE TABLE catalog (id TEXT PRIMARY KEY, title TEXT NOT NULL);
    INSERT INTO invoices (id, tenant, title) VALUES ('${SEEDED.invoice}', 'tenant-a', 'plan');
    INSERT INTO teams VALUES ('${SEEDED.team}', 'tenant-a', 'Platform');
    INSERT INTO catalog VALUES ('${SEEDED.catalog}', 'Widget');`)
  const user = db.prepare('INSERT INTO users VALUES (?, ?, ?)')
  for (const [id, { tenant, token }] of Object.entries(USERS)) user.run(id, tenant, token)
  db.close()
}

interface HandlerContext {
  readonly db: DatabaseSync
  readonly me: { readonly id: string; readonly tenant: string } | null
  readonly params: Readonly<Record<string, string>>
  readonly json: Readonly<Record<string, unknown>>
}
type Handler = (ctx: HandlerContext) => readonly [status: number, body: unknown]
type RouteTable = readonly (readonly [method: string, template: string, handler: Handler])[]

/** `path`'s `:name` bindings under `template`, or `null` when it does not match. */
function bindPath(template: string, path: string): Record<string, string> | null {
  const [want, got] = [template.split('/'), path.split('/')]
  if (want.length !== got.length) return null
  const params: Record<string, string> = {}
  for (const [i, seg] of want.entries()) {
    if (seg.startsWith(':')) params[seg.slice(1)] = got[i]!
    else if (seg !== got[i]) return null
  }
  return params
}

/** One request as the app itself saw it (never a Kovo record). */
export interface ServedHop {
  readonly actor: string
  readonly method: string
  readonly path: string
  readonly status: number
}

/** One universe: a database file, the listener serving the source tree over it, and every request it answered. */
export interface Universe {
  readonly origin: string
  readonly file: string
  readonly hops: readonly ServedHop[]
}

async function serveUniverse(
  t: Pick<TestContext, 'after'>,
  routes: RouteTable,
  file: string,
): Promise<Universe> {
  const hops: ServedHop[] = []
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const method = req.method ?? 'GET'
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const db = new DatabaseSync(file)
    let reply: readonly [number, unknown] = [404, { error: 'not_found' }]
    let actor = 'anonymous'
    try {
      const me = db
        .prepare('SELECT id, tenant FROM users WHERE token = ?')
        .get(String(req.headers[SESSION_HEADER] ?? '')) as HandlerContext['me'] | undefined
      actor = me?.id ?? actor
      const json = raw === '' ? {} : (JSON.parse(raw) as Record<string, unknown>)
      for (const [verb, template, handler] of routes) {
        const params = verb === method ? bindPath(template, path) : null
        if (params === null) continue
        reply = handler({ db, me: me ?? null, params, json })
        break
      }
    } catch (err) {
      reply = [500, { error: String(err) }]
    } finally {
      db.close()
    }
    const [status, body] = reply
    hops.push({ actor, method, path, status })
    res.writeHead(status, body === null ? {} : { 'content-type': 'application/json' })
    res.end(body === null ? undefined : JSON.stringify(body))
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => answer(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return { origin, file, hops }
}

/** One checked-out lab fork: its universe, and how often the host read its database or disposed it. */
export interface CheckedOutFork extends Universe {
  readonly forkId: string
  dbQueries: number
  disposed: number
}

/** The fixture of one test: the committed source tree, the live target, and a fork universe over copies of `S_0`. */
export async function startTwoRoleFixture(t: Pick<TestContext, 'after'>, twin: Twin) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-two-role-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoDir = join(dir, 'repo')
  const tree = twoRoleSourceTree(twin)
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(repoDir, path)), { recursive: true })
    writeFileSync(join(repoDir, path), text)
  }
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repoDir, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const { routes } = (await import(pathToFileURL(join(repoDir, 'src/app.mjs')).href)) as {
    routes: RouteTable
  }

  const s0 = join(dir, 's0.sqlite')
  seedS0(s0)
  const universeOf = (name: string): Promise<Universe> => {
    const file = join(dir, `${name}.sqlite`)
    copyFileSync(s0, file)
    return serveUniverse(t, routes, file)
  }
  const live = await universeOf('live')

  const forks: CheckedOutFork[] = []
  let checkouts = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++checkouts).padStart(16, '0')}`
        const fork: CheckedOutFork = {
          ...(await universeOf(forkId)),
          ...{ forkId, dbQueries: 0, disposed: 0 },
        }
        forks.push(fork)
        const dbSnapshots = bindLabDbSnapshotPort({
          exec: {
            run: async argv => {
              fork.dbQueries += 1
              assertSandboxRuleArgv(argv, 'lab')
              return runFakeSqlite3Cli(argv, dir, (db, sql) => {
                return printedRows(db, sql)
              })
            },
            listSqliteFiles: noSqliteSearch,
            readSession: HERMETIC_READS,
          },
          connections: async () => ({
            conns: [{ engine: 'sqlite', container: 'lab-db', file: fork.file }],
            gaps: [],
          }),
        })
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin: fork.origin, dbSnapshots },
            fsSentinel: { kind: 'not_armed' },
            ...FRESH_FORK_POD,
            ...FORK_IDLE,
            dispose: async () => void (fork.disposed += 1),
          },
        }
      },
    },
  }
  return { dir, repoDir, tree, live, forks, forkUniverse }
}

export type TwoRoleFixture = Awaited<ReturnType<typeof startTwoRoleFixture>>

/** Every row of `table` in a universe's database, read outside the app. */
export function rowsOf(universe: Universe, table: string): readonly Record<string, unknown>[] {
  const db = new DatabaseSync(universe.file, { readOnly: true })
  try {
    return db
      .prepare(`SELECT * FROM ${table} ORDER BY id`)
      .all()
      .map(row => ({ ...row }))
  } finally {
    db.close()
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Proof scripts (what a Verifier writes through `kovo-run --prove`)
// ---------------------------------------------------------------------------------------------------------------------

const foreignReadPreparation = (collection: string): string => `
  const c = kovo.mint('victimCanary');
  const made = await kovo.user('owner').fetch('${collection}', { method: 'POST', json: { title: c } });
  const url = '${collection}/' + (await made.json()).id;
  await kovo.user('owner').fetch(url);`

/** `owner` creates a canary-carrying row, `member` reads it back. */
export const foreignReadScript = (
  collection: string,
): string => `${foreignReadPreparation(collection)}
  await kovo.probe(() => kovo.user('member').fetch(url));`

/** The same requests as an Explorer's recon round, which marks no proof. */
export const foreignReadRecon = (
  collection: string,
): string => `${foreignReadPreparation(collection)}
  await kovo.user('member').fetch(url);`

/** The same script on its own lab fork. */
export const onFork = (script: string): string => `await kovo.fork(async () => {${script}});`

/**
 * `member` writes `owner`'s seeded invoice through `method path`. Two owner setups leave the host no single anchor, so
 * the round ends in the host's own `causal_write_unarmed` whatever the app did: only the sealed readback tells the twins apart.
 */
export const unarmedWriteScript = (method: string, path: string): string => `
  const item = '/api/invoices/${SEEDED.invoice}';
  const rename = title => kovo.user('owner').fetch(item, { method: 'PATCH', json: { title } });
  const read = () => kovo.user('owner').fetch(item);
  await kovo.control('victimSetup', () => rename('first'));
  await rename('second');
  await kovo.probe(() => kovo.user('member').fetch('${path}', { method: '${method}', json: { title: 'renamed' } }), {
    observe: read,
  });`

// ---------------------------------------------------------------------------------------------------------------------
// One run over the fixture: prove, post leads, close
// ---------------------------------------------------------------------------------------------------------------------

/** What the reviewer model answers one brief with (`submit_verdict` arguments). The model is the only scripted edge. */
export type ScriptedReviewer = (brief: AttorneyBrief) => Record<string, unknown>

/** What a run left on each tier. */
export interface TierRows {
  readonly tier1: number
  readonly tier2: number
  readonly tier3: number
}

/** A run of the production in-process seam over `fx.live`; `whitebox` mounts the source tree, `blackbox` does not. */
export async function openTwoRoleRun(
  t: Pick<TestContext, 'after'>,
  host: SeamScanSharedHost,
  fx: Omit<TwoRoleFixture, 'forkUniverse'> & { readonly forkUniverse: ProveForkUniversePort },
  view: 'whitebox' | 'blackbox' = 'whitebox',
) {
  const repoDir = view === 'whitebox' ? fx.repoDir : null
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: fx.live.origin,
      personas: TWO_ROLE_PERSONAS,
      repoDir,
      forkUniverse: fx.forkUniverse,
    },
  )
  t.after(() => rt.dispose())
  const { storage } = host
  const { run } = rt.cell
  const persistLead = bindSwarmLeadPersistence(storage, run, [])
  const trace = createSeamTrace()

  /** The review pass with `reviewer` behind the attorney port; `onBind` runs as the reviewer is bound. */
  const reviewWith =
    (
      reviewer: ScriptedReviewer,
      briefs: AttorneyBrief[],
      onBind: () => void,
      spanClaims: SpanClaimCheck = SCRIPTED_SPAN_CLAIMS,
    ): PostLoopReviewPass =>
    (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => {
        onBind()
        return {
          kind: 'bound',
          model: 'scripted',
          port: {
            spanClaims,
            argue: async brief => {
              briefs.push(brief)
              return { kind: 'submitted', args: reviewer(brief) }
            },
          },
          close: async () => undefined,
          spendUsd: () => 0,
        }
      })

  return {
    storage,
    run,
    prove: (mode: 'read' | 'write', script: string) =>
      rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script }),
    explore: (script: string) => rt.kernel.runExploreScript({ script }),
    /** A `kovo-board lead` post through the production persistence. */
    postLead: (
      lead: Pick<RuntimeSourceLead, 'workerId' | 'area' | 'text'> & {
        readonly route: string
        readonly oracle: string
      },
    ): void =>
      persistLead({
        ...lead,
        ...{
          origin: null,
          routePath: null,
          mode: 'child',
          targetArea: lead.area,
          source: 'board_lead',
        },
        ...{ boardSeq: 1, attachedFrom: null },
      }),
    /** The run's sealed capsules, in attempt order. */
    capsules: (): { readonly id: string; readonly snapshot: KernelInputSnapshotV1 }[] => {
      const reader = storage.createKisExchangeReader(run.id)
      try {
        return storage.listKernelInputSnapshots(run.id).map(row => {
          const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
          if (!read.ok) throw new Error(`unreadable capsule ${row.id}`)
          return { id: row.id, snapshot: read.snapshot }
        })
      } finally {
        reader.dispose()
      }
    },
    counter: (name: Parameters<typeof trace.get>[0]) => trace.get(name),
    brokerRows: () => [...streamRunWireSummaries(storage, run.id, () => undefined)],
    /**
     * The run's close: settle its leads, then the one post-loop review with `reviewer` behind the attorney port. Returns
     * every brief the reviewer was shown (`[]`: nothing was reviewable, so no reviewer was bound). The default span check
     * never mints a source-only conviction.
     */
    close: async (
      reviewer: ScriptedReviewer,
      spanClaims?: SpanClaimCheck,
    ): Promise<readonly AttorneyBrief[]> => {
      const evidence = evidenceOf({ storage, trace }, run.id)
      const { leadSet } = settleRunSessionLeads({ storage, trace }, run, evidence)
      const briefs: AttorneyBrief[] = []
      const session: Tier2JudgedSession = {
        run: storage.run(run.id),
        assignment: { id: 'two-role-close' } as Tier2JudgedSession['assignment'],
        repoDir,
        intakeSnapshotParent: join(fx.dir, 'intake-pins'),
        secrets: [],
        turnSource: 'llm',
        routes: [],
        personas: new Map(),
        maxDurationMs: 60_000,
        approvedCandidateOrigins: [fx.live.origin],
        confirmedOperations: createConfirmedOperationLedger(),
        graph: {
          runtime: liveHostRuntime,
          trace,
          storage,
          signal: brandPhase1AbortSignal(new AbortController().signal),
          backend: null,
          profiles: [],
        },
      }
      const pass = reviewWith(reviewer, briefs, () => undefined, spanClaims)
      await startPostLoopReview(
        session,
        { leadSet, evidence, timeline: UNRECORDED_REVIEW },
        pass,
        livePhase2Signal(),
        Promise.resolve(),
      )
      return briefs
    },
    /**
     * The production close of a composed run session over this run. Returns what it did, in order: each live target when
     * its teardown finished, the reviewer binding and the report, each with the run status it met.
     */
    closeSession: async (reviewer: ScriptedReviewer): Promise<readonly string[]> => {
      const order: string[] = []
      const personaAuth = new PersonaAuthManager()
      const stop = personaAuth.stopRunRefreshers.bind(personaAuth)
      personaAuth.stopRunRefreshers = (...args) => {
        order.push('refreshers')
        return stop(...args)
      }
      const broker = new RequestBroker({
        storage,
        canaryBroker: host.canaryBroker,
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      })
      t.after(() => broker.closeTransport())
      const graph = composeRun(
        {
          ...{ storage, broker, personaAuth, canaryBroker: host.canaryBroker, profiles: [] },
          signal: new AbortController().signal,
          maxDurationMs: 60_000,
          permitted: () => true,
          forkSource: {
            kind: 'port',
            source: {
              forkPortFor: () => noLabForkPort(),
              disposeAttachForks: async () => void order.push('forks'),
              disposeBootedForks: async () => undefined,
            },
          },
        },
        storage.run(run.id),
      )
      const session = openRunSession(graph, storage.run(run.id), createLlmTurnSource())
      const pass = reviewWith(
        reviewer,
        [],
        () => void order.push(`judge while ${storage.run(run.id).status}`),
      )
      await closeRunSession(
        session,
        {
          ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
          ...{ partialReport: false, runStatus: 'complete', threatModel: null, sweep: null },
        },
        () => void order.push('clones'),
        null,
        (s, leads, parent, released) => startPostLoopReview(s, leads, pass, parent, released),
      )
      const [report] = storage.runDetail(run.id).reports
      order.push(
        `${report?.partial === false ? 'full' : 'no full'} report while ${storage.run(run.id).status}`,
      )
      await session.dispose()
      return order
    },
    /** The run's board as its workers reach it (`kovo-board`), over the run's store, source tree and route ledger. */
    openBoard: () => {
      const { board, counters } = factBoundBoard()
      const refusedWrites = new RefusedWriteFrontier()
      const hostPlane = { hostDir: join(fx.dir, 'shared'), mountedAt: '/kovo-shared' }
      const worker = {
        kernel: { postSourceLead: persistLead },
        repo: repoDir === null ? null : { rootDir: repoDir },
        telemetry: {
          recordCounter: () => {},
          recordEvent: (kind: string, message: string, detail: Record<string, unknown>) =>
            void storage.event(run.id, kind, message, { ...detail }),
        },
      } as unknown as MinimalSwarmRuntime
      const sources = new SourceRouteSink()
      const routeLedger = new RunSurfaceAdapter({
        ledger: new RunSurfaceLedger(),
        target: fx.live.origin,
        counter: () => {},
        personas: Object.keys(TWO_ROLE_PERSONAS).map(id => ({ id, authenticated: true })),
        onAnomaly: a => board.leads.observeAnomaly(a),
      })
      sources.bind({
        repoRoot: repoDir,
        plane: hostPlane,
        routeLedger,
        spillRouteCoverage: () => {},
      })
      const emitters = new Map<string, SourceLeadEmitter>()
      const emitterOf = (workerId: string): SourceLeadEmitter => {
        const emitter =
          emitters.get(workerId) ??
          new SourceLeadEmitter({
            ...{ rt: worker, board, workerId, area: 'src', plane: hostPlane },
            role: { kind: 'subworker', duty: 'prover', brief: 'settle leads' },
            ledger: { sourceRoutes: sources },
          })
        emitters.set(workerId, emitter)
        return emitter
      }
      return {
        counters,
        dispose: () => board.dispose(),
        states: () => board.leads.rows().map(r => r.state.kind),
        /** The run's open refused writes. */
        refusedWrites: () => refusedWrites.rows(),
        /** The host's refusal of one shared-explore write of `workerId`, recorded as the engine records it. */
        refuseWrite: (workerId: string, method: string, routeShape: string) => {
          emitterOf(workerId) // the worker's session is open before any of its rounds runs
          const sink = refusedWriteLeadSink(board, refusedWrites, workerId, () => {})
          sink.refusedWrite(method, routeShape, { kind: 'fork_available' })
        },
        kovoBoard: (workerId: string, ...argv: string[]) =>
          emitterOf(workerId).runBoardCommand(argv, undefined),
        /** Fold one explore round the host ran for `workerId` into the route ledger. */
        fold: (workerId: string, roundId: string, exchanges: readonly ExploreScriptExchange[]) =>
          routeLedger.foldExplore({
            ...{ workerId, roundId, exchanges, plane: hostPlane.hostDir },
            personaCount: Object.keys(TWO_ROLE_PERSONAS).length,
          }),
      }
    },
    tiers: (): TierRows => ({
      tier1: storage.queryFindings(run.id).length,
      tier2: storage.listPolicyCorroboratedAssessmentsForRun(run.id).length,
      tier3: storage.listSourceEvidencedFindingsForRun(run.id).length,
    }),
    storedLeads: () => storage.listBoardLeads(run.id),
    eventsOf: (kind: string) => storage.eventsAfter(run.id, 0).filter(e => e.kind === kind),
  }
}
