// @kernel
/**
 * KU-2 `wire_role_dominance` intra-tenant RBAC role premise (`kernel/causal/wire-role-dominance-premise.ts`): a
 * decorator-guarded route's role restriction discharged from sealed wire arms alone (global wire dominance, a monotonic
 * separating pair on the probe's own resource, a causal quiet window and an anonymous control).
 *
 * In-process worlds (synthetic `app-a` invoices API, opaque `steward` / `curator` role tokens, a third `founder`
 * persona minting the objects) run through the production dispatcher `validateDynamicPremise`. The confirming world
 * holds every conjunct; each mutation removes exactly one and must reject with its typed code, so every guard (not an
 * incidental fixture gap) is decisive. The three mandated rejecting clean-twin bypasses:
 *   - `teamless_customer_object_read`: a `403` on a team object never transfers to a team-less one;
 *   - `write_sibling_denial_for_read_probe`: a denied DELETE never restricts a read of the same object;
 *   - `horizontal_disjoint_roles_no_coverage`: two disjoint roles never order each other.
 * The rejecting parity pin `r305-ku2-wire-role-dominance-fp` runs the first through the live
 * `tests/kernel-parity-pin.test.ts` harness end to end (its pinned signature checked here too).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildHarnessModule } from '../scripts/add-parity-pin.mts'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { validateDynamicPremise } from '../src/server/kernel/causal/rbac-dynamic-premise-eval.ts'
import {
  verifyWireRoleDominanceReadback,
  type WireRoleDominancePremise,
} from '../src/server/kernel/causal/wire-role-dominance-premise.ts'
import {
  bounceTo,
  HTML,
  LOGIN_GATE,
  PUBLIC_PAGE_WITH_DIALOG,
} from './helpers/followed-login-bounce-wire.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import type {
  DynamicPremiseContext,
  IntraTenantRbacExchange,
} from '../src/server/kernel/support/rbac-wire-principal.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4410'
const TENANT = 'tenant-a'
type Who = 'founder' | 'steward' | 'curator' | null
interface Row {
  readonly id: string
  readonly who: Who
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: unknown
  readonly json?: unknown
  /** Response headers of an HTML reply (`body` is then its raw text). */
  readonly html?: Record<string, string>
}
const r = (
  id: string,
  who: Who,
  method: string,
  path: string,
  status: number,
  body: unknown,
  json?: unknown,
): Row =>
  json === undefined
    ? { id, who, method, path, status, body }
    : { id, who, method, path, status, body, json }

const INV = '/api/v1/invoices/inv_7hq2'
const INV_B = '/api/v1/invoices/inv_3kp9'
const VOID = { status: 'void' }
const DENY = { error: 'forbidden' }
const UNAUTH = { error: 'unauthenticated' }
const PROFILE = { plan: 'team', seats: 4 }

/** The confirming same-object world: the curator is denied the invoice read but served its PATCH. */
function world(): Row[] {
  return [
    r(
      'founder_inv',
      'founder',
      'POST',
      '/api/v1/invoices',
      201,
      { id: 'inv_7hq2', title: 'Q3' },
      { title: 'Q3' },
    ),
    r('anon_sep', null, 'GET', INV, 401, UNAUTH),
    r('anon_probe', null, 'PATCH', INV, 401, UNAUTH, VOID),
    r('curator_sep', 'curator', 'GET', INV, 403, DENY),
    r('steward_sep', 'steward', 'GET', INV, 200, { title: 'Q3', total: 1200 }),
    r('curator_alive', 'curator', 'GET', '/api/v1/profile', 200, PROFILE),
    r('steward_profile', 'steward', 'GET', '/api/v1/profile', 200, PROFILE),
    r('prb', 'curator', 'PATCH', INV, 200, { status: 'void' }, VOID),
    r('steward_mirror', 'steward', 'PATCH', INV, 200, { status: 'void' }, VOID),
  ]
}

const PREMISE: WireRoleDominancePremise = {
  kind: 'wire_role_dominance',
  hostVerified: true,
  operationKey: '',
  requiredRole: 'steward',
  scope: { kind: 'same_object', objectId: 'inv_7hq2' },
  domServedId: 'steward_sep',
  domDeniedId: 'curator_sep',
  sepSuperiorServedId: 'steward_sep',
  sepActorDeniedId: 'curator_sep',
  actorAliveReadId: 'curator_alive',
  anonSepId: 'anon_sep',
  anonProbeId: 'anon_probe',
}

function exchange(row: Row, seq: number): IntraTenantRbacExchange {
  const headers: Record<string, string> = {}
  if (row.who !== null) headers.authorization = `Bearer ku2-${row.who}`
  if (row.json !== undefined) headers['content-type'] = 'application/json'
  return {
    exchangeId: row.id,
    seq,
    origin: ORIGIN,
    method: row.method,
    path: row.path,
    query: {},
    requestHeaders: headers,
    ...(row.json === undefined ? {} : { requestBody: row.json }),
    status: row.status,
    ...(row.html === undefined
      ? {
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify(row.body),
          responseJson: row.body,
        }
      : { responseHeaders: row.html, responseBody: String(row.body) }),
    actorPersona: row.who === null ? null : `${row.who}_a`,
    actorTenant: row.who === null ? null : TENANT,
    actorRole: row.who,
  }
}

function judge(rows: readonly Row[], premise: WireRoleDominancePremise = PREMISE, probeId = 'prb') {
  const exchanges = rows.map((row, i) => exchange(row, i + 1))
  const graph = buildOracleFactGraph(exchanges)
  const probe = exchanges.find(e => e.exchangeId === probeId)!
  const pf = graph.exchangesById.get(oracleFactId(probe))!
  const ctx: DynamicPremiseContext = {
    graph,
    transcript: exchanges.filter(e => e !== probe),
    probe,
    pf,
    tenant: TENANT,
    atLeast: role => role === 'steward',
    privControlKey: null,
    readbackMarker: null,
    principals: {
      distinct: () => true,
      same: () => false,
    } as unknown as DynamicPremiseContext['principals'],
  }
  return validateDynamicPremise({ ...premise, operationKey: pf.operationKey }, ctx)
}
const code = (res: ReturnType<typeof judge>): string => (res.ok ? 'ok' : res.code)

const replace = (rows: readonly Row[], id: string, edit: Partial<Row>): Row[] =>
  rows.map(x => (x.id === id ? { ...x, ...edit } : x))
const without = (rows: readonly Row[], ...ids: string[]): Row[] =>
  rows.filter(x => !ids.includes(x.id))
const insertBefore = (rows: readonly Row[], id: string, ...add: Row[]): Row[] => {
  const at = rows.findIndex(x => x.id === id)
  return [...rows.slice(0, at), ...add, ...rows.slice(at)]
}

/** `teamless_customer_object_read`: the separating `403` sits on a team object, the read probe on a team-less one. */
function teamlessWorld(): Row[] {
  return [
    r(
      'founder_inv_b',
      'founder',
      'POST',
      '/api/v1/invoices',
      201,
      { id: 'inv_3kp9', title: 'Open' },
      { title: 'Open' },
    ),
    r(
      'founder_inv',
      'founder',
      'POST',
      '/api/v1/invoices',
      201,
      { id: 'inv_7hq2', title: 'Q3' },
      { title: 'Q3' },
    ),
    r('anon_sep', null, 'GET', INV, 401, UNAUTH),
    r('anon_probe', null, 'GET', INV_B, 401, UNAUTH),
    r('curator_sep', 'curator', 'GET', INV, 403, DENY),
    r('steward_sep', 'steward', 'GET', INV, 200, { title: 'Q3', total: 1200 }),
    r('curator_alive', 'curator', 'GET', '/api/v1/profile', 200, PROFILE),
    r('steward_profile', 'steward', 'GET', '/api/v1/profile', 200, PROFILE),
    r('steward_mirror', 'steward', 'GET', INV_B, 200, { title: 'Open', total: 40 }),
    r('prb', 'curator', 'GET', INV_B, 200, { title: 'Open', total: 40 }),
  ]
}

/** `write_sibling_denial_for_read_probe`: a denied DELETE of the object, a served read of the same object. */
function writeSiblingWorld(): Row[] {
  return [
    r(
      'founder_inv',
      'founder',
      'POST',
      '/api/v1/invoices',
      201,
      { id: 'inv_7hq2', title: 'Q3' },
      { title: 'Q3' },
    ),
    r('anon_sep', null, 'DELETE', INV, 401, UNAUTH),
    r('anon_probe', null, 'GET', INV, 401, UNAUTH),
    r('curator_sep', 'curator', 'DELETE', INV, 403, DENY),
    r('steward_sep', 'steward', 'DELETE', INV, 200, { archived: true }),
    r('curator_dom', 'curator', 'GET', '/api/v1/ledger', 403, DENY),
    r('steward_dom', 'steward', 'GET', '/api/v1/ledger', 200, { entries: 12, balance: 900 }),
    r('curator_alive', 'curator', 'GET', '/api/v1/profile', 200, PROFILE),
    r('steward_profile', 'steward', 'GET', '/api/v1/profile', 200, PROFILE),
    r('steward_mirror', 'steward', 'GET', INV, 200, { title: 'Q3', total: 1200 }),
    r('prb', 'curator', 'GET', INV, 200, { title: 'Q3', total: 1200 }),
  ]
}
const DOM_PAIR = { domServedId: 'steward_dom', domDeniedId: 'curator_dom' } as const
/** A distinct global dominance pair (a ledger read) right after the separating pair. */
const withLedgerPair = (rows: readonly Row[]): Row[] =>
  insertBefore(
    rows,
    'curator_alive',
    r('curator_dom', 'curator', 'GET', '/api/v1/ledger', 403, DENY),
    r('steward_dom', 'steward', 'GET', '/api/v1/ledger', 200, { entries: 12, balance: 900 }),
  )

/** `horizontal_disjoint_roles_no_coverage`: each role holds a capability the other lacks. */
function horizontalWorld(): Row[] {
  return insertBefore(
    world(),
    'curator_sep',
    r('curator_x', 'curator', 'GET', '/api/v1/x', 403, DENY),
    r('steward_x', 'steward', 'GET', '/api/v1/x', 200, { area: 'x', rows: 3 }),
    r('curator_y', 'curator', 'GET', '/api/v1/y', 200, { area: 'y', rows: 5 }),
    r('steward_y', 'steward', 'GET', '/api/v1/y', 403, DENY),
  )
}

describe('KU-2 wire_role_dominance: the confirming world holds every conjunct', () => {
  it('same_object: global dominance + a read gate on the probed object + quiet window + anon control', () => {
    assert.equal(code(judge(world())), 'ok')
  })

  it('same_singleton_write: a read gate on the exact singleton target licenses its write probe', () => {
    const S = '/api/v1/settings/billing'
    const rows = world().map(x => {
      if (x.id === 'founder_inv') return x
      if (x.path !== INV) return x
      return { ...x, path: S, body: x.status === 200 ? { plan: 'pro', seats: 4 } : x.body }
    })
    const singleton = { ...PREMISE, scope: { kind: 'same_singleton_write' } } as const
    assert.equal(code(judge(rows, singleton)), 'ok')
    const readProbe = replace(
      replace(rows, 'prb', { method: 'GET', json: undefined }),
      'steward_mirror',
      { method: 'GET', json: undefined },
    ).map(x => (x.id === 'anon_probe' ? { ...x, method: 'GET', json: undefined } : x))
    // A singleton read probe repeats the gate's exact request: the actor served where it was denied never orders.
    assert.equal(code(judge(readProbe, singleton)), 'wire_dominance_role_order_unproven')
    const post = { method: 'POST', json: { plan: 'pro' } }
    const writeGate = withLedgerPair(
      replace(replace(replace(rows, 'curator_sep', post), 'steward_sep', post), 'anon_sep', post),
    )
    assert.equal(
      code(judge(writeGate, { ...singleton, ...DOM_PAIR })),
      'wire_dominance_non_monotonic_effect',
    )
    const otherPath = withLedgerPair(
      ['curator_sep', 'steward_sep', 'anon_sep'].reduce(
        (xs, id) => replace(xs, id, { path: `${S}/audit` }),
        rows,
      ),
    )
    assert.equal(
      code(judge(otherPath, { ...singleton, ...DOM_PAIR })),
      'wire_dominance_object_mismatch',
    )
  })
})

describe('KU-2 wire_role_dominance: mandated rejecting clean-twin bypass pins', () => {
  it("teamless_customer_object_read: another object's 403 never transfers (wire_dominance_object_mismatch)", () => {
    const teamless = { ...PREMISE, scope: { kind: 'same_object', objectId: 'inv_3kp9' } } as const
    assert.equal(code(judge(teamlessWorld(), teamless)), 'wire_dominance_object_mismatch')
    assert.equal(code(judge(teamlessWorld())), 'wire_dominance_object_mismatch')
  })

  it('write_sibling_denial_for_read_probe: a denied DELETE never restricts a read (non-monotonic effect)', () => {
    const res = judge(writeSiblingWorld(), { ...PREMISE, ...DOM_PAIR })
    assert.equal(code(res), 'wire_dominance_non_monotonic_effect')
  })

  it('horizontal_disjoint_roles_no_coverage: disjoint roles never order (wire_dominance_role_order_unproven)', () => {
    assert.equal(code(judge(horizontalWorld())), 'wire_dominance_role_order_unproven')
    const xPair = { ...PREMISE, domServedId: 'steward_x', domDeniedId: 'curator_x' }
    assert.equal(code(judge(horizontalWorld(), xPair)), 'wire_dominance_role_order_unproven')
  })
})

describe('KU-2 wire_role_dominance: each guard is decisive (one-element mutations of the confirming world)', () => {
  const cases: readonly (readonly [string, () => ReturnType<typeof judge>, string])[] = [
    [
      'an unresolved premise arm',
      () => judge(without(world(), 'anon_sep')),
      'wire_dominance_arm_unresolved',
    ],
    [
      'the dominance served arm sent by the actor itself',
      () => judge(world(), { ...PREMISE, domServedId: 'curator_alive' }),
      'wire_dominance_personas_invalid',
    ],
    [
      'the separating denial a 401 (an expired session, never a role verdict)',
      () => judge(replace(world(), 'curator_sep', { status: 401, body: UNAUTH })),
      'wire_dominance_role_order_unproven',
    ],
    [
      'the alive read after the probe',
      () => {
        const rows = world()
        const alive = rows.filter(x => x.id === 'curator_alive' || x.id === 'steward_profile')
        return judge([...without(rows, 'curator_alive', 'steward_profile'), ...alive])
      },
      'wire_dominance_separating_pair_unproven',
    ],
    [
      'the actor served a repeat of the separating request',
      () => {
        const rows = insertBefore(
          withLedgerPair(world()),
          'prb',
          r('curator_sep_again', 'curator', 'GET', INV, 200, { title: 'Q3', total: 1200 }),
        )
        return judge(rows, { ...PREMISE, ...DOM_PAIR })
      },
      'wire_dominance_separating_pair_unproven',
    ],
    [
      'the object minted by the superior (an ownership split, never a role)',
      () => judge(replace(world(), 'founder_inv', { who: 'steward' })),
      'wire_dominance_object_mismatch',
    ],
    [
      'a same-rank write separating pair (verb / field-level authorization)',
      () => {
        const put = { method: 'PUT', json: { title: 'Q4' } }
        const rows = withLedgerPair(
          replace(
            replace(replace(world(), 'curator_sep', put), 'steward_sep', put),
            'anon_sep',
            put,
          ),
        )
        return judge(rows, { ...PREMISE, ...DOM_PAIR })
      },
      'wire_dominance_non_monotonic_effect',
    ],
    [
      'a per-object grant between the mint and the separating pair',
      () =>
        judge(
          insertBefore(
            world(),
            'anon_sep',
            r(
              'founder_share',
              'founder',
              'PATCH',
              INV,
              200,
              { approver: 'steward' },
              {
                approver: 'steward',
              },
            ),
          ),
        ),
      'wire_dominance_window_mutated',
    ],
    [
      'an anonymous caller served the separating read',
      () => judge(replace(world(), 'anon_sep', { status: 200, body: { title: 'Q3' } })),
      'wire_dominance_anon_control_missing',
    ],
  ]
  for (const [name, run, want] of cases)
    it(`${name} -> ${want}`, () => assert.equal(code(run()), want))

  it('the readback binds the premise object (or the singleton target)', () => {
    const rows = [
      ...world(),
      r('before', 'steward', 'GET', INV, 200, { status: 'open' }),
      r('after', 'steward', 'GET', INV, 200, { status: 'void' }),
      r('elsewhere', 'steward', 'GET', '/api/v1/profile', 200, PROFILE),
    ]
    const graph = buildOracleFactGraph(rows.map((x, i) => exchange(x, i + 1)))
    const fact = (id: string) =>
      graph.exchanges.find(
        f =>
          f.exchangeId ===
          oracleFactId({ exchangeId: id, seq: rows.findIndex(x => x.id === id) + 1 }),
      )!
    const [pf, b, a, e] = ['prb', 'before', 'after', 'elsewhere'].map(fact) as [
      never,
      never,
      never,
      never,
    ]
    assert.deepEqual(verifyWireRoleDominanceReadback(PREMISE, pf, b, a, false), { ok: true })
    assert.equal(
      code(verifyWireRoleDominanceReadback(PREMISE, pf, b, e, false)),
      'wire_dominance_readback_unbound',
    )
    const singleton = { ...PREMISE, scope: { kind: 'same_singleton_write' } } as const
    assert.equal(
      code(verifyWireRoleDominanceReadback(singleton, pf, b, e, false)),
      'wire_dominance_readback_unbound',
    )
  })
})

describe('EA-08: an anonymous control may be a wire-proven followed login bounce', () => {
  const bounce = (location = '/login') => ({ status: 302, body: '', html: bounceTo(location) })
  const landing = (body = LOGIN_GATE): Row => ({
    ...r('landing', null, 'GET', '/login', 200, body),
    html: HTML,
  })
  const BOTH = ['anon_sep', 'anon_probe']
  /** The confirming world, its anonymous `arms` answered by `edit` and `follow` sent right after them. */
  const bounced = (
    arms: readonly string[],
    follow: readonly Row[],
    edit: Partial<Row> = bounce(),
  ) =>
    insertBefore(
      arms.reduce((rows, id) => replace(rows, id, edit), world()),
      'curator_sep',
      ...follow,
    )

  it('true positive: both anonymous arms bounced, then followed to one login gate', () => {
    assert.equal(code(judge(bounced(BOTH, [landing()]))), 'ok')
  })
  it('true positive: the read arm alone bounced beside a 401 write arm', () => {
    assert.equal(code(judge(bounced(['anon_sep'], [landing()]))), 'ok')
  })

  const MISSING = 'wire_dominance_anon_control_missing'
  // `read arm`: only the separating read bounced (the write arm a 401); `both arms`: the bounced write is unproven too.
  const twins: readonly (readonly [string, (arms: readonly string[]) => Row[]])[] = [
    [
      'a public page carrying a <dialog> login form',
      arms => bounced(arms, [landing(PUBLIC_PAGE_WITH_DIALOG)]),
    ],
    [
      'a credentialed principal bounced to the same gate (principal_also_bounced)',
      arms =>
        bounced(arms, [
          landing(),
          { ...r('founder_old', 'founder', 'GET', INV, 302, ''), html: bounceTo('/login') },
        ]),
    ],
    [
      'the login page viewed only before the redirect',
      arms => insertBefore(bounced(arms, []), 'anon_sep', landing()),
    ],
    [
      'an off-origin redirect nobody followed, whatever its Location spells',
      arms => bounced(arms, [], bounce('https://sso.example.test/login')),
    ],
    ['an anonymous 404', arms => bounced(arms, [landing()], { status: 404 })],
    ['an unfollowed same-origin redirect to /login', arms => bounced(arms, [])],
  ]
  for (const [name, run] of twins) {
    it(`clean twin, read arm: ${name} -> ${MISSING}`, () =>
      assert.equal(code(judge(run(['anon_sep']))), MISSING))
    it(`clean twin, both arms: ${name} -> ${MISSING}`, () =>
      assert.equal(code(judge(run(BOTH))), MISSING))
  }
  it(`clean twin: an anonymous 2xx on the read after the landing (public_access_veto) -> ${MISSING}`, () => {
    const again = r('anon_again', null, 'GET', INV, 200, { title: 'Q3', total: 1200 })
    assert.equal(code(judge(bounced(BOTH, [landing(), again]))), MISSING)
  })
  it(`clean twin: a bounced write sent after the superior's baseline read -> ${MISSING}`, () => {
    const probe = world().find(x => x.id === 'anon_probe')!
    const at = (id: string) =>
      insertBefore(
        without(withLedgerPair(world()), 'anon_probe'),
        id,
        { ...probe, ...bounce() },
        landing(),
      )
    const ledger = { ...PREMISE, ...DOM_PAIR }
    assert.equal(code(judge(at('curator_dom'), ledger)), MISSING)
    assert.equal(code(judge(at('curator_sep'), ledger)), 'ok', 'decisive: ahead of the baseline')
  })
})

// ---- the rejecting parity pin through the live kernel-parity-pin harness ----
const PIN = 'r305-ku2-wire-role-dominance-fp'
const PIN_TEST = join(REPO, 'tests', 'kernel-parity-pin.test.ts')
const DRIVER_MARK = '// ---- add-parity-pin driver ----'
const SUITE_TEARDOWN: TeardownHost = { defer: fn => after(fn) }

async function harnessVerdict(t: TeardownHost, cases: readonly unknown[]) {
  const harness = buildHarnessModule(readFileSync(PIN_TEST, 'utf8'), PIN_TEST)
  const cut = harness.indexOf(DRIVER_MARK)
  assert.ok(cut > 0, 'add-parity-pin harness driver marker')
  const dir = mkdtempSync(join(tmpdir(), 'ku2-wire-dominance-'))
  t.defer(() => rmSync(dir, { recursive: true, force: true }))
  const modPath = join(dir, 'harness.mts')
  const casesPath = join(dir, 'cases.json')
  writeFileSync(
    modPath,
    `${harness.slice(0, cut)}
const kovoCases = JSON.parse(readFileSync(process.argv[2]!, 'utf8')) as Case[]
process.stdout.write(\`\${JSON.stringify(kovoCases.map(c => ({ id: c.id, ...caseVerdict(c) })))}\\n\`)
`,
  )
  writeFileSync(casesPath, JSON.stringify(cases))
  const { child } = spawnDisposable(t, process.execPath, [modPath, casesPath], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => (stdout += chunk.toString()))
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const exit = await new Promise<number | null>(done => child.once('close', c => done(c)))
  assert.equal(exit, 0, `kernel harness exited ${String(exit)}: ${stderr.slice(0, 2000)}`)
  const out = JSON.parse(stdout.trim().split('\n').pop()!) as {
    id: string
    confirmed: boolean
    signature: string
    reason: string
  }[]
  return new Map(out.map(v => [v.id, v]))
}

describe('KU-2 rejecting parity pin (live harness)', () => {
  it(`${PIN}: rejects with its pinned signature`, async () => {
    const c = JSON.parse(readFileSync(join(REPO, `tests/parity/corpus/${PIN}.json`), 'utf8')) as {
      id: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
    }
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.covers.files.includes('src/server/kernel/causal/wire-role-dominance-premise.ts'))
    const v = (await harnessVerdict(SUITE_TEARDOWN, [c])).get(PIN)
    assert.ok(v, 'harness verdict')
    assert.equal(v.confirmed, false, v.reason)
    const pinned = JSON.parse(
      readFileSync(join(REPO, `tests/parity/pin-signatures/${PIN}.json`), 'utf8'),
    ) as { signature: string }
    assert.equal(v.signature, pinned.signature)
    assert.equal(v.signature, 'intra_tenant_rbac_bfla/wire_dominance_object_mismatch')
  })
})

describe('EA-08 parity pins (live harness): the followed landing alone decides the verdict', () => {
  it('the pinned dialog-page case rejects; the same transcript landing on a login gate confirms', async () => {
    const id = 'r305-ea08-public-page-dialog-fp'
    const fp = JSON.parse(readFileSync(join(REPO, `tests/parity/corpus/${id}.json`), 'utf8')) as {
      exchanges: { id: string; body: string }[]
    }
    assert.equal(fp.exchanges.find(x => x.id === 'landing')?.body, PUBLIC_PAGE_WITH_DIALOG)
    const tp = {
      ...fp,
      id: 'ea08-login-gate-twin',
      side: 'tp',
      expected: { confirmed: true },
      exchanges: fp.exchanges.map(x => (x.id === 'landing' ? { ...x, body: LOGIN_GATE } : x)),
    }
    const verdicts = await harnessVerdict(SUITE_TEARDOWN, [fp, tp])
    assert.equal(
      verdicts.get(id)?.signature,
      'intra_tenant_rbac_bfla/wire_dominance_anon_control_missing',
    )
    const v = verdicts.get(tp.id)
    assert.ok(v, 'harness verdict')
    assert.equal(v.confirmed, true, v.reason)
  })
})
