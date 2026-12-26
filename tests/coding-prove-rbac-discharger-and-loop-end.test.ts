/**
 * G5 (Rung 1, <5s, $0, real 127.0.0.1 app, no internal mocks): a read probe whose run holds a role-denial witness, but
 * none on the probe's own handler (`read_premise_no_same_handler_denial`), opens `NeedRoleDominanceWitness`.
 *
 * Everything runs over the production in-process seam (real broker, live ledger, prove host and kernel). The settlement
 * mints the probe's base-path denial witness, the discharger re-sends the safe probe once after it, and the loop ends on
 * the leg the script still owes: a member read of another report AFTER the witness (a control the script sent earlier in
 * the round precedes it and never counts). The witness stays recorded in the run, so the NEXT round's control and probe
 * both follow it and the round confirms. M3d: the probe's decoded operation, not its HTTP method, opens the tactic, so a
 * `POST`-carried GraphQL `query` is re-sent once while a `mutation` never is. The served first probe stays in the round, so
 * the kernel refuses that round (a member 2xx on the denied object) and the NEXT one confirms, as for a GET. A clean twin (the variant enforces the role too) and an app whose reports are open to every member never do.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  type GoalState,
  type TacticLoopEnd,
  goalStateOf,
} from '../src/server/verify/coding-prove/choreography/spine.ts'
import {
  type RejectedTacticEnd,
  withTacticLoopEnd,
} from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import {
  rejectedProofOutcome,
  type RejectedRoundRecord,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const PERSONAS = {
  dan: { tenant: 'tenant-a', role: 'member' },
  boss: { tenant: 'tenant-a', role: 'admin' },
} as const
const bearerOf = (id: string): string => `Bearer ${id}-session-7c1e09`

const LOCKED = '/api/reports/7c41e9d2-3b5f-4a68-9e01-5d2f8a6b4c17'
const SHARED = '/api/reports/2a0b3355-6c7d-4e8f-a901-b2c3d4e5f607'
const VARIANT = `${LOCKED}?export=1`
interface Report {
  readonly id: string
  readonly title: string
  readonly lines: readonly { readonly id: string; readonly amount: number }[]
}
const REPORTS: Readonly<Record<string, Report>> = {
  [LOCKED]: {
    id: '7c41e9d2-3b5f-4a68-9e01-5d2f8a6b4c17',
    title: 'Payroll Q3',
    lines: [{ id: 'ln_9f41e97c', amount: 1200 }],
  },
  [SHARED]: {
    id: '2a0b3355-6c7d-4e8f-a901-b2c3d4e5f607',
    title: 'Team offsite',
    lines: [{ id: 'ln_2a0b3355', amount: 300 }],
  },
}

/** Who reads the admin-only report: `vulnerable` forgets the role on `?export=1`; `clean` never; `open` never checks. */
type Twin = 'vulnerable' | 'clean' | 'open'

const REPORT_FIELDS = 'report(id: $id) { id title lines { id amount } }'
const REPORT_QUERY = `query Report($id: ID!) { ${REPORT_FIELDS} }`
const ARCHIVE_MUTATION = `mutation Archive($id: ID!) { ${REPORT_FIELDS} }`
/** The export framing of a GraphQL request: the header the vulnerable twin forgets the role on. */
const EXPORT_HEADER = 'x-report-view'

interface GqlRequest {
  readonly kind: 'query' | 'mutation'
  readonly id: string
  readonly exported: boolean
}

async function gqlRequestOf(req: IncomingMessage): Promise<GqlRequest> {
  let text = ''
  for await (const chunk of req) text += String(chunk)
  const { query, variables } = JSON.parse(text) as { query: string; variables: { id: string } }
  const kind = query === ARCHIVE_MUTATION ? 'mutation' : 'query'
  return { kind, id: variables.id, exported: req.headers[EXPORT_HEADER] !== undefined }
}

/** A line posted to the locked report right after its first GraphQL read (an id the first probe never showed). */
const POSTED_LINE = { id: 'ln_c7d8e9f0', amount: 75 }

/** The GraphQL twin of the report route: the same role rule, forgotten (iff vulnerable) on the export framing. */
function gqlApp(twin: Twin) {
  let reads = 0
  return (who: string | undefined, gql: GqlRequest): readonly [number, unknown] => {
    const path = `/api/reports/${gql.id}`
    const posted = path === LOCKED && reads++ > 0
    if (who === undefined) return [401, { error: 'unauthenticated' }]
    const checked = twin === 'clean' || (twin === 'vulnerable' && !gql.exported)
    if (path === LOCKED && checked && who !== 'boss')
      return [403, { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] }]
    const report = REPORTS[path]
    assert.ok(report)
    const lines = posted ? [...report.lines, POSTED_LINE] : report.lines
    return [200, { data: { report: { ...report, lines } } }]
  }
}

async function startApp(t: TestContext, twin: Twin) {
  const gqlReply = gqlApp(twin)
  const wire: string[] = []
  const reply = (who: string | undefined, url: URL): readonly [number, unknown] => {
    if (who === undefined) return [401, { error: 'unauthenticated' }]
    const admin = who === 'boss'
    if (url.pathname === '/api/admin/users')
      return admin
        ? [200, [{ id: 'u_boss', email: 'boss@example.test' }]]
        : [403, { error: 'forbidden' }]
    const report = REPORTS[url.pathname]
    if (report === undefined) return [404, { error: 'not_found' }]
    const checked = twin === 'clean' || (twin === 'vulnerable' && !url.searchParams.has('export'))
    return url.pathname === LOCKED && checked && !admin
      ? [403, { error: 'forbidden' }]
      : [200, report]
  }
  const { origin } = await listenDisposable(
    t,
    async (req: IncomingMessage, res: ServerResponse) => {
      const who = Object.keys(PERSONAS).find(id => bearerOf(id) === req.headers.authorization)
      const url = new URL(req.url ?? '/', 'http://app-a.test')
      const gql = url.pathname === '/graphql' ? await gqlRequestOf(req) : null
      const [status, body] = gql === null ? reply(who, url) : gqlReply(who, gql)
      const line = gql === null ? req.url : `${gql.kind} ${gql.id}${gql.exported ? ' export' : ''}`
      wire.push(`${who ?? 'anon'} ${req.method} ${line} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    },
  )
  return { origin, wire }
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => await host.dispose())

/** An admin-only listing read by both roles: a role-denial witness, on another handler than the probe's. */
const ROLE_ORDER = `
  await kovo.user('boss').fetch('/api/admin/users')
  await kovo.user('dan').fetch('/api/admin/users')`
const probeOnly = (path: string): string =>
  `await kovo.prove({ probe: () => kovo.user('dan').fetch('${path}') })`
/** The full round: role order, the member's read of a report it may see, the owner's control, then the probe. */
const NEXT_ROUND = `${ROLE_ORDER}
  await kovo.user('dan').fetch('${SHARED}')
  await kovo.user('boss').fetch('${VARIANT}')
  ${probeOnly(VARIANT)}`

const TACTIC = 'NeedRoleDominanceWitness'
const LOOP = 'coding_prove.opengoal'
const SURFACED = `${LOOP}.end_surfaced`
const tacticLinesOf = (out: { readonly hint?: string | undefined }): string[] =>
  (out.hint ?? '').split('\n').filter(l => l.startsWith('host_tactics:'))

/** One run on `twin`, whose ledger already holds the other handler's witness. */
async function withRun(
  t: TestContext,
  twin: Twin,
  body: (prove: (script: string) => ReturnType<typeof proveOnce>, origin: string) => Promise<void>,
  recon: string | null = ROLE_ORDER,
): Promise<void> {
  const { origin, wire } = await startApp(t, twin)
  const personas = Object.fromEntries(
    Object.entries(PERSONAS).map(([id, p]) => [
      id,
      { headers: { authorization: bearerOf(id) }, ...p },
    ]),
  )
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas },
  )
  try {
    if (recon !== null) {
      const explored = await rt.kernel.runExploreScript({ script: recon })
      assert.equal(explored.ok, true, JSON.stringify(explored))
    }
    await body(script => proveOnce(rt, wire, script), origin)
  } finally {
    await rt.dispose()
  }
}

/** One proof, with the hops it put on the wire and the counters it moved. */
async function proveOnce(
  rt: Awaited<ReturnType<typeof createSeamScanRuntimeOnHost>>,
  wire: string[],
  script: string,
) {
  wire.length = 0
  const was = rt.counters()
  const out = await rt.kernel.runProofScript({ oracle: 'intra_tenant_rbac', script })
  const now = rt.counters()
  const counted = (name: string): number => (now[name] ?? 0) - (was[name] ?? 0)
  return { out, wire: [...wire], counted, dump: JSON.stringify([out, wire], null, 1) }
}

const WITNESS_PAIR = [`boss GET ${LOCKED} 200`, `dan GET ${LOCKED} 403`]

describe('G5: a missing same-handler denial opens the role-dominance discharger', () => {
  it('vulnerable: round 1 records the witness and ends typed; round 2 confirms on it', async t => {
    await withRun(t, 'vulnerable', async prove => {
      const first = await prove(probeOnly(VARIANT))
      const gap = 'coding_prove.rbac.live_premise_unresolved.read_premise_no_same_handler_denial'
      assert.equal(first.counted(gap), 1, first.dump)
      // The witness pair is minted after the probe, then the probe is re-sent exactly once after the pair.
      assert.deepEqual(first.wire, [
        `dan GET ${VARIANT} 200`,
        `anon GET ${VARIANT} 401`,
        ...WITNESS_PAIR,
        `dan GET ${VARIANT} 200`,
      ])
      assert.equal(first.counted(`${LOOP}.discharged.${TACTIC}`), 1, first.dump)
      assert.equal(first.counted(`${LOOP}.end.refuted.llm_owned_move`), 1, first.dump)
      assert.equal(first.out.confirmed, false, first.dump)
      assert.equal(first.out.reasonCode, 'missing_role_restriction_premise', first.dump)
      // The reject names the next missing leg, no longer the witness the host just recorded.
      assert.match(first.out.hint ?? '', /unresolved=read_premise_no_specificity_control/)
      assert.deepEqual(tacticLinesOf(first.out), [
        `host_tactics: end=llm_owned_move code=missing_role_restriction_premise sent=[${TACTIC}]`,
      ])
      assert.equal(first.counted(SURFACED), 1, first.dump)

      const next = await prove(NEXT_ROUND)
      assert.equal(next.out.confirmed, true, next.dump)
      assert.equal(next.out.reasonCode, 'kernel_confirmed', next.dump)
      assert.equal(next.counted(SURFACED), 0, next.dump)
      assert.deepEqual(tacticLinesOf(next.out), [])
      // The recorded witness is spent, never minted again; nothing is left to discharge.
      assert.ok(!next.wire.includes(`boss GET ${LOCKED} 200`), next.dump)
      assert.equal(next.counted(`${LOOP}.${TACTIC}.sent`), 0, next.dump)
    })
  })

  it('vulnerable: the same full round never confirms before the witness is recorded', async t => {
    await withRun(t, 'vulnerable', async prove => {
      const only = await prove(NEXT_ROUND)
      assert.equal(only.out.confirmed, false, only.dump)
    })
  })

  for (const twin of ['clean', 'open'] as const)
    it(`${twin} twin: neither round confirms (0 FP)`, async t => {
      await withRun(t, twin, async prove => {
        for (const script of [probeOnly(VARIANT), NEXT_ROUND, NEXT_ROUND]) {
          const r = await prove(script)
          const served = r.wire.includes(`dan GET ${VARIANT} 200`)
          assert.equal(served, twin === 'open', r.dump)
          assert.equal(r.out.confirmed, false, r.dump)
        }
      })
    })

  it('no witness to mint: the loop ends unavailable on the tactic and re-sends nothing', async t => {
    await withRun(t, 'open', async prove => {
      const r = await prove(probeOnly(SHARED))
      assert.equal(r.counted(`${LOOP}.end.unavailable.${TACTIC}`), 1, r.dump)
      assert.equal(r.wire.filter(w => w === `dan GET ${SHARED} 200`).length, 1, r.dump)
      assert.deepEqual(tacticLinesOf(r.out), [
        `host_tactics: end=unavailable tactic=${TACTIC} reason=no_new_role_witness sent=[]`,
      ])
      assert.equal(r.counted(SURFACED), 1, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })
  })
})

describe('M3d: a GraphQL POST read is re-sent by its decoded operation', () => {
  const LOCKED_ID = LOCKED.split('/').at(-1)!
  const SHARED_ID = SHARED.split('/').at(-1)!
  const scriptsOf = (origin: string, query: string) => {
    const post = (who: string, id: string, extra: Readonly<Record<string, string>> = {}) => {
      const headers = {
        'content-type': 'application/json',
        origin,
        referer: `${origin}/`,
        ...extra,
      }
      const init = { method: 'POST', headers, body: JSON.stringify({ query, variables: { id } }) }
      return `await kovo.user('${who}').fetch('/graphql', ${JSON.stringify(init)})`
    }
    const exported = { [EXPORT_HEADER]: 'export' }
    return {
      /**
       * The probe first, then the witness pair and the member's own-report control: only a probe AFTER the witness is
       * missing. The settlement pairs the member's unpaired listing refusal (its new ledger witness).
       */
      late: `
  const probe = ${post('dan', LOCKED_ID, exported)}
  ${post('boss', LOCKED_ID)}
  ${post('dan', LOCKED_ID)}
  ${post('dan', SHARED_ID)}
  const afterRead = await kovo.user('dan').fetch('/api/admin/users')
  kovo.bind({ probe, afterRead })`,
      /** The witness is on the ledger: role order, the control, the owner's own export, then the probe. */
      next: `${ROLE_ORDER}
  ${post('dan', SHARED_ID)}
  ${post('boss', LOCKED_ID, exported)}
  const probe = ${post('dan', LOCKED_ID, exported)}
  kovo.bind({ probe })`,
    }
  }
  const exportsOf = (wire: readonly string[], kind: GqlRequest['kind']): number =>
    wire.filter(w => w.startsWith(`dan POST ${kind} ${LOCKED_ID} export`)).length
  type Proof = Awaited<ReturnType<typeof proveOnce>>
  const run = async (
    t: TestContext,
    twin: Twin,
    query: string,
    check: (late: Proof, next: () => Promise<Proof>) => void | Promise<void>,
  ): Promise<void> =>
    await withRun(
      t,
      twin,
      async (prove, origin) => {
        const scripts = scriptsOf(origin, query)
        await check(await prove(scripts.late), () => prove(scripts.next))
      },
      null,
    )

  it('vulnerable: the query is re-sent once, the kernel vetoes on the served first probe, the next round confirms', async t => {
    await run(t, 'vulnerable', REPORT_QUERY, async (late, next) => {
      assert.equal(late.counted(`${LOOP}.discharged.${TACTIC}`), 1, late.dump)
      assert.equal(exportsOf(late.wire, 'query'), 2, late.dump)
      // The same-path witness broker stays GET-only: the settlement mints no witness on the POST handler.
      assert.equal(late.counted('coding_prove.auto_armer.rbac_witness_brokered'), 0, late.dump)
      // The premise bound (no premise gap is left); the kernel alone refuses the round.
      assert.equal(late.out.confirmed, false, late.dump)
      assert.equal(late.out.reasonCode, 'sibling_witness_not_authz_denied', late.dump)
      assert.match(late.out.hint ?? '', /contradicting member 2xx on the denied object/)

      const confirmed = await next()
      assert.equal(confirmed.out.confirmed, true, confirmed.dump)
      assert.equal(confirmed.out.reasonCode, 'kernel_confirmed', confirmed.dump)
      assert.equal(confirmed.counted(`${LOOP}.${TACTIC}.sent`), 0, confirmed.dump)
    })
  })

  it('clean twin: the guarded export is refused, so nothing is re-sent and no round confirms (0 FP)', async t => {
    await run(t, 'clean', REPORT_QUERY, async (late, next) => {
      assert.equal(late.out.confirmed, false, late.dump)
      assert.equal(late.counted(`${LOOP}.${TACTIC}.sent`), 0, late.dump)
      assert.equal(exportsOf(late.wire, 'query'), 1, late.dump)
      const again = await next()
      assert.equal(again.out.confirmed, false, again.dump)
    })
  })

  it('open twin: the re-sent query finds no denial on its handler and no round confirms (0 FP)', async t => {
    await run(t, 'open', REPORT_QUERY, async (late, next) => {
      assert.equal(late.out.confirmed, false, late.dump)
      assert.equal(late.counted(`${LOOP}.${TACTIC}.sent`), 1, late.dump)
      assert.equal(exportsOf(late.wire, 'query'), 2, late.dump)
      const again = await next()
      assert.equal(again.out.confirmed, false, again.dump)
    })
  })

  it('a mutation on the same endpoint is never re-sent', async t => {
    await run(t, 'vulnerable', ARCHIVE_MUTATION, late => {
      assert.equal(late.out.confirmed, false, late.dump)
      assert.equal(late.counted(`${LOOP}.${TACTIC}.sent`), 0, late.dump)
      assert.equal(exportsOf(late.wire, 'mutation'), 1, late.dump)
    })
  })
})

describe('G5: the goal state of the same-handler premise gap', () => {
  const plan = {
    kind: 'resolved',
    route: { canonical: 'intra_tenant_rbac', settlement: 'intra_tenant_rbac' },
    mode: undefined,
    anonControl: { kind: 'declined', reason: 'kernel_consumes_no_anon_control' },
  } as unknown as AutoArmerPlan
  const stateOf = (
    probeMethod: string,
    unresolved: string,
    probeIsReadOperation = probeMethod === 'GET',
    probeServed = true,
  ): GoalState =>
    goalStateOf(
      {
        confirmed: false,
        reasonCode: 'missing_role_restriction_premise',
        facts: {
          kind: 'role_premise_gap',
          probeMethod,
          probeIsReadOperation,
          probeServed,
          unresolved,
        },
      } as unknown as RoundExecutionResult,
      plan,
    )

  it('the decoded operation decides, never the method: a POST read opens, a GET write does not', () => {
    const reason = 'read_premise_no_same_handler_denial'
    const read = stateOf('POST', reason, true)
    assert.equal(read.kind === 'open_goals' ? read.goals[0].tactic : read.kind, TACTIC)
    assert.equal(stateOf('GET', reason, false).kind, 'refuted')
    assert.equal(
      stateOf('GET', reason, true, false).kind,
      'refuted',
      'an unserved probe sends none',
    )
  })

  it('opens on a safe read only; a write probe and the later read-premise legs stay the script move', () => {
    const open = stateOf('GET', 'read_premise_no_same_handler_denial')
    assert.equal(open.kind === 'open_goals' ? open.goals[0].tactic : open.kind, TACTIC)
    for (const [method, reason] of [
      ['PUT', 'read_premise_no_same_handler_denial'],
      ['POST', 'read_premise_no_same_handler_denial'],
      ['GET', 'read_premise_no_specificity_control'],
      ['GET', 'read_premise_no_custody_residue'],
    ] as const)
      assert.equal(stateOf(method, reason).kind, 'refuted', `${method} ${reason}`)
  })
})

describe('G5: the loop end a rejected round carries', () => {
  const rejected: RoundExecutionResult = {
    confirmed: false,
    failedStage: 'premise',
    reasonCode: 'missing_role_restriction_premise',
    hint: 'settlement hint',
  }
  const record: RejectedRoundRecord = {
    exchanges: [],
    probeAdjudication: null,
    mintKinds: [],
    browserRoleTags: [],
    boundParams: [],
    console: [],
    scrub: text => text,
  }
  const render = (end: TacticLoopEnd, discharged: readonly (typeof TACTIC)[]) => {
    const counters: string[] = []
    const result = withTacticLoopEnd(rejected, { end, discharged })
    const out = rejectedProofOutcome({
      round: 1,
      round1: record,
      input: { oracle: 'intra_tenant_rbac', script: '' },
      result,
      notes: new Map(),
      onCounter: name => void counters.push(name),
      detail: [],
    })
    return { result, out, surfaced: counters.filter(c => c === SURFACED).length }
  }

  it('never carries thrown error text, and leaves the verdict fields alone', () => {
    const { result, out, surfaced } = render(
      {
        kind: 'unavailable',
        tactic: TACTIC,
        reason: 'host_send_failed: connect ECONNREFUSED internal-db: raw text',
      },
      [],
    )
    const end: RejectedTacticEnd = {
      kind: 'unavailable',
      tactic: TACTIC,
      reason: 'host_send_failed',
    }
    assert.deepEqual(result, { ...rejected, tacticLoop: { end, discharged: [] } })
    assert.doesNotMatch(JSON.stringify([result, out]), /ECONNREFUSED|internal-db|raw text/)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, rejected.reasonCode)
    assert.deepEqual(tacticLinesOf(out), [
      `host_tactics: end=unavailable tactic=${TACTIC} reason=host_send_failed sent=[]`,
    ])
    assert.equal(surfaced, 1)
  })

  it('renders a re-opened tactic, and a plain kernel reject only once a tactic was sent', () => {
    const plain: TacticLoopEnd = {
      kind: 'refuted',
      refutation: { kind: 'kernel_reject', reasonCode: rejected.reasonCode },
    }
    assert.deepEqual(tacticLinesOf(render({ kind: 'no_progress', tactic: TACTIC }, [TACTIC]).out), [
      `host_tactics: end=no_progress tactic=${TACTIC} sent=[${TACTIC}]`,
    ])
    assert.deepEqual(tacticLinesOf(render(plain, [TACTIC]).out), [
      `host_tactics: end=kernel_reject code=${rejected.reasonCode} sent=[${TACTIC}]`,
    ])
    const silent = render(plain, [])
    assert.deepEqual([tacticLinesOf(silent.out), silent.surfaced], [[], 0])
  })

  it('a confirmed round carries no loop end', () => {
    const confirmed: RoundExecutionResult = { confirmed: true, reasonCode: 'kernel_confirmed' }
    assert.equal(withTacticLoopEnd(confirmed, { end: { kind: 'qed' }, discharged: [] }), confirmed)
  })
})
