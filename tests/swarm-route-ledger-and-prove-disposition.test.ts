/**
 * Run-shared route ledger and post-verdict prove disposition:
 *   (a) the run-shared route ledger appends raw per-exchange JSONL lines (`O_APPEND`, prior bytes kept) and surfaces a
 *       cross-round multi-persona `200`-vs-`200` write and a cross-worker status split exactly once per change;
 *   (b) a finished explore round's host notes carry the ledger diff and the raw round footer;
 *   (c) the post-verdict disposition keys operations method-exactly (`GET` never keys the `PATCH`);
 *   (c1) an open policy is `policy_sealed` only when the host attests the seal;
 *   (c2) a verdict no kernel round produced retires no route, a role-rank verdict judges only its probing actor, and
 *       operations multiplexed on one URL keep their `#protocol-op` in every ledger key;
 *   (d) the Root footer's `reject_split(...)` and the per-worker `last_reject` fact;
 *   (e) every confirmed claim of one proof settles the operation its own receipt attests, under its own oracle.
 */
import { confirmedOn, decisiveOn } from './helpers/attested-operation.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { IncomingMessage } from 'node:http'
import { afterEach, describe, it, type TestContext } from 'node:test'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  foldExploreRound,
  renderRoundRawFacts,
  renderRouteLedgerDiff,
} from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import {
  confirmedSubjectOf,
  dispositionKeyOf,
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  ProveRejectTally,
  renderRootFooter,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  ROUTE_LEDGER_FILE,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realRoundLedger, realScanRuntime } from './helpers/real-scan-seam.ts'
import { tapExchanges, tappedHop } from './helpers/route-hops.ts'
import { answered2xxOps } from './helpers/route-coverage.ts'
import { EMPTY_TALLY } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const plane = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'c98-w0a-'))
  dirs.push(d)
  return d
}

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  universe: { kind: 'canonical' as const },
  foreignCanaryHits: [],
})

const harness = () => {
  const counters: Record<string, number> = {}
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: (name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
    personas: [],
    onAnomaly: () => {},
  })
  return { ledger, counters }
}

describe('(a) RunSurfaceAdapter', () => {
  it('surfaces a cross-round multi-persona 200-vs-200 write once and appends JSONL with O_APPEND', () => {
    const dir = plane()
    const file = join(dir, ROUTE_LEDGER_FILE)
    writeFileSync(file, '{"prior":true}\n')
    const { ledger, counters } = harness()
    const r1 = ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: tapExchanges(ledger, TARGET, [ex('admin', 'PATCH', '/api/items/12', 200)]),
      personaCount: 2,
      plane: dir,
    })
    assert.deepEqual(r1.facts, [])
    const r2 = ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r2',
      exchanges: tapExchanges(ledger, TARGET, [ex('member', 'patch', '/api/items/34', 200)]),
      personaCount: 2,
      plane: dir,
    })
    assert.equal(
      renderRouteLedgerDiff(r2),
      'PATCH /api/items/:id: multi-persona 2xx write (admin 200 w1:r1, member 200 w1:r2)',
    )
    assert.equal(counters['route_ledger.cross_round_diff'], 1)
    const again = ledger.foldExplore({
      workerId: 'w2',
      roundId: 'r1',
      exchanges: tapExchanges(ledger, TARGET, [ex('member', 'PATCH', '/api/items/56', 200)]),
      personaCount: 2,
      plane: dir,
    })
    assert.equal(renderRouteLedgerDiff(again), null, 'an unchanged fact is never resurfaced')
    const lines = readFileSync(file, 'utf8').trimEnd().split('\n')
    assert.equal(lines[0], '{"prior":true}', 'prior bytes kept (append, never rewrite)')
    assert.equal(lines.length, 4)
    assert.deepEqual(JSON.parse(lines[2]!), {
      workerId: 'w1',
      roundId: 'r2',
      method: 'PATCH',
      pathTemplate: '/api/items/:id',
      persona: 'member',
      status: 200,
      bytes: 2,
      bodyDigest: `sha256:${seq - 1}`,
      redirectLocationTemplate: null,
      redirectTarget: null,
      attestedOwners: [],
      ...{ origin: TARGET, fork: 'canonical', opId: 'PATCH /api/items/:id' },
      surfacePath: '/api/items/:id',
      wireRoute: '/api/items/34',
    })
  })

  it('a same-round two-persona write surfaces in-round; a later cross-worker split extends the read', () => {
    const dir = plane()
    const { ledger } = harness()
    const same = ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: tapExchanges(ledger, TARGET, [
        ex('admin', 'PUT', '/api/a/1', 200),
        ex('member', 'PUT', '/api/a/2', 200),
        ex('member', 'GET', '/api/b', 403),
      ]),
      personaCount: 2,
      plane: dir,
    })
    assert.equal(
      renderRouteLedgerDiff(same),
      'PUT /api/a/:id: multi-persona 2xx write (admin 200 w1:r1, member 200 w1:r1)',
      'the ledger is the one differential renderer: in-round facts surface too',
    )
    const split = ledger.foldExplore({
      workerId: 'w2',
      roundId: 'r1',
      exchanges: tapExchanges(ledger, TARGET, [ex('admin', 'GET', '/api/b', 200)]),
      personaCount: 2,
      plane: dir,
    })
    assert.equal(
      renderRouteLedgerDiff(split),
      'GET /api/b: authentication status split (member 403 w1:r1, admin 200 w2:r1)',
    )
  })

  it('a single-persona roster never yields a multi-persona write fact', () => {
    const dir = plane()
    const { ledger, counters } = harness()
    for (const [roundId, persona] of [
      ['r1', 'a'],
      ['r2', 'b'],
    ] as const) {
      const delta = ledger.foldExplore({
        workerId: 'w1',
        roundId,
        exchanges: tapExchanges(ledger, TARGET, [ex(persona, 'DELETE', '/api/x/1', 204)]),
        personaCount: 1,
        plane: dir,
      })
      assert.deepEqual(delta.facts, [])
    }
    assert.equal(counters['route_ledger.cross_round_diff'], undefined)
    assert.equal(readFileSync(join(dir, ROUTE_LEDGER_FILE), 'utf8').split('\n').length, 3)
  })
})

describe('(b) foldExploreRound host notes', () => {
  const outcome = (exchanges: ExploreScriptExchange[]): ExploreScriptOutcome => ({
    ok: true,
    exitCode: 0,
    consoleLines: [],
    notes: [{ label: 'script' }],
    exchanges,
    browserExchanges: 0,
  })
  const personas = [
    { id: 'admin', authenticated: true, tenant: 't1', role: 'owner' },
    { id: 'member', authenticated: true, tenant: 't1', role: null },
  ]

  it('appends the ledger diff and the raw round footer; an unarchived round is counted and unchanged', () => {
    const dir = plane()
    const { ledger, counters } = harness()
    const count = (n: string) => {
      counters[n] = (counters[n] ?? 0) + 1
    }
    const archive = (runTag: string) => ({
      scratchDir: dir,
      shared: { dir, containerDir: '/kovo-shared' },
      runTag,
    })
    foldExploreRound({
      landings: [],
      ledger,
      input: { script: '', archive: archive('r1') },
      outcome: outcome(tapExchanges(ledger, TARGET, [ex('admin', 'PATCH', '/api/items/1', 200)])),
      personas,
      sessionWorkerId: 'root',
      counter: count,
    })
    const out = foldExploreRound({
      landings: [],
      ledger,
      input: {
        script: '',
        archive: archive('r2'),
        caller: {
          kind: 'swarm_worker',
          workerId: 'w3',
          signal: new AbortController().signal,
          sessionEnd: new AbortController().signal,
          refusedWrites: { refusedWrite: () => {} },
        },
      },
      outcome: outcome(tapExchanges(ledger, TARGET, [ex('member', 'PATCH', '/api/items/2', 200)])),
      personas,
      sessionWorkerId: 'root',
      counter: count,
    })
    assert.deepEqual(out.notes, [
      { label: 'script' },
      {
        label: 'host.route_ledger',
        detail:
          'PATCH /api/items/:id: multi-persona 2xx write (admin 200 root:r1, member 200 w3:r2)',
      },
      {
        label: 'host.round_facts',
        detail: '[r2 facts] personas=member · role_tags=none · universe=canonical',
      },
    ])
    const bare = outcome([])
    const unbound = foldExploreRound({
      landings: [],
      ledger,
      input: { script: '' },
      outcome: bare,
      personas,
      sessionWorkerId: 'root',
      counter: count,
    })
    assert.equal(unbound, bare)
    assert.equal(counters['route_ledger.round_unbound'], 1)
    assert.equal(
      renderRoundRawFacts({
        roundId: 'r1',
        personas: ['admin'],
        roleTags: ['owner'],
        universes: [],
      }),
      '[r1 facts] personas=admin · role_tags=owner',
    )
  })
})

const verdict = (o: Partial<ProofScriptOutcome>): ProofScriptOutcome => ({
  confirmed: false,
  oracle: 'intra_tenant_rbac',
  round: 2,
  ...o,
})

describe('(c) proveDispositionOf', () => {
  it('keys GET and PATCH on one path apart and never settles a script error or setup gap', () => {
    const get = proveDispositionOf(
      { oracle: 'intra_tenant_rbac' },
      verdict({ reasonCode: 'not_applicable', ...decisiveOn('GET /api/items/7') }),
    )
    const patch = proveDispositionOf(
      { oracle: 'intra_tenant_rbac' },
      verdict({ errorClass: 'script_error', ...decisiveOn('PATCH /api/items/7') }),
    )
    assert.deepEqual(get, {
      kind: 'not_applicable',
      operation: 'GET /api/items/:id',
      origin: null,
      targetPath: '/api/items/7',
      oracle: 'intra_tenant_rbac',
      reasonCode: 'not_applicable',
      scope: { kind: 'operation' },
      tier1Reach: null,
    })
    assert.equal(patch.kind, 'host_unarmed')
    assert.equal(dispositionKeyOf(patch), 'PATCH /api/items/:id intra_tenant_rbac')
    assert.notEqual(dispositionKeyOf(get), dispositionKeyOf(patch))
    const gap = proveDispositionOf(
      { oracle: 'x' },
      verdict({ reasonCode: 'no_isolated_id', ...decisiveOn('GET /a') }),
    )
    assert.equal(gap.kind, 'host_unarmed')
    const transient = proveDispositionOf({ oracle: 'x' }, verdict({ errorClass: 'http_error' }))
    assert.deepEqual(transient, {
      kind: 'transient',
      operation: null,
      origin: null,
      targetPath: null,
      oracle: 'x',
      reasonCode: 'http_error',
      scope: { kind: 'operation' },
      tier1Reach: null,
    })
    assert.equal(
      dispositionKeyOf(
        proveDispositionOf(
          { oracle: 'x' },
          verdict({ ...confirmedOn('GET /a'), probeMethod: null }),
        ),
      ),
      null,
    )
    assert.equal(
      proveDispositionOf({ oracle: 'x' }, verdict(confirmedOn('GET /a'))).kind,
      'confirmed',
    )
  })

  it('a named --op never stands in for the operation the host did not attest', () => {
    const named: Pick<ProofScriptInput, 'oracle' | 'opId'> = {
      oracle: 'intra_tenant_rbac',
      opId: 'GET /api/items/7',
    }
    const settling = [
      [verdict({ confirmed: true, receiptId: 'rc' }), confirmedOn('GET /api/items/7')],
      [verdict({ reasonCode: 'not_applicable' }), decisiveOn('GET /api/items/7')],
    ] as const
    for (const [unanchored, attested] of settling) {
      const d = proveDispositionOf(named, unanchored)
      assert.equal(d.operation, null)
      assert.equal(settlesOperation(d), false)
      assert.equal(confirmedSubjectOf(unanchored), null)
      // Control: the same verdict settles once the host attests its probe.
      const control = proveDispositionOf(named, { ...unanchored, ...attested })
      assert.equal(control.operation, 'GET /api/items/:id')
      assert.equal(settlesOperation(control), true)
    }
  })
})

describe('(c1) proveDispositionOf splits a sealed open policy from an unsealed one', () => {
  const input = { oracle: 'intra_tenant_rbac' }
  const sealedFacts = {
    witness: { kind: 'typed_fact', fact: { kind: 'policy_effect_sealed', effect: 'delta' } },
  } as unknown as NonNullable<ProofScriptOutcome['rejectionFacts']>
  const policyOpen = verdict({
    reasonCode: 'effect_policy_open',
    ...decisiveOn('PATCH /api/items/7'),
  })
  const sealed = { ...policyOpen, rejectionFacts: sealedFacts }

  it('a host-attested seal is policy_sealed and retires nothing operation-wide', () => {
    const d = proveDispositionOf(input, sealed)
    assert.equal(d.kind, 'policy_sealed')
    assert.equal(d.scope.kind, 'claim')
    assert.equal(settlesOperation(d), false)
  })

  it('clean twin: no seal is kernel_open, a refusal is not_applicable, and none confirms', () => {
    const refused = {
      ...policyOpen,
      reasonCode: 'not_applicable',
      rejectionFacts: sealedFacts,
    }
    assert.equal(proveDispositionOf(input, policyOpen).kind, 'kernel_open')
    assert.equal(proveDispositionOf(input, refused).kind, 'not_applicable')
    // A round that never ran, or whose script threw, attests no seal whatever facts it carries.
    const unsent = proveDispositionOf(input, { ...sealed, preflightRefused: true })
    assert.equal(unsent.kind, 'no_round')
    const threw = proveDispositionOf(input, { ...sealed, errorClass: 'script_error' })
    assert.equal(threw.kind, 'host_unarmed')
    const tally = new ProveRejectTally()
    for (const outcome of [policyOpen, refused, sealed]) tally.settle(input, outcome)
    const { policySealed, kernelOpen, notApplicable } = tally.facts().split
    assert.deepEqual(
      { policySealed, kernelOpen, notApplicable },
      {
        policySealed: 1,
        kernelOpen: 1,
        notApplicable: 1,
      },
    )
  })
})

describe('(c2) what a verdict may retire', () => {
  const RBAC = 'intra_tenant_rbac'
  /** A ledger two personas drew a live `2xx` on, per `[method, path, operationKey]`, off the real hop tap. */
  const live = (ops: readonly (readonly [string, string, string?])[]) => {
    const anomalies: string[] = []
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: TARGET,
      counter: () => {},
      personas: ['alice', 'bob'].map(id => ({
        id,
        authenticated: true,
        tenant: `t-${id}`,
        role: 'member',
      })),
      onAnomaly: a => void anomalies.push(`${a.kind} ${a.route}`),
    })
    for (const [method, path, operationKey] of ops)
      for (const persona of ['alice', 'bob'])
        ledger.recordHop(
          tappedHop({
            url: `${TARGET}${path}`,
            method,
            persona,
            status: 200,
            exchangeId: `h${(seq += 1)}`,
            ...(operationKey === undefined ? {} : { operationKey }),
          }),
        )
    const answered = () => answered2xxOps(ledger)
    return { ledger, answered, anomalies }
  }
  const probe = (persona: string, protocolOp: string | null = null) => ({
    probeMethod: protocolOp === null ? 'GET' : 'POST',
    wireRoute: protocolOp === null ? '/api/items/7' : '/graphql',
    probeAnchor: 'tagged' as const,
    persona,
    protocolOp,
    dispatch: '',
    accessDecision: 'observed' as const,
  })

  it('a preflight refusal settles no operation, whatever its reason code', () => {
    for (const reasonCode of ['oracle_not_routable', 'not_applicable', 'probe_not_2xx'])
      for (const opId of ['GET /api/items/7', 'GET /api/unsent']) {
        const d = proveDispositionOf(
          { oracle: RBAC },
          verdict({ preflightRefused: true, reasonCode, ...decisiveOn(opId) }),
        )
        assert.equal(d.kind, 'no_round', reasonCode)
        assert.deepEqual(d.scope, { kind: 'no_round' })
        assert.equal(settlesOperation(d), false)
      }
    // Control: the same code from a round that ran is an operation-wide verdict, for its own oracle only.
    const attested = decisiveOn('GET /api/items/7')
    const ran = proveDispositionOf(
      { oracle: RBAC },
      verdict({ reasonCode: 'oracle_not_routable', ...attested }),
    )
    assert.equal(settlesOperation(ran), true)
  })

  it('an origin outage stays transient and judges nobody', () => {
    const d = proveDispositionOf(
      { oracle: RBAC },
      verdict({ errorClass: 'http_error', reasonCode: 'ECONNRESET' }),
    )
    assert.equal(d.kind, 'transient')
    assert.deepEqual(d.scope, { kind: 'no_round' })
  })

  it('actor_role_not_below_required judges only its probing actor', () => {
    const code = 'actor_role_not_below_required'
    for (const o of [
      { reasonCode: code },
      { reasonCode: 'intra_tenant_rbac_rejected', failedStage: code },
    ]) {
      // The timeline's one refused persona is the premise witness, never the judged actor.
      const timeline = [
        {
          exchangeId: 'x1',
          persona: 'witness',
          method: 'GET',
          path: '/api/items/7',
          wireRoute: '/api/items/34',
          status: 403,
        },
      ]
      const d = proveDispositionOf(
        { oracle: RBAC },
        verdict({ ...o, timeline, decisive: { probe: probe('alice') } }),
      )
      assert.equal(d.kind, 'not_applicable')
      assert.deepEqual(d.scope, { kind: 'actor', persona: 'alice' })
      assert.equal(settlesOperation(d), false, 'every other persona stays unjudged')
    }
    const unanchored = proveDispositionOf(
      { oracle: RBAC },
      verdict({
        reasonCode: code,
        decisive: { probe: { ...probe('alice'), probeAnchor: 'none' } },
      }),
    )
    assert.deepEqual(unanchored.scope, { kind: 'actor', persona: null })
  })

  const ME = 'POST /graphql#gql:query:me'
  const WIPE = 'POST /graphql#gql:mutation:wipe'
  const RPC = 'POST /rpc#jsonrpc:item.get'

  it('operations multiplexed on one URL are separate ledger routes, each keyed by its own operation', () => {
    const { answered } = live([
      ['POST', '/graphql', ME],
      ['POST', '/graphql', WIPE],
      ['POST', '/rpc', RPC],
    ])
    assert.deepEqual(answered(), [ME, WIPE, RPC])
    // A flagless proof, or one naming only the transport, takes the op the host attests on its probe.
    const me = proveDispositionOf({ oracle: RBAC }, confirmedOn(ME))
    assert.equal(dispositionKeyOf(me), `${ME} ${RBAC}`)
    const attested = confirmedOn(WIPE)
    const transportOnly = { oracle: RBAC, opId: 'POST /graphql' }
    for (const input of [{ oracle: RBAC }, transportOnly])
      assert.equal(dispositionKeyOf(proveDispositionOf(input, attested)), `${WIPE} ${RBAC}`)
    const rejected = verdict({
      reasonCode: 'probe_not_2xx',
      decisive: { probe: probe('bob', 'gql:query:me') },
    })
    assert.equal(dispositionKeyOf(proveDispositionOf({ oracle: RBAC }, rejected)), `${ME} ${RBAC}`)
  })

  it('an explore round keys its exchanges by op, and a browser frame on a sent URL is explored', () => {
    const dir = plane()
    const { ledger, anomalies } = live([])
    const sent = [
      { ...ex('alice', 'POST', '/graphql', 200), op: ME },
      { ...ex('bob', 'POST', '/graphql', 403), op: WIPE },
    ]
    for (const { op, exchangeId, persona, status } of sent)
      ledger.recordHop(
        tappedHop({
          url: `${TARGET}/graphql`,
          method: 'POST',
          persona,
          status,
          exchangeId,
          round: 0,
          operationKey: op,
        }),
      )
    const delta = ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: sent.map(({ op: _op, ...exchange }) => exchange),
      personaCount: 2,
      plane: dir,
    })
    assert.deepEqual(delta.facts, [], 'two operations never read as one status split')
    const rows = readFileSync(join(dir, ROUTE_LEDGER_FILE), 'utf8').trimEnd().split('\n')
    assert.deepEqual(
      rows.map(l => JSON.parse(l)).map(r => [r.pathTemplate, r.opId]),
      [
        ['/graphql', ME],
        ['/graphql', WIPE],
      ],
    )
    const wireIndexFile = join(dir, 'wire-index.jsonl')
    writeFileSync(
      wireIndexFile,
      ['/graphql', '/api/new']
        .map((path, i) =>
          JSON.stringify({
            method: 'POST',
            url: `${TARGET}${path}`,
            persona: 'alice',
            status: 200,
            visit: 'v1',
            line: i + 1,
          }),
        )
        .join('\n') + '\n',
    )
    ledger.foldWireIndex(wireIndexFile)
    assert.deepEqual(anomalies, ['unexplored_template POST /api/new'])
  })
})

describe('(d) Root reject_split footer and per-worker last_reject', () => {
  const footer = (rejectSplit: RootFooterFacts['rejectSplit']): RootFooterFacts => ({
    money: moneyLeft(10, 0),
    spendUsd: 0,
    secondsLeft: null,
    activeChildren: 0,
    activeAuditors: 0,
    openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
    servedLeads: [],
    maxChildren: 2,
    labCopy: { kind: 'idle' },
    idleSlots: 2,
    uncollectedReports: 0,
    provesRun: { authz: 3, nonAuthz: 0 },
    confirmed: { authz: 0, nonAuthz: 0 },
    confirmedFootholds: null,
    policySealedFootholds: null,
    transportErrorUnresolved: 0,
    rejectSplit,
    forbidden: { forbidden: 0, sends: 0 },
    personaExchanges: [],
    authenticatedSends: [],
    surfaceCollapse: '',
    boardLeads: 0,
    refusedWrites: 0,
    anchoredDirs: { anchored: 0, total: 0, unvisited: [] },
    surface: EMPTY_TALLY,
    routeCoverageFile: null,
  })

  it('renders the disposition split and elides it at zero', () => {
    const tally = new ProveRejectTally()
    const attempt = (opId: string) => ({ oracle: 'intra_tenant_rbac', opId })
    tally.settle(attempt('GET /api/items/1'), verdict({ reasonCode: 'not_applicable' }))
    tally.settle(attempt('PATCH /api/items/1'), verdict({ errorClass: 'script_error' }))
    tally.settle(attempt('GET /api/b'), verdict({ errorClass: 'http_error' }))
    tally.settle(attempt('GET /api/c'), verdict({ confirmed: true, receiptId: 'r' }))
    const facts = tally.facts()
    assert.deepEqual(facts.split, {
      policySealed: 0,
      notApplicable: 1,
      noRound: 0,
      hostUnarmed: 1,
      kernelOpen: 0,
      transient: 1,
    })
    assert.match(
      renderRootFooter(footer(facts.split)),
      / confirmed=0 \(authz=0 non_authz=0\) reject_split\(policy_sealed=0 not_applicable=1 no_round=0 host_unarmed=1 kernel_open=0 transient=1\) anchored_dirs=0\/0 /,
    )
    assert.doesNotMatch(
      renderRootFooter(
        footer({
          policySealed: 0,
          notApplicable: 0,
          noRound: 0,
          hostUnarmed: 0,
          kernelOpen: 0,
          transient: 0,
        }),
      ),
      /reject_split/,
    )
  })
})

describe('(e) every confirmed claim of one proof settles its own operation', () => {
  const SEARCH = 'GET /api/search'
  const PREVIEW = 'POST /api/preview'
  const rows = [{ id: 1, name: 'first row' }]

  /** A target whose search splices its term into a condition and whose preview evaluates arithmetic. */
  const answer = (req: IncomingMessage, raw: string): unknown => {
    const url = new URL(req.url ?? '/', TARGET)
    if (url.pathname === '/api/preview') {
      const product = (_: string, a: string, b: string) => String(BigInt(a) * BigInt(b))
      const { text } = JSON.parse(raw) as { text: string }
      return { html: text.replace(/\{\{(\d+)\*(\d+)\}\}/g, product) }
    }
    const pairs = [...(url.searchParams.get('q') ?? '').matchAll(/(\d+)=(\d+)/g)]
    return { rows: pairs.every(([, a, b]) => a === b) ? rows : [] }
  }

  /** The run's real round ledger, each operation a browser showed posted as an unexplored lead. */
  async function scan(
    t: TestContext,
    shown: readonly string[],
    verdictOf?: () => ProofScriptOutcome,
  ) {
    const { origin } = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', c => (raw += String(c)))
      req.on('end', () =>
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify(answer(req, raw))),
      )
    })
    const { runtime } = realScanRuntime(t, {
      origins: [origin],
      personas: [
        { handle: 'owner', tenantRef: 'org-a', authKind: 'bearer', secret: 'tokenOfOwner42' },
      ],
    })
    const counters: string[] = []
    const counter = (name: string) => void counters.push(name)
    const ledger = new RunSurfaceAdapter({
      ...{ target: origin, ledger: new RunSurfaceLedger(), counter },
      ...{ personas: runtime.personas ?? [], onAnomaly: () => {} },
    })
    const file = join(plane(), 'wire-index.jsonl')
    const frames = shown.map((op, i) => {
      const [method, path] = op.split(' ')
      const at = { persona: 'owner', status: 200, visit: 'v1', line: i + 1 }
      return JSON.stringify({ method, url: `${origin}${path}`, ...at })
    })
    writeFileSync(file, `${frames.join('\n')}\n`)
    ledger.foldWireIndex(file)
    const srt =
      verdictOf === undefined
        ? runtime
        : { ...runtime, kernel: { ...runtime.kernel, runProofScript: async () => verdictOf() } }
    const { kernel } = realRoundLedger(srt, origin, counter, ledger).rounds.runtimeFor('w1')
    const count = (name: string) => counters.filter(c => c === name).length
    return { kernel, count, ledger, origin }
  }

  it('two flaws one real proof confirms retire the lead of each operation', async t => {
    const { kernel, count } = await scan(t, [SEARCH, PREVIEW, 'GET /api/other'])
    assert.equal(count('wire_lead.posted'), 3)
    const out = await kernel.runProofScript({
      oracle: 'universal',
      script: `
        const u = kovo.user('owner')
        const math = kovo.mint('mathChallenge')
        const pair = kovo.mint('booleanPair', { baseValue: '42' })
        const search = (q: string) => u.fetch('/api/search', { query: { q } })
        const preview = (text: string) => u.fetch('/api/preview', { method: 'POST', json: { text } })
        await kovo.control('baseline', () => search(pair.base))
        await kovo.control('trueArm', () => search(pair.trueArm))
        await kovo.control('falseArm', () => search(pair.falseArm))
        await kovo.control(() => preview(math.benign))
        await kovo.probe(() => preview(math.expr))`,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.additionalConfirmations?.length, 1, JSON.stringify(out))
    assert.equal(count('wire_lead.retired.unexplored_template'), 2, 'the unproved one stays open')
    assert.equal(count('prove.projection_failed.route_ledger'), 0)
  })

  it('a further claim of a declared-oracle proof settles under its own oracle, else the declared one', async t => {
    const claim = (oracle: string, op: string, id: string) => ({
      ...{ oracle, round: 2 as const },
      ...confirmedOn(op, id),
    })
    const DECLARED = 'cross_tenant_read'
    for (const [own, retired] of [
      // Only an access-control confirmation answers a persona split, so the counter shows which oracle it settled under.
      ['query_differential', 0],
      ['intra_tenant_rbac', 1],
      ['', 1],
    ] as const) {
      const { kernel, count, ledger, origin } = await scan(t, [SEARCH], () => ({
        ...claim(DECLARED, 'GET /api/first', 'rc-1'),
        additionalConfirmations: [claim(own, 'GET /api/docs/7', 'rc-2')],
      }))
      const exchanges = [
        ex('owner', 'GET', '/api/docs/7', 200),
        ex('peer', 'GET', '/api/docs/7', 403),
      ]
      ledger.foldExplore({
        ...{ workerId: 'w1', roundId: 'r1', personaCount: 2, plane: plane() },
        exchanges: tapExchanges(ledger, origin, exchanges),
      })
      await kernel.runProofScript({ oracle: DECLARED, script: '' })
      const splits = ['principal_split', 'authentication_split']
      const total = splits.reduce((n, k) => n + count(`wire_lead.retired.${k}`), 0)
      assert.equal(total, retired, own)
    }
  })
})
