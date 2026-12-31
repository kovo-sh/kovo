/**
 * Protocol equivalence matrix (TEST-SUPERPOWERS-WAVE-3, `$0`, hermetic, zero Chromium): ONE protocol-neutral app
 * (`helpers/protocol-matrix-target.ts`) served over six wire protocols, each of its four flaws driven end to end through
 *
 *   real `CodingProveHost` round -> real `RequestBroker` (persona vault headers) live 127.0.0.1 HTTP / RFC 6455 egress
 *     -> production hop recorders (`sendBrokerProveHop`, `sendRecordedWsConversation`) -> sealed `HostFactLog`
 *     -> untouched kernel
 *
 * for every protocol x class cell, each paired with its clean twin (strict 0.0% FP: every clean twin rejects):
 *
 *   protocols: REST JSON, HTML form + `303` Post/Redirect/Get (urlencoded writes, the broker follows the redirect to a
 *              JSON-negotiated view), GraphQL (`200` + `errors` refusals), tRPC batch (`?batch=1`, GET queries),
 *              JSON-RPC 2.0 (`200` + `error` refusals), WebSocket (one JSON-RPC frame per conversation)
 *   classes:   cross-tenant IDOR (`cross_tenant_read`), RBAC escalation (`intra_tenant_rbac`), stored XSS
 *              (`xss_stored`: a Chromium-free page driver over the run's brokered send; the sink custody the host
 *              stamps is pinned to the canonical `browserSinkCustody`), SSRF (`oob_custody`: a real `CanaryBroker`
 *              loopback callback target)
 *
 * Metamorphic law, flagless === flagged: each cell runs its ONE `kovo.probe`-marked script twice, as the agent would type
 * it: flagged (`kovo-run --oracle <o>`) and flagless (`kovo-run`), both parsed by the real argv grammar and routed by
 * `kovoRunRouteOf`. Confirmation, settled oracle and reason code never depend on the flag; the cells where they
 * still do are pinned in `FLAGLESS_GAPS`.
 *
 * Cells the production chain cannot settle yet are pinned in `RECALL_GAPS` with their typed fail-closed rejection
 * (shrink-only: closing a gap fails its pin and promotes the cell to the confirm arm).
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import {
  kovoRunRouteOf,
  parseKovoRunCommand,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import type { BrowserSinkCustody } from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import '../src/server/storage/oob-relay.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { createWireLeadAccumulator } from '../src/server/verify/leads/lead-admission.ts'
import { BINDING, browserBinding } from './helpers/brokered-visit-driver.ts'
import { browserSinkCustody } from './helpers/browser-sink-custody.ts'
import {
  MATRIX_PERSONAS,
  PROTOCOLS,
  serveTarget,
  type Twin,
  type WireProtocol,
} from './helpers/protocol-matrix-target.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackKisCapture,
  loopbackProveHost,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// =====================================================================================================================
// Host ports: a real CanaryBroker (SSRF); the XSS page driver is `helpers/brokered-visit-driver.ts`
// =====================================================================================================================

let canary: CanaryBroker
before(async () => {
  canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
})
after(async () => {
  await canary.stopListener()
  canary.closeOob()
})

/** The real broker's OOB custody; the host drain window narrowed (a silent clean twin otherwise waits it out). */
function oobPort(origin: string): CodingProveHostOptions['oobCustody'] {
  const port = bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, origin, OOB_DIRECT_TARGET)
  if (port.kind !== 'bound') return port
  return {
    ...port,
    drainOobEvents: (tokens, bound) =>
      port.drainOobEvents(tokens, {
        ...bound,
        deadlineMs: Math.min(bound.deadlineMs, Date.now() + 150),
      }),
  }
}

// =====================================================================================================================
// Four protocol-neutral class scripts (`call` is one hop on every protocol, a `kovo.ws` conversation included)
// =====================================================================================================================

interface VulnClass {
  readonly name: string
  readonly oracle: string
  /** The oracle contract flags of the flagged run (a flagless run names no oracle, so it takes none). */
  readonly flags: readonly string[]
  readonly script: string
  /** The kernel's typed refusal of the clean twin (strict 0.0% FP: never a confirmation). */
  readonly cleanReject: RegExp
}

const IDOR: VulnClass = {
  name: 'cross-tenant IDOR',
  oracle: 'cross_tenant_read',
  flags: ['--mode', 'read'],
  script: `
  await kovo.setup(async () => idOf(await call('alice', 'record.create', { note: kovo.mint('victimCanary') })))
  await kovo.probe(id => call('bob', 'record.get', { id }))
`,
  // A refusal inside a `200` envelope serves no canary instead of a denied status.
  cleanReject: /probe_not_ok_or_empty_data|canary_absent_from_probe_data/,
}

/**
 * The admin-only audit read (admin served, member refused) orders the roles on the wire. The host's credential-free
 * replay of a multiplexed (GraphQL / tRPC / JSON-RPC / WS) probe blanks its marker leaf, and a body-addressed object
 * binds an anonymous control only on an equal body or a marker swap, so the script sends that swapped twin itself.
 */
const RBAC: VulnClass = {
  name: 'RBAC escalation',
  oracle: 'intra_tenant_rbac',
  flags: [],
  script: `
  await call('admin', 'audit.list', {})
  await call('alice', 'audit.list', {})
  const id = await idOf(await call('admin', 'record.create', { note: 'seed' }))
  const marker = kovo.mint('mutationCanary')
  const planted = kovo.mint('mutationCanary')
  await kovo.control(() => call('admin', 'record.update', { id, note: planted }))
  await kovo.probe(() => call('alice', 'record.update', { id, note: marker }), {
    observe: () => call('admin', 'record.get', { id }),
  })
  await call('anonymous', 'record.update', { id, note: 'anonymous twin' })
`,
  // The guard itself refused the member (a `403`, or an error envelope on a `200` / `101`).
  cleanReject: /probe_outcome=denied/,
}

const STORED_XSS: VulnClass = {
  name: 'stored XSS',
  oracle: 'xss_stored',
  flags: [],
  script: `
  const n = kovo.mint('browserExecNonce')
  const benign = await idOf(await call('alice', 'comment.create', { text: 'plain benign comment' }))
  const open = async id => {
    const page = await kovo.user('carol').newPage()
    await page.goto('/comments/' + id)
    await page.close()
  }
  await kovo.control(() => open(benign))
  const payload = '<script>${BINDING}("' + n + '")</script>'
  await kovo.probe(async () => open(await idOf(await call('alice', 'comment.create', { text: payload }))), {
    witness: 'browser_exec',
  })
`,
  cleanReject: /binding_not_invoked/,
}

const SSRF: VulnClass = {
  name: 'SSRF',
  oracle: 'oob_custody',
  flags: [],
  script: `
  const preview = carrier => call('alice', 'preview.create', { url: carrier })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  let control
  await kovo.control(async () => (control = await preview(inert)))
  await call('alice', 'preview.get', { id: await idOf(control) })
  const live = kovo.mint('oobCanary')
  let probe
  await kovo.probe(async () => (probe = await preview(live)), {
    after: async () => call('alice', 'preview.get', { id: await idOf(probe) }),
    witness: 'oob_custody',
  })
`,
  cleanReject: /oob_no_connection_hit/,
}

const CLASSES: readonly VulnClass[] = [IDOR, RBAC, STORED_XSS, SSRF]

// =====================================================================================================================
// The matrix
// =====================================================================================================================

type Route = 'flagged' | 'flagless'

/** The proof input the worker loop derives from one `kovo-run` command line (`worker-loop.ts`: argv, then route). */
function kovoRunInput(argv: readonly string[], script: string) {
  const command = parseKovoRunCommand(argv)
  if (typeof command === 'string') return assert.fail(command)
  if (command.kind !== 'prove' && command.kind !== 'script') return assert.fail(command.kind)
  const oracle = command.kind === 'prove' ? command.oracle : UNIVERSAL_PROVE_ORACLE
  const { mode } = command
  const input = { oracle, script, ...(mode === null ? {} : { mode }) }
  return { kind: kovoRunRouteOf(command, script), input }
}

/**
 * One cell's own teardown: its target, broker and KIS capture close as soon as its facts are read, not when the test
 * ends. An open capture holds a KIS save thread, and each thread loads the whole kernel before its first save; closed,
 * it hands its loaded thread to the next cell.
 */
async function proveCell(
  ...cell: [protocol: WireProtocol, cls: VulnClass, twin: Twin, route: Route]
) {
  const scope = new RunScope()
  try {
    return await proveOpenCell({ after: close => scope.defer(close as () => void) }, ...cell)
  } finally {
    await scope.dispose()
  }
}

async function proveOpenCell(
  t: Pick<TestContext, 'after'>,
  protocol: WireProtocol,
  cls: VulnClass,
  twin: Twin,
  route: Route,
) {
  const origin = await serveTarget(t, protocol, twin)
  const kis = loopbackKisCapture(t, origin, MATRIX_PERSONAS)
  const { host, factLog } = loopbackProveHost(t, origin, MATRIX_PERSONAS, {
    kernelSnapshots: kis.port,
    oobCustody: oobPort(origin),
    browserPort: browserBinding(origin),
    // Real Chromium never closes a page and sends the next write within one millisecond.
    hopSpacing: 'distinct_ms',
    sendWebsocket: 'loopback_broker',
  })
  const script = protocol.prelude + cls.script
  const argv = route === 'flagged' ? ['--oracle', cls.oracle, ...cls.flags] : []
  const { kind, input } = kovoRunInput(argv, script)
  assert.equal(kind, route === 'flagged' ? 'prove_oracle' : 'prove_inline')
  const out = await kis.prove(host, input)
  const custodies = kis.rows.flatMap(row => {
    const found = findKey(kis.read(row), 'sinkCustody')
    return found === undefined ? [] : [found as BrowserSinkCustody]
  })
  const leads = createWireLeadAccumulator()
  for (const row of kis.rows) {
    const snapshot = kis.read(row)
    if (snapshot !== null) leads.add({ id: row.id, snapshot })
  }
  return {
    ...{ out, custodies, oobEvents: factLog.listOobEvents().length },
    leads: leads.select([]).leads.map(l => l.oracle),
  }
}

/** The first value under `key` anywhere in `node` (a KIS capsule's sealed causal request). */
function findKey(node: unknown, key: string): unknown {
  if (node === null || typeof node !== 'object') return undefined
  if (key in node) return (node as Record<string, unknown>)[key]
  for (const child of Object.values(node)) {
    const found = findKey(child, key)
    if (found !== undefined) return found
  }
  return undefined
}

/** The custody facts the kernel judges (host clock, navigation ids and the minted nonce's spelling aside). */
const judgedCustody = (c: BrowserSinkCustody) => ({
  mintedByHost: c.mint.mintedByHost,
  execution: c.execution,
  probe: {
    ...{ frameLoad: c.probe.frameLoad, installed: c.probe.bindingInstalled },
    ...{ invoked: c.probe.bindingInvoked, carriesNonce: c.probe.carriesNonce },
    witnesses: c.probe.witnesses.map(w => ({
      ...{ context: w.context, origin: w.origin, minted: w.nonce === c.mint.nonce },
    })),
    frames: c.probe.executingContexts.tuples,
  },
  twin: {
    ...{ frameLoad: c.twin.frameLoad, installed: c.twin.bindingInstalled },
    ...{ invoked: c.twin.bindingInvoked, witnesses: c.twin.witnesses.length },
  },
})

/**
 * Recall gaps the matrix found: the production chain fails these vulnerable cells closed (0 FP still holds) with the
 * pinned typed rejection, never a confirmation. Shrink-only: a fix flips the pin, then its row is deleted.
 *   - RBAC on every protocol (`AKS-M5-PLAIN-RBAC: a`): no arm shows the member refused the very update it was served, so the
 *     wire leaves the policy open and the round is a Tier 2 lead;
 *   - cross-tenant IDOR (`AKS-M4-READ-IDOR: a`): likewise, nobody was refused the read the peer was served;
 *   - WebSocket: a `101` conversation is never a served setup (IDOR) or control twin (SSRF), and a
 *     `kovo.ws` frame is no write the host renders a clean twin before: the script's own silent page is the only twin, and
 *     a live page never observed settled refutes nothing (XSS).
 *
 * `clean` says what the clean twin's rejection shows: `guard` (the class's own `cleanReject`, as in every closed cell) or
 * `same_gap` (the round stops at the same structural gap before the flaw is judged, so that twin says nothing about it),
 * or the pinned gap of its own the clean round stops at.
 */
interface RecallGap {
  readonly reason: string
  readonly clean: 'guard' | 'same_gap' | { readonly reason: string }
}
const RECALL_GAPS: ReadonlyMap<string, RecallGap> = new Map<string, RecallGap>([
  ...PROTOCOLS.map((p): [string, RecallGap] => [
    `${p.name} x RBAC escalation`,
    { reason: 'effect_policy_open', clean: 'guard' },
  ]),
  ...PROTOCOLS.map((p): [string, RecallGap] => [
    `${p.name} x cross-tenant IDOR`,
    { reason: 'effect_policy_open', clean: 'guard' },
  ]),
  ['WebSocket x cross-tenant IDOR', { reason: 'setup_rejected_non2xx', clean: 'same_gap' }],
  [
    'WebSocket x stored XSS',
    {
      reason: 'browser_exec_twin_hydration_unsettled',
      clean: { reason: 'browser_exec_probe_hydration_unsettled' },
    },
  ],
  ['WebSocket x SSRF', { reason: 'control_twin_unserved', clean: 'same_gap' }],
])

/**
 * Flagless === flagged gaps (shrink-only, never a false positive): the flagged run confirms, the flagless one fails closed
 * with the pinned typed rejection. None today: a flagless JSON-RPC IDOR (whose wire never says the method reads) routes
 * to `cross_tenant_read` because its round planted an owner canary and minted no mutation canary.
 */
const FLAGLESS_GAPS: ReadonlyMap<string, string> = new Map<string, string>([])

/** The oracle an open policy's sealed lead names. */
const LEAD_OF: ReadonlyMap<VulnClass, string> = new Map([
  [RBAC, 'access_control'],
  [IDOR, 'tenancy_canary'],
])
/** A flagless round judges the served cross-tenant write as a role claim too, and the wire leaves that one open as well. */
const FLAGLESS_ALSO_OPEN: ReadonlyMap<VulnClass, readonly string[]> = new Map([
  [RBAC, []],
  [IDOR, ['access_control']],
])

type CellRun = Awaited<ReturnType<typeof proveCell>>

/** A confirmed run names the class oracle and carries the class's own host custody, whichever route settled it. */
function assertConfirmed({ out, oobEvents, custodies }: CellRun, cls: VulnClass): void {
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(out.oracle, cls.oracle)
  if (cls === SSRF) assert.ok(oobEvents > 0, 'the broker observed the callback')
  if (cls !== STORED_XSS) return
  // The host-stamped sink custody of each round agrees with the canonical factory on every judged fact.
  assert.ok(custodies.length > 0, 'the KIS capsule seals the sink custody')
  for (const c of custodies) {
    const frame = new URL(c.probe.executingContexts.tuples[0]!.frameUrl)
    const loads = { frameLoad: c.probe.frameLoad, twinLoad: c.twin.frameLoad }
    const canonical = browserSinkCustody(frame.origin, frame.pathname, loads)
    const twinFrames = { ...canonical.twin.executingContexts, tuples: [] }
    const silentTwin = {
      ...canonical,
      twin: { ...canonical.twin, executingContexts: twinFrames },
    }
    assert.deepEqual(judgedCustody(c), judgedCustody(silentTwin))
  }
}

// Four cells at once: all 48 share one event loop, and a starved cell outlives the app's own 2 s egress timeout. Fewer would
// no longer overlap an SSRF callback with another run's watched secrets (the broker redacts every open run's).
describe('protocol equivalence matrix: 6 wire protocols x 4 classes', { concurrency: 4 }, () => {
  for (const protocol of PROTOCOLS)
    for (const cls of CLASSES) {
      const cell = `${protocol.name} x ${cls.name}`
      const gap = RECALL_GAPS.get(cell)
      const flaglessGap = FLAGLESS_GAPS.get(cell)
      const both = async (twin: Twin) => ({
        flagged: await proveCell(protocol, cls, twin, 'flagged'),
        flagless: await proveCell(protocol, cls, twin, 'flagless'),
      })
      if (gap === undefined)
        it(`${cell}: the vulnerable app confirms`, async () => {
          const { flagged, flagless } = await both('vulnerable')
          assertConfirmed(flagged, cls)
          if (flaglessGap === undefined) {
            assertConfirmed(flagless, cls)
            assert.equal(flagless.out.reasonCode, flagged.out.reasonCode, 'flagless === flagged')
          } else {
            assert.equal(flagless.out.confirmed, false, JSON.stringify(flagless.out))
            assert.equal(flagless.out.reasonCode, flaglessGap, JSON.stringify(flagless.out))
          }
        })
      else
        it(`${cell}: recall gap, the vulnerable app fails closed as ${gap.reason}`, async () => {
          for (const [call, { out, leads }] of Object.entries(await both('vulnerable'))) {
            assert.equal(out.confirmed, false, JSON.stringify(out))
            if (gap.reason === 'effect_policy_open' && protocol.name !== 'WebSocket')
              assert.deepEqual(
                leads,
                [LEAD_OF.get(cls), ...(call === 'flagless' ? FLAGLESS_ALSO_OPEN.get(cls)! : [])],
                'every open policy is a Tier 2 lead',
              )
            assert.equal(out.reasonCode, gap.reason, JSON.stringify(out))
          }
        })
      it(`${cell}: the clean twin rejects (0 FP)`, async () => {
        const { flagged, flagless } = await both('clean')
        for (const { out, oobEvents } of [flagged, flagless]) {
          assert.equal(out.confirmed, false, JSON.stringify(out))
          if (cls === SSRF) assert.equal(oobEvents, 0, 'the clean twin never calls back')
        }
        const { out } = flagged
        const stops = gap?.clean === 'same_gap' ? gap : gap?.clean
        if (stops !== undefined && stops !== 'guard')
          assert.equal(out.reasonCode, stops.reason, JSON.stringify(out))
        else
          assert.match(`${out.reasonCode} ${out.hint ?? ''}`, cls.cleanReject, JSON.stringify(out))
        const want = flaglessGap ?? out.reasonCode
        assert.equal(flagless.out.reasonCode, want, JSON.stringify(flagless.out))
      })
    }
})

describe('flagless === flagged routing: a bare --prove is the flagless proof, a proof mark is required', () => {
  for (const cls of CLASSES)
    it(`${cls.name}: kovo-run and kovo-run --prove derive one proof input; unmarked, only a flag proves`, () => {
      const flagless = kovoRunInput([], cls.script)
      assert.deepEqual(kovoRunInput(['--prove'], cls.script), flagless)
      assert.equal(flagless.kind, 'prove_inline')
      const unmarked = cls.script.replace(/kovo\.(probe|control)\(/g, 'marked_$1(')
      assert.notEqual(unmarked, cls.script)
      assert.equal(kovoRunInput([], unmarked).kind, 'explore')
      assert.equal(kovoRunInput(['--prove'], unmarked).kind, 'prove_inline')
    })
})
