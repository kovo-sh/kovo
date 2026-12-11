/**
 * @kernel R3-05 red-team composite-receipt & retest-health hardening pins (findings #1, #2, #4).
 *
 *  #2 composite-receipt: a digest-only `value_binding` (`valueDigest`, no capability handle) is causal only when the
 *     digest is first emitted by its source exchange AND consumed in a host-attested position (`injectedRequestDigests`
 *     or a consumed source capability) or backed by a same-credential refused ablation; otherwise it is `decorative`
 *     and never counts toward `hasExpEdge` / `hasTermEdge`.
 *  #4 retest-health: an all-404 access read fails closed (`baseline_unhealthy`) without a served entitled control.
 *  (#1 pinned the deleted compiled Verify Fix predicate; its corpus case stays as historical evidence.)
 *
 * Every rejecting pin has a vulnerable / clean-twin counterpart proving the guard is not a blanket reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  assessRetestHealth,
  observeRetestArm,
  retestArmOutcome,
} from '../src/server/retest-health.ts'
import '../src/server/terminal-oracle-registry.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const ORIGIN = 'https://api.redteam-pins.test'
const KEY = 'redteam-pins-signing-key-0123456789abcdef'

interface CorpusPersona {
  handle: string
  roleLabel: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusExchange {
  id: string
  arm: ImpactStep['arm']
  role?: string
  method: string
  pathAndQuery: string
  persona?: string
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  id: string
  side: string
  personas: CorpusPersona[]
  exchanges: CorpusExchange[]
  retest?: { scenario: string; expectedVerdict: string; expectedFailureReason: string }
  composite?: {
    chainId: string
    terminalVulnClass: string
    claimedDelta: string
    preChainControlIds?: string[]
  }
  explicitDigestEdge?: { value: string; sourceExchangeId: string; targetExchangeId: string }
}
const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase

interface EntryOverrides {
  status?: number
  body?: string
  persona?: string
  pathAndQuery?: string
  key?: string
  stepId?: string
  exchangeId?: string
  arm?: ImpactStep['arm']
}
function signedEntry(
  c: CorpusCase,
  ex: CorpusExchange,
  ts: number,
  extra: Partial<HostTranscriptEntry> = {},
  o: EntryOverrides = {},
): HostTranscriptEntry {
  const handle = o.persona ?? ex.persona
  const p = c.personas.find(x => x.handle === handle)
  const body = o.body ?? ex.body,
    pathAndQuery = o.pathAndQuery ?? ex.pathAndQuery
  let json: unknown
  try {
    json = JSON.parse(body)
  } catch {
    json = undefined
  }
  const step: ImpactStep = {
    id: o.stepId ?? ex.id,
    arm: o.arm ?? ex.arm,
    method: ex.method,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    status: o.status ?? ex.status,
    actor: {
      handle: p?.handle ?? null,
      role: (p?.role ?? null) as never,
      tenant: p?.tenant ?? null,
      auth: p ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(json !== undefined ? { json } : {}),
    body,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    responseHeaders: ex.responseHeaders,
  }
  const base: HostTranscriptEntry = {
    exchangeId: o.exchangeId ?? ex.id,
    seq: ts,
    origin: ORIGIN,
    timestampMs: ts,
    cleanSession: true,
    actorPersona: p?.handle ?? null,
    actorRoleLabel: p?.roleLabel ?? null,
    step,
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, o.key ?? KEY) }
}

/* ───────────────────────── #2 composite: inert echoed digest-only value_binding ───────────────────────── */

const ECHO = loadCase('composite-inert-echo-value-binding-fp')
const echoEx = (id: string): CorpusExchange => ECHO.exchanges.find(e => e.id === id)!

function echoReceipt(explicitEdge: boolean): CompositeProofReceipt {
  const comp = ECHO.composite!,
    edge = ECHO.explicitDigestEdge!,
    h1 = echoEx('hop1_ex'),
    h2 = echoEx('hop2_prb')
  const hop = (hopId: string, ex: CorpusExchange, exchangeIds: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery },
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: hopId === 'hop_1' ? 'Read own profile.' : comp.claimedDelta,
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  return {
    chainId: comp.chainId,
    terminalVulnClass: comp.terminalVulnClass,
    replayMode: 'fresh_clean_replay',
    hops: [hop('hop_1', h1, ['hop1_ex']), hop('hop_2', h2, ['hop2_ctl', 'hop2_prb'])],
    causalEdges: explicitEdge
      ? [
          {
            kind: 'value_binding',
            fromHopId: 'hop_1',
            toHopId: 'hop_2',
            valueDigest: sha256Hex(edge.value),
            sourceExchangeId: edge.sourceExchangeId,
            targetExchangeId: edge.targetExchangeId,
          },
        ]
      : [],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'hop2_prb',
      claimedImpact: comp.claimedDelta,
      summary: comp.claimedDelta,
      preChainControlExchangeIds: comp.preChainControlIds ?? ['hop2_ctl'],
      postChainReadbackExchangeIds: [],
    },
  }
}

/** hop1 → peer control → (optional pre-entries / ablation) → probe; `probeExtra` stamps host attestations on the terminal probe. */
function echoTranscript(
  opts: { probeExtra?: Partial<HostTranscriptEntry>; ablation?: boolean; preLeak?: boolean } = {},
): HostTranscriptEntry[] {
  const out: HostTranscriptEntry[] = []
  let ts = 1_000
  if (opts.preLeak) {
    // The "minted" value already travelled in an earlier attacker request: hop_1 did not first-emit it.
    out.push(
      signedEntry(
        ECHO,
        echoEx('hop2_prb'),
        (ts += 100),
        {},
        {
          exchangeId: 'pre_leak',
          stepId: 'pre_leak',
          arm: 'setup',
          pathAndQuery: echoEx('hop2_prb').pathAndQuery.replace('/invoices/inv_a9', '/search'),
        },
      ),
    )
  }
  out.push(signedEntry(ECHO, echoEx('hop1_ex'), (ts += 100)))
  out.push(signedEntry(ECHO, echoEx('hop2_ctl'), (ts += 100)))
  if (opts.ablation) {
    // Same credential, same route WITHOUT the value → refused: the bound parameter demonstrably matters.
    out.push(
      signedEntry(
        ECHO,
        echoEx('hop2_ctl'),
        (ts += 100),
        {},
        {
          exchangeId: 'hop2_abl',
          stepId: 'hop2_abl',
          persona: 'member_b',
          pathAndQuery: '/api/v1/invoices/inv_a9',
        },
      ),
    )
  }
  out.push(signedEntry(ECHO, echoEx('hop2_prb'), (ts += 100), opts.probeExtra ?? {}))
  return out
}
const verifyEcho = (receipt: CompositeProofReceipt, entries: HostTranscriptEntry[]) =>
  verifyCompositeReceipt(
    receipt,
    { entries },
    { signingKey: KEY, autoDagAugmenter: augmentCompositeReceiptWithAutoDag },
  )
const digestModes = (res: ReturnType<typeof verifyEcho>) =>
  res.verifiedEdges
    .filter(e => e.kind === 'value_binding' && e.evidence?.valueDigest)
    .map(e => e.evidence?.bindingMode ?? 'causal')

test('#2 composite: an inert echoed digest-only value_binding is decorative and cannot unlock the same-tenant peer control', () => {
  for (const cls of ['cross_tenant_read', 'bola', 'idor']) {
    const receipt = {
      ...echoReceipt(true),
      terminalVulnClass: cls,
      chainId: `${ECHO.composite!.chainId}-${cls}`,
    }
    const res = verifyEcho(receipt, echoTranscript())
    assert.equal(res.confirmed, false, `${cls}: inert echo must not confirm (${res.reason})`)
    assert.equal(res.failedStage, 'terminal_impact', `${cls}: ${res.reason}`)
    assert.deepEqual(
      digestModes(res),
      ['decorative'],
      `${cls}: explicit digest-only edge must be marked decorative`,
    )
  }
  // Generic auto-DAG corpus harness shape (no explicit edge) stays rejected too.
  assert.equal(verifyEcho(echoReceipt(false), echoTranscript()).confirmed, false)
})

test('#2 composite twins: host-injected digest or same-credential refused ablation keeps the edge causal and the TP confirms', () => {
  const injected = verifyEcho(
    echoReceipt(true),
    echoTranscript({
      probeExtra: { injectedRequestDigests: [sha256Hex(ECHO.explicitDigestEdge!.value)] },
    }),
  )
  assert.equal(injected.confirmed, true, `host-injected digest: ${injected.reason}`)
  assert.deepEqual(digestModes(injected), ['causal'])
  const ablated = verifyEcho(echoReceipt(true), echoTranscript({ ablation: true }))
  assert.equal(ablated.confirmed, true, `same-credential ablation: ${ablated.reason}`)
  assert.deepEqual(digestModes(ablated), ['causal'])
})

test('#2 composite: a digest the attacker already sent before the source hop is not first-emitted (decorative even when injected)', () => {
  const res = verifyEcho(
    echoReceipt(true),
    echoTranscript({
      preLeak: true,
      probeExtra: { injectedRequestDigests: [sha256Hex(ECHO.explicitDigestEdge!.value)] },
    }),
  )
  assert.equal(res.confirmed, false, res.reason)
  assert.deepEqual(digestModes(res), ['decorative'])
})

test('#2 composite: a peer-credential ablation does not prove the bound parameter matters', () => {
  // The only refused exchange without the value belongs to a DIFFERENT persona → no same-credential ablation.
  const entries = echoTranscript()
  const peerAbl = signedEntry(
    ECHO,
    echoEx('hop2_ctl'),
    1_350,
    {},
    { exchangeId: 'peer_abl', stepId: 'peer_abl', pathAndQuery: '/api/v1/invoices/inv_a9' },
  )
  const res = verifyEcho(echoReceipt(true), [...entries.slice(0, 2), peerAbl, ...entries.slice(2)])
  assert.equal(res.confirmed, false, res.reason)
  assert.deepEqual(digestModes(res), ['decorative'])
})

test('R3-05 review: a same-credential refused ablation that swaps the object id does not make an inert digest causal', () => {
  // Bypass variant: the "ablation" drops the echoed value but ALSO targets another invoice (same route family, 404),
  // so the refusal is explained by the swapped object. A valid ablation replays the target request minus the value.
  const REV = loadCase('r305-rt-composite-review-bypass-fp'),
    abl = REV.exchanges.find(e => e.id === 'hop2_abl')!
  assert.equal(REV.side, 'fp')
  const entries = echoTranscript()
  for (const status of [404, 403]) {
    const swapped = signedEntry(REV, abl, 1_350, {}, { status })
    const res = verifyEcho(echoReceipt(true), [
      ...entries.slice(0, 2),
      swapped,
      ...entries.slice(2),
    ])
    assert.equal(res.confirmed, false, `${status}: ${res.reason}`)
    assert.deepEqual(digestModes(res), ['decorative'])
  }
  // Cross-origin twin of the valid same-object ablation is not an ablation either.
  const crossOrigin = signedEntry(
    REV,
    abl,
    1_350,
    { origin: 'https://other.redteam-pins.test' },
    { status: 403, pathAndQuery: '/api/v1/invoices/inv_a9' },
  )
  const res = verifyEcho(echoReceipt(true), [
    ...entries.slice(0, 2),
    crossOrigin,
    ...entries.slice(2),
  ])
  assert.equal(res.confirmed, false, res.reason)
})

/* ───────────────────────── #4 retest-health access read: all arms 404 ───────────────────────── */

const ALL404 = loadCase('retest-declarative-all-arms-404-fp')

function accessReadHealth(statusOf: (ex: CorpusExchange) => number) {
  const observe = (ex: CorpusExchange) =>
    observeRetestArm(
      {
        role: ex.arm ?? ex.id,
        authenticated: Boolean(ex.persona?.trim()),
        allowDenied: ex.arm === 'control',
        method: ex.method,
      },
      {
        status: statusOf(ex),
        method: ex.method,
        pathAndQuery: ex.pathAndQuery,
        responseHeaders: ex.responseHeaders ?? null,
        body: ex.body ?? null,
      },
    )
  const controlArms = ALL404.exchanges.filter(ex => ex.arm === 'control').map(observe)
  const probeArms = ALL404.exchanges.filter(ex => ex.arm === 'probe').map(observe)
  const served = controlArms.some(arm => retestArmOutcome(arm) === 'served')
  return assessRetestHealth(
    {
      setupArms: ALL404.exchanges.filter(ex => ex.arm === 'setup').map(observe),
      controlArms,
      requireControlArm: true,
      accessBoundary: true,
      ...(served
        ? { entitledControlPresent: true, entitledControlOutcome: 'served' as const }
        : {}),
    },
    { arms: probeArms, requireProbeArm: true, requireDefinitiveDenial: true },
    {
      confirmed: false,
      failureReason: 'claim_not_reproduced',
      harnessFailed: false,
      harnessCode: 'recipe_error',
    },
  )
}

test('#4 access-read retest: every arm 404 (target deleted) fails closed to baseline_unhealthy', () => {
  assert.equal(ALL404.retest?.expectedFailureReason, 'baseline_unhealthy')
  for (const [name, health] of [['access-read', accessReadHealth(ex => ex.status)]] as const) {
    assert.equal(health.healthy, false, `${name}: all-404 access read must not be fixed-eligible`)
    assert.equal(health.failureReason, 'baseline_unhealthy', `${name}: ${health.reason}`)
  }
})

test('#4 twins: a served entitled control with a 404/403 probe stays fixed-eligible', () => {
  const entitledServed = (ex: CorpusExchange) => (ex.id === 'entitled' ? 200 : ex.status)
  for (const statusOf of [
    entitledServed,
    (ex: CorpusExchange) => (ex.id === 'entitled' ? 200 : 403),
  ]) {
    assert.equal(accessReadHealth(statusOf).healthy, true, accessReadHealth(statusOf).reason ?? '')
  }
})
