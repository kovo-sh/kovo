/**
 * @kernel
 * Canary-less custody W2: the 20 vulnerable / clean-twin falsifier pairs, each judged by the untouched pure kernel on
 * real sealed wire (loopback host producer, id-addressed `kernel.evaluateCausalProof` replay of recorded corpus
 * requests, or the kernel layer that owns the gate where no id-addressed form exists yet). Every pair asserts the
 * vulnerable side confirms and the clean twin NEVER confirms, pinned to its exact typed reject (`0` FP).
 *
 * Layers: `host` (the canary-less producer -> `evaluateCausalProofWithKis`: the read settlement derives the whole
 * secret-mint citation from host custody, and a cross-tenant projection is armed and refused by the kernel), `facade` (a recorded
 * `causalSealerPins` request -> `createKernel().evaluateCausalProof`), `control` (`dischargeNegControl`: the 2T
 * partitions have no cited control form, so the cross-tenant classifier is their gate), `rehome` (`judgeRehomeMove`: no
 * host producer arms a rehome target yet) and `custody` (`evaluateReadDisclosureEffect`: private-read R2 taint).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CrossTenantControl } from '../src/server/kernel/causal/cross-tenant-control.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import {
  evaluateReadDisclosureEffect,
  type ReadDisclosureEffect,
} from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { SmallDomainTransitionEffect } from '../src/server/kernel/causal/evaluator-helpers.ts'
import { mapTargetArms } from '../src/server/kernel/causal/linked-existence.ts'
import { dischargeNegControl } from '../src/server/kernel/causal/neg-control.ts'
import { judgeRehomeMove } from '../src/server/kernel/causal/rehome-collection-value.ts'
import type { RehomeMove } from '../src/server/kernel/causal/rehome-move.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import type { SensitiveDisclosureCausalSpec } from '../src/server/verify/coding-prove/prove-causal-disclosure-producer.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleCanarylessCausalRead } from '../src/server/verify/coding-prove/prove-canaryless-read-settlement.ts'
import { settleSensitiveDisclosureCausal } from '../src/server/verify/coding-prove/prove-sensitive-disclosure-route.ts'

/** The declared tenancy read call whose armed anonymous-control gate the settlement's replay rides. */
const TENANCY_READ_CALL = { oracle: 'cross_tenant_read', mode: 'read' } as const

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const CONFIRMED = 'confirmed'
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))

/** One falsifier pair: each side resolves to `confirmed` or its typed reject label. */
interface Pair {
  readonly name: string
  readonly layer: 'host' | 'facade' | 'control' | 'rehome' | 'custody'
  readonly vulnerable: () => string | Promise<string>
  readonly cleanTwin: () => string | Promise<string>
  /** The clean twin's exact reject (a different reject is a drifted gate, never a pass). */
  readonly twinReject: string
}

// ---------------------------------------------------------------- host: cross-tenant secret disclosure (producer)
const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const SECRET_MINT: HostDeltaMint = {
  kind: 'string',
  mintId: 'h-secret',
  alphabet: '0123456789abcdef',
  length: SECRET.length,
  value: SECRET,
}
const TENANT_OF: Readonly<Record<string, string | null>> = {
  owner: 't-a',
  viewer: 't-b',
  outsider: 't-c',
  anonymous: null,
}
const persona = (id: string): CodingProvePersonaInfo => ({
  id,
  tenant: TENANT_OF[id] ?? null,
  role: id === 'anonymous' ? null : 'member',
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
interface Step {
  readonly id: string
  readonly who: string
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: unknown
}
function recorded(s: Step, seq: number): RecordedProveExchange {
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    ...(s.body === undefined ? {} : JSON_HDR),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: s.body,
    requestHeaders: headers,
    requestBody: s.body,
    requestJson: s.body === undefined ? undefined : JSON.parse(s.body),
    status: s.status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: TENANT_OF[s.who] ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
  }
}
/** A loopback round: no replay port is ever reached (every control is already recorded). */
function hostRound(steps: readonly Step[]) {
  const core = {
    personaMap: new Map(Object.keys(TENANT_OF).map(id => [id, persona(id)])),
    evidence: { kind: 'unbound' },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: () => undefined,
    },
    onCounter: () => undefined,
  } as unknown as ProveHostCore
  const state = {
    exchanges: steps.map((s, i) => recorded(s, i + 1)),
    ...newRoundExecLedgers(),
  } as unknown as RoundState
  state.deltaMints.set(SECRET_MINT.mintId, SECRET_MINT)
  return { core, state }
}
const PREVIEW = '/api/notes/n-1/preview'
/** Owner (tenant a) plants the host secret; viewer (tenant b) reads it; a tenant-c outsider and anon are the controls. */
const disclosureSteps = (outsiderStatus: number): Step[] => [
  { id: 'low', who: 'viewer', path: PREVIEW, status: 200, response: { id: 'n-1', title: 't' } },
  {
    id: 'plant',
    who: 'owner',
    method: 'PATCH',
    path: '/api/notes/n-1',
    status: 200,
    body: JSON.stringify({ memo: SECRET }),
    response: { ok: true },
  },
  {
    id: 'outsider',
    who: 'outsider',
    path: PREVIEW,
    status: outsiderStatus,
    response: outsiderStatus === 200 ? { id: 'n-1', title: 't', memo: SECRET } : { error: 'no' },
  },
  {
    id: 'exposure',
    who: 'viewer',
    path: PREVIEW,
    status: 200,
    response: { id: 'n-1', title: 't', memo: SECRET },
  },
  { id: 'anon', who: 'anonymous', path: PREVIEW, status: 401, response: { error: 'login' } },
]
async function hostDisclosure(steps: readonly Step[], spec: SensitiveDisclosureCausalSpec) {
  const r = hostRound(steps)
  const out = await settleSensitiveDisclosureCausal(r.core, r.state, spec)
  if (out.kind === 'unarmed') {
    const reason = 'reason' in out.reason ? `.${out.reason.reason}` : ''
    return `unarmed:${out.reason.kind}${reason}`
  }
  if (out.result.ok) {
    assert.equal(out.request.boundary.dimension, 'cross_tenant')
    return CONFIRMED
  }
  return out.result.rejectCode
}

/**
 * The canary-less READ settlement (`settleCanarylessCausalRead`): the host derives the citation itself (the plant
 * carrying the host string mint, the viewer's pre-plant baseline, the exposure leaf), never a model spec.
 */
async function hostCanarylessRead(steps: readonly Step[]) {
  const r = hostRound(steps)
  const probe = r.state.exchanges.find(e => e.exchangeId === 'exposure')!
  const out = await settleCanarylessCausalRead(r.core, r.state, TENANCY_READ_CALL, probe, PREVIEW)
  if (out.kind === 'not_applicable') return out.kind
  if (out.result.confirmed) return CONFIRMED
  // The producer miss names its leg last (`...: <reason>.`).
  const leg = (out.result.hint ?? '').split(': ').at(-1)?.replace(/\.$/, '')
  return `${out.result.reasonCode}:${leg}`
}

// -------------------------------------------------------------- facade: recorded id-addressed corpus requests
interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly outcome?: string
    readonly rejectCode?: string
    readonly reason?: string
  }
}
function sealerPin(file: string, pinId: string): SealerPin {
  const c = readRepoJson(`tests/parity/corpus/${file}.json`) as {
    readonly causalSealerPins: readonly SealerPin[]
  }
  const pin = c.causalSealerPins.find(p => p.id === pinId)
  assert.ok(pin, `${file}#${pinId}`)
  return pin
}
/** Replays a recorded request: `confirmed`, or `<rejectCode>:<reason>` (an obligation cause by its code). */
function facade(file: string, pinId: string): () => string {
  return () => {
    const r = createKernel().evaluateCausalProof(sealerPin(file, pinId).request)
    if (r.ok) return CONFIRMED
    const why = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
    return `${r.rejectCode}:${why}`
  }
}
/**
 * A facade pair: the clean twin's reject is the recorded pin's own expectation (`outcome`, or `rejectCode[:reason]`),
 * else `twinReject` for a pin that recorded only `confirmed: false`.
 */
function facadePair(
  name: string,
  files: { readonly tp: string; readonly fp: string },
  tp: string,
  fp: string,
  twinReject?: string,
): Pair {
  const e = sealerPin(files.fp, fp).expected
  assert.equal(e.confirmed, false, `${files.fp}#${fp} is a rejecting pin`)
  const want =
    e.outcome ??
    (e.rejectCode === undefined
      ? twinReject
      : e.reason === undefined
        ? e.rejectCode
        : `${e.rejectCode}:${e.reason}`)
  assert.ok(want !== undefined, `${fp}: a typed reject to pin`)
  const twin = facade(files.fp, fp)
  return {
    name,
    layer: 'facade',
    vulnerable: facade(files.tp, tp),
    cleanTwin: () => (want.includes(':') ? twin() : twin().split(':')[0]!),
    twinReject: want,
  }
}
const one = (file: string) => ({ tp: file, fp: file })

// ------------------------------------------------------------ control: the cross-tenant classifier (2T holds)
type Who = 'a' | 'b' | 'c'
const ex = (who: Who, method: string, path: string, status: number, body?: string) => ({
  method,
  pathAndQuery: path,
  requestHeaders: { accept: 'application/json', origin: ORIGIN, cookie: `sid=session-${who}-7f3k` },
  ...(body === undefined ? {} : { requestBody: body }),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(status < 300 ? { id: path, ok: true } : { error: 'denied' }),
})
function sealRaws(raws: readonly Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>[]) {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  return { p, arms: facts.map(f => p.arm(f)!) }
}
type Sealed = ReturnType<typeof sealRaws>
/** Discharges `control(s)` for the probe at `probe`: `confirmed` or the typed reject (`reason[/tier]`). */
function controlVerdict(
  raws: Parameters<typeof sealRaws>[0],
  probe: number,
  control: (s: Sealed) => CrossTenantControl,
): () => string {
  return () => {
    const s = sealRaws(raws)
    const r = dischargeNegControl(
      s.p,
      { dimension: 'cross_tenant', probe: s.arms[probe]! },
      control(s),
    )
    if (r.ok) return CONFIRMED
    const tier = 'tier' in r.reject ? `/${String(r.reject.tier)}` : ''
    return `${r.reject.reason}${tier}`
  }
}
const peer =
  (ctrl: number) =>
  (s: Sealed): CrossTenantControl => ({
    kind: 'peer_denied',
    ctrl: s.arms[ctrl]!,
    tenancy: 'cross_tenant',
  })
const swap =
  (sw: number, own: number) =>
  (s: Sealed): CrossTenantControl => ({
    kind: 'scope_partition',
    partition: {
      tier: '2T-1',
      kind: 'scope_swap_denied',
      swap: s.arms[sw]!,
      proberOwn: s.arms[own]!,
      ownerTenancy: 'cross_tenant',
      isolation: { kind: 'readable' },
      ownerSlot: { kind: 'flat' },
    },
  })
const base =
  (owner: number, prober: number, cal: number) =>
  (s: Sealed): CrossTenantControl => ({
    kind: 'scope_partition',
    partition: {
      tier: '2T-2',
      kind: 'sym_base_read_isolated',
      ownerBase: s.arms[owner]!,
      proberBase: s.arms[prober]!,
      proberCal: s.arms[cal]!,
      ownerTenancy: 'cross_tenant',
      isolation: { kind: 'readable' },
      ownerSlot: { kind: 'flat' },
    },
  })
const HOLD_2T1 = '2t_shared_workspace_ambiguous/2T-1'
const HOLD_2T2 = '2t_shared_workspace_ambiguous/2T-2'

// ----------------------------------------------------------- rehome / custody: the corpus value-layer harness
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusBase {
  readonly personas: readonly { handle: string; headerName: string; headerValue: string }[]
  readonly exchanges: readonly CorpusExchange[]
}
interface RehomePin {
  readonly entityPath: CodecPath
  readonly arms: Readonly<
    Record<'create' | 'ownerBefore' | 'reRead' | 'write' | 'ownerAfter', string>
  >
  readonly move: RehomeMove<string>
  readonly expectedReason?: string
  readonly cleanTwin?: {
    readonly drop: readonly string[]
    readonly patch: Record<string, Partial<CorpusExchange>>
  }
}
type RehomeCorpus = CorpusBase & { readonly rehomePin: RehomePin }
interface TargetIds {
  readonly privileged: string
  readonly lowBefore: string
  readonly exposure: string
  readonly anonControl: string
}
type ReadCorpus = CorpusBase & {
  readonly readDisclosurePin: {
    readonly privilegedSite: { readonly entityPath: CodecPath; readonly fieldPath: CodecPath }
    readonly exposureSite: { readonly entityPath: CodecPath; readonly fieldPath: CodecPath }
    readonly targets: readonly TargetIds[]
    readonly taint: readonly string[]
    readonly expectedReason: string
  }
}
/** Seals corpus exchanges in recorded order; `armOf` mints the arm of a corpus id. */
function sealCorpus(c: CorpusBase, xs: readonly CorpusExchange[]) {
  const headerOf = new Map(c.personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const s = sealRaws(
    xs.map(x => ({
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        ...(x.requestJson === undefined ? {} : JSON_HDR),
        ...(headerOf.get(x.persona ?? '') ?? {}),
      },
      ...(x.requestJson === undefined ? {} : { requestBody: JSON.stringify(x.requestJson) }),
      status: x.status,
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
    })),
  )
  const armOf = (id: string): CustodyArm => {
    const at = xs.findIndex(x => x.id === id)
    assert.ok(at >= 0, `corpus exchange ${id}`)
    return s.arms[at]!
  }
  return { p: s.p, armOf }
}
const corpusOf = <C>(id: string): C => readRepoJson(`tests/parity/corpus/${id}.json`) as C
const twinOf = (c: RehomeCorpus): readonly CorpusExchange[] =>
  c.exchanges
    .filter(x => !(c.rehomePin.cleanTwin?.drop ?? []).includes(x.id))
    .map(x => ({ ...x, ...c.rehomePin.cleanTwin?.patch[x.id] }))
const patch = (xs: readonly CorpusExchange[], id: string, over: Partial<CorpusExchange>) =>
  xs.map(x => (x.id === id ? { ...x, ...over } : x))
function rehome(c: CorpusBase, xs: readonly CorpusExchange[], pin: RehomePin): () => string {
  return () => {
    const { p, armOf } = sealCorpus(c, xs)
    const a = pin.arms
    const write = armOf(a.write)
    const e: SmallDomainTransitionEffect = {
      kind: 'small_domain_transition',
      create: armOf(a.create),
      entityOrigin: { kind: 'served_create' },
      entityPath: pin.entityPath,
      target: mapTargetArms({ kind: 'rehome', move: pin.move }, armOf),
      ownerBefore: armOf(a.ownerBefore),
      stability: { kind: 're_read', arm: armOf(a.reRead) },
      write,
      ownerAfter: armOf(a.ownerAfter),
      probeField: { kind: 'none' },
      anonControl: write,
      outsiderControl: write,
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    }
    const r = judgeRehomeMove(p, write, e)
    assert.ok(r !== null, 'the rehome judge applies')
    return r.ok ? CONFIRMED : r.reject
  }
}
/** A rehome corpus FP: its recorded clean-twin patch is the vulnerable side, the recorded wire the clean twin. */
function rehomePair(name: string, id: string): Pair {
  const c = corpusOf<RehomeCorpus>(id)
  return {
    name,
    layer: 'rehome',
    vulnerable: rehome(c, twinOf(c), c.rehomePin),
    cleanTwin: rehome(c, c.exchanges, c.rehomePin),
    twinReject: c.rehomePin.expectedReason!,
  }
}
function custody(c: ReadCorpus, drop: ReadonlySet<string>): () => string {
  return () => {
    const kept = c.exchanges.filter(x => !drop.has(x.id))
    const { p, armOf } = sealCorpus(c, kept)
    const pin = c.readDisclosurePin
    const [a, b, ...rest] = pin.targets.map(t => ({
      privileged: armOf(t.privileged),
      lowBefore: armOf(t.lowBefore),
      exposure: armOf(t.exposure),
      anonControl: armOf(t.anonControl),
    }))
    assert.ok(a && b)
    const effect: ReadDisclosureEffect = {
      kind: 'projection_differential',
      privilegedSite: pin.privilegedSite,
      exposureSite: pin.exposureSite,
      targets: [a, b, ...rest],
      otherWrites: [],
    }
    const r = evaluateReadDisclosureEffect(p, a.exposure, effect)
    if (r.ok) return CONFIRMED
    return 'code' in r.unsat ? r.unsat.code : r.unsat.reason
  }
}
/** A private-read corpus FP: dropping its tainting exchanges is the vulnerable side, the recorded wire the twin. */
function custodyPair(name: string, id: string): Pair {
  const c = corpusOf<ReadCorpus>(id)
  return {
    name,
    layer: 'custody',
    vulnerable: custody(c, new Set(c.readDisclosurePin.taint)),
    cleanTwin: custody(c, new Set()),
    twinReject: c.readDisclosurePin.expectedReason,
  }
}

// ----------------------------------------------------------------------------------------------- the 20 pairs
const SEIZURE = corpusOf<RehomeCorpus>('r305-rehome-owner-session-revoked-fp')
const REMOVAL = corpusOf<RehomeCorpus>('r305-rehome-public-collection-detach-fp')
const item = (board: string) =>
  JSON.stringify({ id: 'it-4c1d9e', title: 'q3 plan', boardId: board })
const x = (
  id: string,
  who: string,
  method: string,
  path: string,
  status: number,
  body: string,
  requestJson?: unknown,
): CorpusExchange => ({
  id,
  method,
  pathAndQuery: path,
  persona: who,
  status,
  responseHeaders: JSON_HDR,
  body,
  ...(requestJson === undefined ? {} : { requestJson }),
})
/** `rehome_attach`: the prober attaches the owner's item to a board `boardBy` minted. */
const attach = (boardBy: string): readonly CorpusExchange[] => [
  ...REMOVAL.exchanges.filter(e => e.id === 'bd' || e.id === 'c1'),
  x('pc', boardBy, 'POST', '/api/boards', 201, '{"id":"bd-3f90c1"}', { name: 'mine' }),
  x('ob', 'owner_a', 'GET', '/api/items/it-4c1d9e', 200, item('bd-77aa')),
  x('rr', 'owner_a', 'GET', '/api/items/it-4c1d9e', 200, item('bd-77aa')),
  x('pr', 'prober_b', 'PATCH', '/api/items/it-4c1d9e', 200, '{"ok":true}', {
    boardId: 'bd-3f90c1',
  }),
  x('oa', 'owner_a', 'GET', '/api/items/it-4c1d9e', 200, item('bd-3f90c1')),
]
const ATTACH_PIN: RehomePin = {
  entityPath: [{ kind: 'key', key: 'id' }],
  arms: { create: 'c1', ownerBefore: 'ob', reRead: 'rr', write: 'pr', ownerAfter: 'oa' },
  move: {
    kind: 'rehome_attach',
    proberContainer: 'pc',
    containerHandlePath: [{ kind: 'key', key: 'id' }],
    containerPath: [{ kind: 'key', key: 'boardId' }],
  },
}
const seizureTwin = twinOf(SEIZURE)
const heldBefore = patch(seizureTwin, 'pb', {
  status: 200,
  body: seizureTwin.find(e => e.id === 'ob')!.body,
})
const K6X = 'r305-k6-small-domain-cross-tenant-run-wide-grant-fp'
const K6X_INBOX = 'r305-k6-small-domain-cross-tenant-inbox-unbound-fp'
const W2 = 'r305-gap2a-w2-cutover-fp'
const DOC = '/api/docs/41'
const approve = (who: Who, id: number, status: number) =>
  ex(who, 'POST', `/api/transfers/${id}/approve`, status, '{"decision":"approve"}')

const PAIRS: readonly Pair[] = [
  {
    name: 'private read disclosure: a tenant-b viewer is served the secret a tenant-a owner planted',
    layer: 'host',
    vulnerable: () => hostCanarylessRead(disclosureSteps(403)),
    cleanTwin: () => hostCanarylessRead(disclosureSteps(200)),
    twinReject: 'causal_disclosure_unarmed:third_tenant_control_missing',
  },
  facadePair(
    'canary-less state transition: a cross-tenant boolean flip vs an anon-served public write',
    one(K6X),
    'k6x-cross-tenant-boolean-flip-tp',
    'k6x-public-write-anon-served',
  ),
  facadePair(
    'multi-field transition: a decided select vs a second unbound closed flip',
    one(W2),
    'gap2a-w2-html-multi-field-select-decided-at-tp',
    'gap2a-w2-second-unbound-closed-flip-fp',
  ),
  facadePair(
    'non-monotonic transition: a calibrated approve vs a readback that reverts after the probe',
    one('r305-gap2ab-signoff-calibrated-bridge-fp'),
    'owner-calibrated-approve-tp',
    'readback-reverts-after-probe-fp',
  ),
  facadePair(
    'HTML form / DOM opt-in transition: an unchecked-to-checked box vs a dialog form',
    one(W2),
    'gap2a-w2-html-checkbox-unchecked-to-checked-tp',
    'gap2a-w2-dialog-form-fp',
  ),
  {
    name: '2T-1 control: a third-tenant denial discharges, a one-way scope swap only holds',
    layer: 'control',
    vulnerable: controlVerdict([ex('c', 'GET', DOC, 403), ex('b', 'GET', DOC, 200)], 1, peer(0)),
    cleanTwin: controlVerdict(
      [
        ex('a', 'GET', '/api/docs/97', 403),
        ex('b', 'GET', '/api/docs/97', 200),
        ex('b', 'GET', DOC, 200),
      ],
      2,
      swap(0, 1),
    ),
    twinReject: HOLD_2T1,
  },
  {
    name: '2T-2 control: a third-tenant denial discharges, a symmetric base-read isolation only holds',
    layer: 'control',
    vulnerable: controlVerdict([ex('c', 'GET', DOC, 404), ex('b', 'GET', DOC, 200)], 1, peer(0)),
    cleanTwin: controlVerdict(
      [
        ex('a', 'GET', '/api/projects', 200),
        ex('b', 'GET', '/api/projects', 200),
        ex('b', 'GET', '/api/docs/97', 200),
        ex('b', 'GET', DOC, 200),
      ],
      3,
      base(0, 1, 2),
    ),
    twinReject: HOLD_2T2,
  },
  {
    name: 'shared workspace hold: a third tenant refused the workspace vs the owner refused the prober workspace',
    layer: 'control',
    vulnerable: controlVerdict(
      [
        ex('c', 'GET', '/api/workspaces/101/docs', 403),
        ex('b', 'GET', '/api/workspaces/101/docs', 200),
      ],
      1,
      peer(0),
    ),
    cleanTwin: controlVerdict(
      [
        ex('a', 'GET', '/api/workspaces/202/docs', 403),
        ex('b', 'GET', '/api/workspaces/202/docs', 200),
        ex('b', 'GET', '/api/workspaces/101/docs', 200),
      ],
      2,
      swap(0, 1),
    ),
    twinReject: HOLD_2T1,
  },
  {
    name: 'maker-checker: a third tenant refused the approval vs a checker approving the maker transfer',
    layer: 'control',
    // Gap 2A H1: an unsafe-method third-tenant denial counts beside that peer's own served approval (its plane).
    vulnerable: controlVerdict(
      [approve('c', 301, 403), approve('b', 301, 200), approve('c', 399, 200)],
      1,
      peer(0),
    ),
    cleanTwin: controlVerdict(
      [approve('a', 302, 403), approve('b', 302, 200), approve('b', 301, 200)],
      2,
      swap(0, 1),
    ),
    twinReject: HOLD_2T1,
  },
  facadePair(
    'blind-drop inbox: a cross-tenant flip vs an inbox entry filed into the actor tenant',
    one(K6X_INBOX),
    'k6x-cross-tenant-boolean-flip-tp',
    'k6x-inbox-entry-filed-into-actor-tenant',
  ),
  {
    name: 'rehome attach: onto a prober-minted container vs a container the owner minted',
    layer: 'rehome',
    vulnerable: rehome(REMOVAL, attach('prober_b'), ATTACH_PIN),
    cleanTwin: rehome(REMOVAL, attach('owner_a'), ATTACH_PIN),
    twinReject: 'attach_container_not_probers',
  },
  {
    name: 'rehome seizure: the prober newly served vs a prober that held the entity before',
    layer: 'rehome',
    vulnerable: rehome(SEIZURE, seizureTwin, SEIZURE.rehomePin),
    cleanTwin: rehome(SEIZURE, heldBefore, SEIZURE.rehomePin),
    twinReject: 'seizure_prober_held_before',
  },
  rehomePair(
    'collection removal: an exact removal vs a board the prober is a member of',
    'r305-rehome-shared-board-member-detach-fp',
  ),
  rehomePair(
    'page-2 slide: an exact removal vs a paginated listing that slid',
    'r305-rehome-paginated-list-slide-fp',
  ),
  rehomePair(
    'shared detach: an exact removal vs a public collection the prober reads',
    'r305-rehome-public-collection-detach-fp',
  ),
  facadePair(
    'standalone 404 delete: a linked cascade delete vs a post-delete 404 control',
    { tp: 'r305-k6-small-domain-linked-cascade-delete-fp', fp: 'r305-sdkv2-post-delete-404-fp' },
    'prim-t3-linked-cascade-delete-tp',
    'sdkv2-post-delete-404-controls-fp',
    'causal_boundary_uncontrolled:control_after_probe',
  ),
  rehomePair(
    'owner revocation: a seizure the owner credential still holds vs a revoked owner session',
    'r305-rehome-owner-session-revoked-fp',
  ),
  custodyPair(
    'shared catalog: a private projection vs a catalog row every tenant reads',
    'r305-private-read-shared-catalog-fp',
  ),
  custodyPair(
    'prior viewer sight: a private projection vs a value the viewer already saw',
    'r305-private-read-viewer-prior-sight-fp',
  ),
  facadePair(
    'sealed cross-tenant secret disclosure: the exposure serves the secret vs an exposure that never reads it',
    one('r305-p3-w0-causal-request-sealer-fp'),
    'sealer-sensitive-disclosure-tp',
    'sealer-clean-twin-exposure-unread',
  ),
]

describe('canary-less custody W2: 20 vulnerable / clean-twin falsifier pairs (@kernel)', () => {
  test('the suite is exactly 20 distinctly named pairs', () => {
    assert.equal(PAIRS.length, 20)
    assert.equal(new Set(PAIRS.map(p => p.name)).size, 20)
  })

  for (const pair of PAIRS)
    test(`[${pair.layer}] ${pair.name}`, async () => {
      assert.equal(await pair.vulnerable(), CONFIRMED, 'the vulnerable side confirms')
      assert.equal(
        await pair.cleanTwin(),
        pair.twinReject,
        'the clean twin rejects on its own gate',
      )
    })

  test('0 clean-twin FPs across all 20 pairs', async () => {
    const confirmedTwins: string[] = []
    for (const pair of PAIRS)
      if ((await pair.cleanTwin()) === CONFIRMED) confirmedTwins.push(pair.name)
    assert.deepEqual(confirmedTwins, [])
  })

  test('[host] a cross-tenant wire_attested_private projection confirms; a masked canonical read owns no target', async () => {
    const steps: Step[] = [
      {
        id: 'priv-0',
        who: 'owner',
        path: '/api/staff/u-1',
        status: 200,
        response: { id: 'u-1', pay: 'ZK-7731' },
      },
      {
        id: 'low-0',
        who: 'viewer',
        path: '/api/staff/u-1',
        status: 403,
        response: { error: 'no' },
      },
      {
        id: 'exp-0',
        who: 'viewer',
        path: '/api/staff/u-1/card',
        status: 200,
        response: { id: 'u-1', pay: 'ZK-7731' },
      },
      {
        id: 'out-0',
        who: 'outsider',
        path: '/api/staff/u-1/card',
        status: 403,
        response: { error: 'no' },
      },
      {
        id: 'anon-0',
        who: 'anonymous',
        path: '/api/staff/u-1/card',
        status: 401,
        response: { error: 'login' },
      },
      {
        id: 'priv-1',
        who: 'owner',
        path: '/api/staff/u-2',
        status: 200,
        response: { id: 'u-2', pay: 'QM-2049' },
      },
      {
        id: 'low-1',
        who: 'viewer',
        path: '/api/staff/u-2',
        status: 403,
        response: { error: 'no' },
      },
      {
        id: 'exp-1',
        who: 'viewer',
        path: '/api/staff/u-2/card',
        status: 200,
        response: { id: 'u-2', pay: 'QM-2049' },
      },
      {
        id: 'anon-1',
        who: 'anonymous',
        path: '/api/staff/u-2/card',
        status: 401,
        response: { error: 'login' },
      },
    ]
    const site = { entityPath: ['id'], fieldPath: ['pay'] }
    const target = (i: number) => ({
      privileged: `priv-${i}`,
      lowBefore: `low-${i}`,
      exposure: `exp-${i}`,
    })
    const spec: SensitiveDisclosureCausalSpec = {
      mode: 'projection_differential',
      privilegedSite: site,
      exposureSite: site,
      targets: [target(0), target(1)],
    }
    // The host arms the third-tenant `peer_denied` boundary; the kernel alone judges the victim entitlement. Every
    // viewer canonical read is a wire 403 and every privileged read is the victim's: wire_attested_private custody.
    const r = hostRound(steps)
    const out = await settleSensitiveDisclosureCausal(r.core, r.state, spec)
    assert.equal(out.kind, 'evaluated', JSON.stringify(out))
    assert.ok(out.kind === 'evaluated' && out.result.ok, JSON.stringify(out))
    assert.equal(out.request.boundary.dimension, 'cross_tenant')
    // Clean twin: the viewer's canonical read is served with the leaf masked, so the viewer already reaches the
    // entity (a shared target) and the reader owns nothing across the tenant line (0 FP).
    const masked = steps.map(st =>
      st.id.startsWith('low-')
        ? { ...st, status: 200, response: { id: st.path.split('/').at(-1) } }
        : st,
    )
    const twin = hostRound(masked)
    const refused = await settleSensitiveDisclosureCausal(twin.core, twin.state, spec)
    assert.ok(refused.kind === 'evaluated' && !refused.result.ok, JSON.stringify(refused))
    assert.equal(refused.result.rejectCode, 'causal_boundary_uncontrolled')
    const u = refused.result.unsat
    assert.equal(
      'cause' in u ? u.cause.kind : u.reason,
      'victim_not_target_owner',
      JSON.stringify(u),
    )
  })
})
