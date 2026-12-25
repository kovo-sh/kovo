/**
 * @kernel
 * C106 Object Binding W0-E (`DECISION: OBJ-BIND-SCOPE: a`): the shadow parity go/no-go gate between the legacy
 * object-binding path and `resolveObjectBindingGraph` (object-binding-graph.ts), over the parity corpus.
 *
 * Every corpus case carrying `objectGraphPins` is auto-discovered (no hand-edited id list). The legacy path's decision
 * on each one is its pinned parity verdict (`side: fp`, `expected.confirmed: false`) plus its stage/rejecter signature
 * in `tests/parity/pin-signatures/`. Each graph pin is a wire-sealed twin replayed through the graph, and the gate
 * asserts:
 *   1. 0 flat-route mismatches: on every pin with no scope anchor, the graph verdict equals the pinned verdict;
 *   2. 0 compound-route mismatches, and every verdict replays byte-identically (the graph is pure);
 *   3. 0 false positives: no clean-twin `fp` pin binds, and every `tp` twin still binds (no recall bought or lost);
 *   4. 0 pin diff: every shadow case keeps its legacy rejection pinned, and every pin-signature file still names a
 *      live corpus case with a non-empty signature (`tests/kernel-parity-pin.test.ts` replays the signatures).
 * OB-W2A prep 6: beyond the synthetic pins, every REAL tenancy-canary TP of the corpus is replayed through the live
 * canary (`tenancyTpReplays`) with its `selectBoundObjectLeg` calls recorded (`helpers/bound-leg-spy.ts`): every
 * confirmed TP whose node reaches the graph selects an object (0 `not_addressed` / `ambiguous` / `foreign_held`
 * vetoes; a multi-call JSON-RPC batch probe alone stays `not_addressed`, see `probesWithRpcBatch`). OB-B1: the selector is the sole anchor authority, started from the innermost canary record; the whole-corpus
 * FP side is `tests/kernel-parity-pin.test.ts`, which replays every corpus case through the live canary. OB-W2A prep 8:
 * the selector's PRG leg (`prgObjectLeg`) vetoes no real TP (`prg_unbound`), and a PRG-created TP node selects through it
 * (the standalone legacy-PRG parity over the whole corpus is `object-binding-prep8-prg-parity.test.ts`).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { Worker } from 'node:worker_threads'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  dbPlantedObjectHandle,
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { resolveObjectBindingGraph } from '../src/server/kernel/support/object-binding-graph.ts'
import {
  resolveObjectBindingLegs,
  selectBoundObjectLeg,
} from '../src/server/kernel/support/object-binding-legs.ts'
import type { ObjectBindingLegsCase } from '../src/server/kernel/support/object-binding-legs.ts'
import type { PrgClaim } from '../src/server/kernel/support/object-binding-prg-legs.ts'
import type { ScopeAnchorClaim } from '../src/server/kernel/support/object-binding-scope.ts'
import { sealedResponseHeaderValues } from '../src/server/kernel/support/object-binding-types.ts'
import type {
  BindingExchange,
  ColumnName,
  EffectClaim,
  ObjectBindingVerdict,
  OriginProvenance,
  PlantedPk,
  TableName,
} from '../src/server/kernel/support/object-binding-types.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import type { RecordedSelection } from './helpers/bound-leg-spy.ts'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
interface PinArm {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly bodyText?: string
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly fp?: string
}
type PinOrigin =
  | { readonly kind: 'wire_created'; readonly mint: string; readonly mintedId: string }
  | {
      readonly kind: 'db_planted_exclusive'
      readonly ownerReadback: string
      readonly row: {
        readonly table: string
        readonly pkCol: string
        readonly markerCol: string
        readonly pk: string
      }
    }
  | { readonly kind: 'unattested_read_seed'; readonly ownerReadback: string }
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: PinOrigin
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
  readonly shareFlag?: 'visibility_public'
  readonly effect?:
    | { readonly kind: 'delete'; readonly ownerBefore: string; readonly ownerAfter: string }
    | { readonly kind: 'write'; readonly mutationCanary: string; readonly ownerAfter: string }
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface ShadowCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

const PARITY_DIR = join(import.meta.dirname, 'parity')
const CORPUS_DIR = join(PARITY_DIR, 'corpus')
const SIGNATURE_DIR = join(PARITY_DIR, 'pin-signatures')
const ORIGIN = 'http://127.0.0.1:4610'

/** Every corpus case id, plus the cases that carry object-graph pins (auto-discovered). */
function discover(): { readonly ids: ReadonlySet<string>; readonly shadow: readonly ShadowCase[] } {
  const ids = new Set<string>()
  const shadow: ShadowCase[] = []
  for (const f of readdirSync(CORPUS_DIR).sort()) {
    if (!f.endsWith('.json')) continue
    const raw = readFileSync(join(CORPUS_DIR, f), 'utf8')
    const c = JSON.parse(raw) as { readonly id: string; readonly objectGraphPins?: unknown }
    ids.add(c.id)
    if (c.objectGraphPins !== undefined) shadow.push(c as ShadowCase)
  }
  return { ids, shadow }
}

const json = (v: unknown): string | null =>
  v === undefined || v === null ? null : typeof v === 'string' ? v : JSON.stringify(v)
const bodyOf = (a: Pick<PinArm, 'body' | 'bodyText'>): string | null => a.bodyText ?? json(a.body)

type SealedArm = Omit<PinArm, 'who'> & { readonly who: Who | null }

function headersOf(a: SealedArm): Record<string, string> {
  return {
    ...a.headers,
    ...(a.who === null ? {} : { authorization: `Bearer ${a.fp ?? a.who.principal}-credential` }),
    ...(bodyOf(a) === null ? {} : { 'content-type': 'application/json' }),
  }
}

interface SealedPin {
  readonly view: ReturnType<typeof sealLiveEvidenceView>
  readonly ledger: readonly BindingExchange[]
  readonly ref: (id: string) => AttestedExchangeRef
  readonly owner: string
}

/** Seals the pin's arms in array order (one host stamp pair each). */
function sealPin(c: ShadowCase, pin: GraphPin): SealedPin {
  const personas = new Map(c.objectGraphPersonas.map(p => [p.principal, p]))
  const arms: SealedArm[] = pin.arms.map(a => {
    const who = a.who === null ? null : personas.get(a.who)
    assert.ok(who !== undefined, `${c.id} / ${pin.id}: persona ${a.who}`)
    return { ...a, who }
  })
  const view = sealLiveEvidenceView(
    arms.map((a, i) => {
      const headers = headersOf(a)
      const text = json(a.response)
      return {
        exchangeId: a.id,
        epoch: { id: 'epoch-c106-shadow' },
        seq: i + 1,
        sent: 100 * i + 1,
        done: 100 * i + 9,
        target: a.target,
        status: a.status,
        responseBody:
          text === null
            ? { kind: 'absent' as const }
            : {
                kind: 'raw_wire' as const,
                text,
                wireBytes: Buffer.byteLength(text),
                declaredBytes: null,
                captureTruncated: false,
              },
        request: {
          origin: ORIGIN,
          method: a.method,
          headers,
          attestedAuthHeaders: a.who === null ? [] : ['authorization'],
          body: bodyOf(a),
        },
        wire: {
          requestHeaders: Object.entries(headers),
          responseHeaders: [
            ['content-type', 'application/json'] as const,
            ...Object.entries(a.responseHeaders ?? {}),
          ],
        },
      }
    }),
  )
  const ref = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${c.id} / ${pin.id}: ${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: ref(a.id),
    principal: a.who?.principal ?? null,
    credentialFingerprint: a.who === null ? null : (a.fp ?? a.who.principal),
    tenant: hostTenantHandle(a.who?.tenant),
    roleTier:
      a.who === null
        ? ({ kind: 'absent' } as const)
        : ({ kind: 'host_attested', tier: a.who.tier } as const),
    origin: ORIGIN,
    generation: 'current' as const,
    responseHeaderValues: sealedResponseHeaderValues(view, ref(a.id), [
      'content-type',
      ...Object.keys(a.responseHeaders ?? {}),
    ]),
    request: {
      method: a.method,
      target: a.target,
      headers: foldRequestHeaders(headersOf(a)),
      attestedAuthHeaders: a.who === null ? [] : ['authorization'],
      body: bodyOf(a),
    },
  }))
  const o = pin.origin
  const ownerArm = o.kind === 'wire_created' ? o.mint : o.ownerReadback
  const owner = arms.find(a => a.id === ownerArm)?.who
  assert.ok(owner, `${c.id} / ${pin.id}: owner of ${ownerArm}`)
  return { view, ledger, ref, owner: owner.principal }
}

/** Resolves the pin's probe against the graph with `anchors` (the pinned claims, or the host-derived legs). */
function graphVerdict(
  c: ShadowCase,
  pin: GraphPin,
  anchors: readonly ScopeAnchorClaim[] = pin.anchors,
): ObjectBindingVerdict {
  const { view, ledger, ref, owner } = sealPin(c, pin)
  return resolveObjectBindingGraph({
    view,
    ledger,
    probe: ref(pin.probe),
    owner,
    origin: originOf(pin.origin, ref),
    canary: c.objectGraphCanary,
    anchors,
    effect: effectOf(pin, ref),
    isShareFlag:
      pin.shareFlag === 'visibility_public'
        ? (k, v) => k === 'visibility' && v === 'public'
        : () => false,
  })
}

function originOf(o: PinOrigin, ref: (id: string) => AttestedExchangeRef): OriginProvenance {
  switch (o.kind) {
    case 'wire_created':
      return {
        kind: 'wire_created',
        mintRef: ref(o.mint),
        slot: { plane: 'body_json', slotPath: 'id' },
        mintedId: objectBindingKey(victimPrivateObjectHandle(o.mintedId)),
      }
    case 'db_planted_exclusive':
      return {
        kind: 'db_planted_exclusive',
        ownerReadback: ref(o.ownerReadback),
        row: {
          table: o.row.table as TableName,
          pkCol: o.row.pkCol as ColumnName,
          markerCol: o.row.markerCol as ColumnName,
          pk: o.row.pk as PlantedPk,
          fkParents: [],
        },
      }
    case 'unattested_read_seed':
      return { kind: 'unattested_read_seed', ownerReadback: ref(o.ownerReadback) }
  }
}

function effectOf(pin: GraphPin, ref: (id: string) => AttestedExchangeRef): EffectClaim {
  const e = pin.effect
  if (e === undefined) return { kind: 'read' }
  return e.kind === 'delete'
    ? { kind: 'delete', ownerBefore: ref(e.ownerBefore), ownerAfter: ref(e.ownerAfter) }
    : { kind: 'write', mutationCanary: e.mutationCanary, ownerAfter: ref(e.ownerAfter) }
}

/** The pin's PRG claim: its effect over sealed rows (a pin records no owner before-read or attacker baseline). */
function prgClaimOf(pin: GraphPin, row: (id: string) => BindingExchange): PrgClaim {
  const e = pin.effect
  if (e === undefined) return { kind: 'read', baseline: null, witnessCanaries: [] }
  return e.kind === 'delete'
    ? { kind: 'delete', ownerBefore: null, witnessCanaries: [] }
    : {
        kind: 'write',
        ownerBefore: null,
        ownerAfter: row(e.ownerAfter),
        mutationCanary: e.mutationCanary,
        witnessCanaries: [],
      }
}

/** The pin's legs case from host custody alone (`null`: an unattested read seed names no node). */
function legsCaseOf(c: ShadowCase, pin: GraphPin): ObjectBindingLegsCase | null {
  const { view, ledger, ref, owner } = sealPin(c, pin)
  const row = (id: string): BindingExchange => ledger.find(x => x.ref === ref(id))!
  const o = pin.origin
  const node = objectBindingKey(
    o.kind === 'db_planted_exclusive'
      ? dbPlantedObjectHandle(o.row.pk)
      : victimPrivateObjectHandle(o.kind === 'wire_created' ? o.mintedId : c.objectGraphCanary),
  )
  if (node === null || o.kind === 'unattested_read_seed') return null
  return {
    view,
    ledger,
    probe: row(pin.probe),
    owner,
    node,
    nodeMint: o.kind === 'wire_created' ? row(o.mint) : null,
    shows: [row(o.kind === 'wire_created' ? o.mint : o.ownerReadback)],
    canary: c.objectGraphCanary,
    bindingLedger: { kind: 'absent' },
    refOf: id => (pin.arms.some(a => a.id === id) ? ref(id) : null),
    priorRun: { kind: 'none' },
    prg: prgClaimOf(pin, row),
  }
}

/** The pin's scope-anchor claims as `resolveObjectBindingLegs` derives them from host custody alone (OB-W2A). */
function derivedAnchors(c: ShadowCase, pin: GraphPin): readonly ScopeAnchorClaim[] {
  const legs = legsCaseOf(c, pin)
  return legs === null ? [] : resolveObjectBindingLegs(legs)
}

/** The verdict's comparable signature: `bound:<effect>` or `rejected:<code>`. */
const signatureOf = (v: ObjectBindingVerdict): string =>
  v.kind === 'bound' ? `bound:${v.effect.kind}` : `rejected:${v.code}`
const pinnedSignatureOf = (pin: GraphPin): string =>
  pin.expected.kind === 'bound' ? `bound:${pin.expected.effect}` : `rejected:${pin.expected.code}`

interface ShadowRow {
  readonly caseId: string
  readonly pin: GraphPin
  readonly flat: boolean
  readonly graph: string
  readonly replay: string
  readonly detail: string
}

const { ids: corpusIds, shadow } = discover()
const rows: readonly ShadowRow[] = shadow.flatMap(c =>
  c.objectGraphPins.map(pin => {
    const v = graphVerdict(c, pin)
    return {
      caseId: c.id,
      pin,
      flat: pin.anchors.length === 0,
      graph: signatureOf(v),
      replay: signatureOf(graphVerdict(c, pin)),
      detail: v.kind === 'rejected' ? v.detail : '',
    }
  }),
)
const fmt = (r: ShadowRow): string =>
  `${r.caseId} / ${r.pin.id} (${r.pin.side}): pinned ${pinnedSignatureOf(r.pin)}, graph ${r.graph} ${r.detail}`

test('shadow corpus: object-graph cases are auto-discovered and pin both sides', () => {
  assert.ok(shadow.length > 0, 'no corpus case carries objectGraphPins')
  for (const c of shadow) {
    assert.ok(c.objectGraphPins.length > 0, `${c.id}: empty objectGraphPins`)
    for (const pin of c.objectGraphPins)
      assert.equal(
        pin.side === 'tp',
        pin.expected.kind === 'bound',
        `${c.id} / ${pin.id}: side vs expected`,
      )
  }
  assert.ok(
    rows.some(r => r.flat),
    'the shadow corpus covers no flat route',
  )
  assert.ok(
    rows.some(r => !r.flat),
    'the shadow corpus covers no compound route',
  )
})

test('shadow parity: 0 flat-route mismatches between the legacy pins and the graph', () => {
  const mismatches = rows.filter(r => r.flat && r.graph !== pinnedSignatureOf(r.pin)).map(fmt)
  assert.deepEqual(mismatches, [])
})

test('shadow parity: 0 compound-route mismatches, and every graph verdict replays identically', () => {
  const mismatches = rows.filter(r => !r.flat && r.graph !== pinnedSignatureOf(r.pin)).map(fmt)
  assert.deepEqual(mismatches, [])
  const drift = rows.filter(r => r.replay !== r.graph).map(fmt)
  assert.deepEqual(drift, [])
})

test('shadow parity: 0 clean-twin false positives and 0 lost true positives', () => {
  const falsePositives = rows.filter(r => r.pin.side === 'fp' && r.graph.startsWith('bound:'))
  assert.deepEqual(falsePositives.map(fmt), [])
  const lost = rows.filter(r => r.pin.side === 'tp' && !r.graph.startsWith('bound:'))
  assert.deepEqual(lost.map(fmt), [])
})

test('shadow parity: the legacy path still rejects every shadow case (0 pin diff)', () => {
  const signatures = new Map<string, string>()
  for (const f of readdirSync(SIGNATURE_DIR).sort()) {
    assert.ok(f.endsWith('.json'), `non-JSON pin signature ${f}`)
    const pin = JSON.parse(readFileSync(join(SIGNATURE_DIR, f), 'utf8')) as {
      readonly id: unknown
      readonly signature: unknown
    }
    assert.ok(typeof pin.id === 'string', `${f}: pin id`)
    assert.ok(typeof pin.signature === 'string' && pin.signature.length > 0, `${f}: signature`)
    signatures.set(pin.id, pin.signature)
  }
  const orphans = [...signatures.keys()].filter(id => !corpusIds.has(id))
  assert.deepEqual(orphans, [], 'pin signatures with no corpus case')
  for (const c of shadow) {
    assert.equal(c.side, 'fp', `${c.id}: legacy side`)
    assert.equal(c.expected.confirmed, false, `${c.id}: legacy verdict`)
    assert.ok(signatures.has(c.id), `${c.id}: legacy rejecter signature is pinned`)
  }
})

interface DerivedRow {
  readonly row: ShadowRow
  readonly derived: readonly ScopeAnchorClaim[]
  readonly graph: string
}
const derivedRows: readonly DerivedRow[] = rows.map(row => {
  const c = shadow.find(s => s.id === row.caseId)!
  const derived = derivedAnchors(c, row.pin)
  return { row, derived, graph: signatureOf(graphVerdict(c, row.pin, derived)) }
})
const fmtDerived = (d: DerivedRow): string =>
  `${fmt(d.row)}; derived ${JSON.stringify(d.derived)} -> graph ${d.graph}`

test('OB-W2A derived legs: host-derived scope anchors bind 0 clean twins (strict 0.0% FP)', () => {
  const falsePositives = derivedRows.filter(
    d => d.row.pin.side === 'fp' && d.graph.startsWith('bound:'),
  )
  assert.deepEqual(falsePositives.map(fmtDerived), [])
})

test('OB-W2A derived legs: every TP pin keeps its pinned verdict on host-derived scope anchors', () => {
  const tp = derivedRows.filter(d => d.row.pin.side === 'tp')
  assert.ok(tp.length > 0, 'the shadow corpus pins no TP twin')
  const lost = tp.filter(d => d.graph !== pinnedSignatureOf(d.row.pin))
  assert.deepEqual(lost.map(fmtDerived), [])
})

test('OB-W2A derived legs: every pinned parent_scope anchor of a TP pin is re-derived from host custody', () => {
  const missing = derivedRows
    .filter(d => d.row.pin.side === 'tp')
    .flatMap(d =>
      d.row.pin.anchors
        .filter(
          a =>
            !d.derived.some(
              x => x.kind === 'parent_scope' && x.value.toLowerCase() === a.value.toLowerCase(),
            ),
        )
        .map(a => `${fmtDerived(d)}: pinned ${a.value} not derived`),
    )
  assert.deepEqual(missing, [])
})

/** The graph verdict on the selector's own choice: its node, its mint and its anchors (OB-W2A prep 5). */
function selectedVerdict(c: ShadowCase, pin: GraphPin, legs: ObjectBindingLegsCase): string {
  const leg = selectBoundObjectLeg(legs)
  if (leg.kind === 'vetoed') return `vetoed:${leg.veto}`
  const o = pin.origin
  const pinned = objectBindingKey(
    o.kind === 'db_planted_exclusive'
      ? dbPlantedObjectHandle(o.row.pk)
      : victimPrivateObjectHandle(o.kind === 'wire_created' ? o.mintedId : ''),
  )
  if (leg.node !== pinned) return `selected-other:${leg.leg}`
  // The legs ledger is sealed in arm order: the selected mint's index names its arm.
  const mintArm = leg.nodeMint === null ? null : pin.arms[legs.ledger.indexOf(leg.nodeMint)]!.id
  const origin: PinOrigin =
    o.kind === 'wire_created' && mintArm !== null ? { ...o, mint: mintArm } : o
  return `${leg.leg}:${signatureOf(graphVerdict(c, { ...pin, origin }, leg.anchors))}`
}

interface SelectedRow {
  readonly row: ShadowRow
  readonly graph: string
}
const selectedOf = (row: ShadowRow): string => {
  const c = shadow.find(s => s.id === row.caseId)!
  const legs = legsCaseOf(c, row.pin)
  return legs === null ? 'unselected' : selectedVerdict(c, row.pin, legs)
}
const selectedRows: readonly SelectedRow[] = rows.map(row => ({ row, graph: selectedOf(row) }))
const fmtSelected = (d: SelectedRow): string => `${fmt(d.row)}; selected -> ${d.graph}`
/** The graph signature of a selection (`<leg>:<signature>`), or the veto / mismatch tag itself. */
const selectedSignature = (d: SelectedRow): string => d.graph.slice(d.graph.indexOf(':') + 1)

test('OB-W2A prep 5 selector: every TP pin selects its pinned node and the graph keeps the pinned verdict', () => {
  const tp = selectedRows.filter(d => d.row.pin.side === 'tp')
  assert.ok(tp.length > 0, 'the shadow corpus pins no TP twin')
  const lost = tp.filter(d => selectedSignature(d) !== pinnedSignatureOf(d.row.pin))
  assert.deepEqual(lost.map(fmtSelected), [])
})

test('OB-W2A prep 5 selector: the selection binds 0 clean twins (strict 0.0% FP)', () => {
  const falsePositives = selectedRows.filter(
    d => d.row.pin.side === 'fp' && selectedSignature(d).startsWith('bound:'),
  )
  assert.deepEqual(falsePositives.map(fmtSelected), [])
})

test('OB-W2A prep 5 selector: every selection replays byte-identically (pure)', () => {
  const drift = selectedRows.filter(d => selectedOf(d.row) !== d.graph)
  assert.deepEqual(drift.map(fmtSelected), [])
})

interface RealTpRow {
  readonly id: string
  readonly confirmed: boolean
  readonly selections: readonly RecordedSelection[]
}

/**
 * Replays every real tenancy TP in a worker whose `object-binding-legs` import from the canary is the spy: the worker
 * registers the resolve hook first (a worker never runs `--import` preloads), then loads the canary through it.
 */
function replayRealTenancyTps(): Promise<readonly RealTpRow[]> {
  const boot = `const { parentPort, workerData } = require('node:worker_threads')
import(workerData.hooks).then(() => Promise.all([import(workerData.spy), import(workerData.parity)])).then(([spy, parity]) => {
  parentPort.postMessage(parity.tenancyTpReplays().map(({ id, replay }) => {
    spy.takeBoundLegSelections()
    const confirmed = replay()
    return { id, confirmed, selections: spy.takeBoundLegSelections() }
  }))
})`
  const worker = new Worker(boot, {
    eval: true,
    execArgv: [],
    workerData: {
      hooks: new URL('./helpers/bound-leg-spy-hooks.ts', import.meta.url).href,
      spy: new URL('./helpers/bound-leg-spy.ts', import.meta.url).href,
      parity: new URL('./kernel-parity-pin.test.ts', import.meta.url).href,
    },
  })
  return new Promise<readonly RealTpRow[]>((resolveRows, reject) => {
    worker.once('message', (rows: readonly RealTpRow[]) => resolveRows(rows))
    worker.once('error', reject)
    worker.once('exit', code => reject(new Error(`real-TP replay worker exited with code ${code}`)))
  }).finally(() => worker.terminate())
}

/**
 * The TP's probe is a multi-call JSON-RPC batch. Its object key rides a list, which the address plane never reads as ONE
 * slot, so the selector leaves the node to the oracle's own gates (`not_addressed`: `tenancy-graph-binding.ts` maps it to
 * no refutation) and the canary still confirms the TP. Any other veto of such a TP is a lost node.
 */
function probesWithRpcBatch(id: string): boolean {
  const c = JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as {
    readonly exchanges?: readonly { readonly arm: string; readonly requestJson?: unknown }[]
  }
  const probes = (c.exchanges ?? []).filter(x => x.arm === 'probe')
  const isBatch = (body: unknown): boolean =>
    Array.isArray(body) &&
    body.length > 1 &&
    body.every(call => (call as { readonly jsonrpc?: unknown } | null)?.jsonrpc === '2.0')
  return probes.length > 0 && probes.every(x => isBatch(x.requestJson))
}
const losesNode = (r: RealTpRow): boolean => {
  const vetoes = r.selections.filter(s => s.outcome.startsWith('vetoed:'))
  return (
    vetoes.length > 0 &&
    !(vetoes.every(s => s.outcome === 'vetoed:not_addressed') && probesWithRpcBatch(r.id))
  )
}

const selectionTag = (s: RecordedSelection): string =>
  s.promoted ? `${s.outcome} (promoted)` : s.outcome

const realTps = replayRealTenancyTps()

test('OB-W2A prep 6 selector: every real corpus tenancy TP that reaches the graph selects an object (0 lost)', async () => {
  const rows = await realTps
  assert.ok(rows.length > 0, 'no real tenancy TP was replayed')
  assert.deepEqual(
    rows.filter(r => !r.confirmed).map(r => r.id),
    [],
    'every replayed real tenancy TP confirms',
  )
  const reached = rows.filter(r => r.selections.length > 0)
  assert.ok(reached.length > 0, 'no real tenancy TP reached the bound-object selector')
  const lost = reached
    .filter(losesNode)
    .map(r => `${r.id}: ${r.selections.map(selectionTag).join(', ')}`)
  assert.deepEqual(lost, [], `${lost.length} of ${reached.length} real tenancy TPs lose their node`)
})

test('OB-W2A prep 8 selector: the PRG leg vetoes no real tenancy TP and binds every PRG-created TP node it judges', async () => {
  const rows = await realTps
  const vetoed = rows.flatMap(r =>
    r.selections.filter(s => s.outcome === 'vetoed:prg_unbound').map(() => r.id),
  )
  assert.deepEqual(vetoed, [], 'a real tenancy TP is vetoed by the PRG leg (prg_unbound)')
  const redirected = rows.filter(r => r.selections.some(s => s.prgBound))
  assert.ok(
    redirected.length > 0,
    'no real PRG-created TP reached the selector through the PRG leg',
  )
})
