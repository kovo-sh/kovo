/**
 * Kernel obligation-IR falsifier probes against HEAD: deterministic, `$0`, tests-only characterizations of five kernel
 * readings an obligation IR would have to preserve. Each probe prints one `[falsifier:Fn]` summary line and fails only
 * when a structural invariant it relies on breaks.
 *
 * - F3  `seqOrderValid` unsequenced-pair leniency: does it drive any confirmed tenancy-canary corpus verdict?
 * - F4  lossy `''` folds: custody-view `responseText` and intra-tenant-RBAC `serializedState`.
 * - F5  `isReadbackOfAnchor` vs `EvidenceView.bind(['object'])` differential.
 * - F6  window-quiet differential: `isBetweenSeq` / `creditsBetweenSeq` vs custody-view `mayLieIn`.
 * - F9  oracle fact adapter: are pre-parsed request bodies reconstructed into wire text?
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import { serializedState } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import { sealFactTranscript } from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { isReadbackOfAnchor } from '../src/server/kernel/oracles/tenancy-probe-window.ts'
import {
  creditsBetweenSeq,
  isBetweenSeq,
  seqOrderValid,
} from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'
const TENANCY_CASE_RE = /^v10-tenancy-canary-/
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

const log = (probe: string, msg: string): void => console.log(`[falsifier:${probe}] ${msg}`)

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusExchange {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusExchange[]
}

const loadCorpus = (): CorpusCase[] =>
  readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusCase)
const caseById = (id: string): CorpusCase => {
  const c = loadCorpus().find(x => x.id === id)
  assert.ok(c, `corpus case ${id} present`)
  return c
}
const parseJson = (b: string): unknown => {
  try {
    return JSON.parse(b)
  } catch {
    return undefined
  }
}

/** Corpus exchange -> oracle exchange, mirroring the kernel-fact-graph-shadow harness (`seq: null` = unsequenced). */
function toOracleExchange(
  c: CorpusCase,
  ex: CorpusExchange,
  seq: number | null,
): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = parseJson(ex.body)
  return {
    exchangeId: ex.id,
    ...(seq === null ? {} : { seq }),
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: {
      ...(p ? { [p.headerName]: p.headerValue } : {}),
      ...(ex.requestHeaders ?? {}),
    },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

interface TenancySpec {
  readonly mode: 'read' | 'write'
  readonly anchor: string
  readonly after?: string
  readonly anon: string
  /** The pin harnesses' seq map (kernel-parity-pin TENANCY_PINS). */
  readonly seq: Readonly<Record<string, number>>
}
/** The two canonical tenancy TPs (shapes pinned identically in kernel-parity-pin and kernel-fact-graph-shadow). */
const TENANCY_TP_SPECS: Readonly<Record<string, TenancySpec>> = {
  'v10-tenancy-canary-cross-tenant-read-tp': {
    mode: 'read',
    anchor: 'entitled',
    anon: 'denied',
    seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'v10-tenancy-canary-cross-tenant-write-tp': {
    mode: 'write',
    anchor: 'before',
    after: 'after',
    anon: 'denied',
    seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
}

/** Evaluates a tenancy TP with per-exchange seq (`null` = unsequenced); returns the verdict + reject code. */
function evalTenancy(
  c: CorpusCase,
  spec: TenancySpec,
  seqOf: (id: string, idx: number) => number | null,
): { confirmed: boolean; code: string } {
  const xs = c.exchanges.map((ex, i) => toOracleExchange(c, ex, seqOf(ex.id, i)))
  const byId = new Map(xs.map(x => [x.exchangeId, x]))
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = byId.get(spec.anchor)!
  const after = spec.after ? byId.get(spec.after) : undefined
  const victimCanary =
    TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0] ??
    TENANCY_CANARY_RE.exec(JSON.stringify(anchor.requestBody ?? ''))?.[0] ??
    ''
  const probeText = JSON.stringify(probe.requestBody ?? '')
  const mutationCanary = [...probeText.matchAll(new RegExp(TENANCY_CANARY_RE.source, 'gi'))]
    .map(m => m[0])
    .find(t => t !== victimCanary)
  const excluded = new Set([anchor.exchangeId, probe.exchangeId, after?.exchangeId])
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    {
      canary: victimCanary,
      ownerPersona: anchor.actorPersona ?? '',
      ownerTenant: anchor.actorTenant ?? '',
      purpose: 'victim_seed',
      mintedInExchangeId: anchor.exchangeId,
    },
    ...(spec.mode === 'write' && mutationCanary
      ? [
          {
            canary: mutationCanary,
            ownerPersona: probe.actorPersona ?? '',
            ownerTenant: probe.actorTenant ?? '',
            purpose: 'attacker_mutation' as const,
          },
        ]
      : []),
  ]
  const r = evaluateTenancyCanary({
    mode: spec.mode,
    victimCanary,
    hostMintLedger: ledger,
    priorRunGrants: [],
    ...(spec.mode === 'write' && mutationCanary ? { mutationCanary } : {}),
    ...(spec.mode === 'read' ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
    probeExchange: probe,
    ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: [byId.get(spec.anon)!],
    controlExchanges: [],
    transcript: xs.filter(x => !excluded.has(x.exchangeId)),
  })
  return {
    confirmed: r.confirmed,
    code: r.confirmed ? 'confirmed' : r.reason,
  }
}

/** Minimal synthetic oracle exchange. */
function ex(id: string, o: Partial<TenancyCanaryExchange> = {}): TenancyCanaryExchange {
  return {
    exchangeId: id,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/items/item_a1',
    requestHeaders: { authorization: 'Bearer probe-owner-a-token' },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"item_a1"}',
    actorPersona: 'owner_a',
    actorTenant: 'tenant-a',
    actorRole: 'owner',
    ...o,
  }
}
/** The adapter-built fact of each exchange (one graph, so seq / host order are shared). */
function factsOf(xs: readonly TenancyCanaryExchange[]): FactExchange[] {
  const g = buildOracleFactGraph(xs)
  return xs.map(x => {
    const f = g.exchangesById.get(oracleFactId(x))
    assert.ok(f, `fact ${x.exchangeId} built`)
    return f
  })
}

test('F3: seqOrderValid unsequenced-pair leniency drives no confirmed tenancy-canary corpus verdict', () => {
  // Unit matrix of the leniency branch itself.
  const a = ex('a', { seq: 1 }),
    b = ex('b', { seq: 2 }),
    ua = ex('a'),
    ub = ex('b')
  const matrix = {
    ordered: seqOrderValid(a, b),
    reversed: seqOrderValid(b, a),
    unseqFirst: seqOrderValid(ua, b),
    unseqSecond: seqOrderValid(b, ub),
    bothUnseq: seqOrderValid(ub, ua),
  }
  log('F3', `seqOrderValid matrix ${JSON.stringify(matrix)}`)
  assert.equal(matrix.ordered, true)
  assert.equal(matrix.reversed, false, 'sealed order must reject a reversed sequenced pair')

  // Corpus: both pin harnesses stamp a finite seq on every v10-tenancy-canary exchange (explicit map or position),
  // and evaluateTenancyCanary's entry gate rejects any unsequenced pending exchange (`missing_exchange_sequence`)
  // before either seqOrderValid call site runs. Differential on the canonical TPs: sequenced / reversed / unsequenced.
  const tenancy = loadCorpus().filter(c => TENANCY_CASE_RE.test(c.id))
  const confirmedTps = tenancy.filter(c => c.expected.confirmed)
  let leniencyDriven = 0
  for (const [id, spec] of Object.entries(TENANCY_TP_SPECS)) {
    const c = caseById(id)
    const probeId = c.exchanges.find(e => e.arm === 'probe')!.id
    const pinned = (eid: string, i: number): number => spec.seq[eid] ?? i + 1
    const sequenced = evalTenancy(c, spec, pinned)
    const reversed = evalTenancy(c, spec, (eid, i) =>
      eid === spec.anchor ? 100 : eid === probeId ? 0 : pinned(eid, i),
    )
    const allUnseq = evalTenancy(c, spec, () => null)
    const anchorUnseq = evalTenancy(c, spec, (eid, i) =>
      eid === spec.anchor ? null : pinned(eid, i),
    )
    const driven = !reversed.confirmed && (allUnseq.confirmed || anchorUnseq.confirmed)
    if (driven) leniencyDriven++
    log(
      'F3',
      `${id}: sequenced=${sequenced.code} | reversed=${reversed.code} | allUnseq=${allUnseq.code}` +
        ` | anchorUnseq=${anchorUnseq.code} | leniencyLive=${driven}`,
    )
    assert.equal(sequenced.confirmed, true, `${id} confirms under its pinned seq (corpus TP)`)
    assert.equal(reversed.confirmed, false, `${id} must reject an anchor sealed after the probe`)
    assert.equal(allUnseq.confirmed, false, `${id}: unsequenced pending exchanges never confirm`)
    assert.equal(anchorUnseq.confirmed, false, `${id}: an unsequenced anchor never confirms`)
  }
  log(
    'F3',
    `corpus tenancy cases=${tenancy.length} confirmedTps=${confirmedTps.length}; confirmed verdicts driven by` +
      ` the unsequenced-pair leniency=${leniencyDriven} (entry gate missing_exchange_sequence makes it unreachable` +
      ` from evaluateTenancyCanary; the branch is live only for direct seqOrderValid callers)`,
  )
  assert.equal(leniencyDriven, 0)
  assert.ok(tenancy.length >= 16, 'tenancy-canary corpus present')
})

test('F4: lossy "" folds in custody-view responseText and intra-tenant-RBAC serializedState', () => {
  const body = ex('body', { seq: 1 })
  const absent = ex('absent', { seq: 2, responseBody: undefined, responseJson: undefined })
  const lossy = ex('lossy', { seq: 3, responseBody: undefined, responseJson: { id: 'item_a1' } })
  const empty = ex('empty', { seq: 4, responseBody: '' })
  const cut = ex('cut', {
    seq: 5,
    responseBody: '{"id":"item_a1"}',
    responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': '1' },
  })
  const cutText = ex('cut_text', {
    seq: 6,
    responseBody: 'item_a1 owner text',
    responseHeaders: { 'content-type': 'text/plain', 'x-kovo-truncated': '1' },
  })
  const xs = [body, absent, lossy, empty, cut, cutText]
  const facts = factsOf(xs)
  const view = sealFactCustodyView(facts)
  assert.ok(view, 'custody view seals')
  const rows = facts.map((f, i) => ({
    id: xs[i]!.exchangeId,
    responseText: view.responseText(f),
    serializedState: serializedState(f),
  }))
  log('F4', `rows ${JSON.stringify(rows)}`)
  const row = (id: string) => rows.find(r => r.id === id)!
  // custody-view:110 fold: "no body" and "pre-parsed only" read identically as ''.
  const custodyConflated = row('absent').responseText === '' && row('lossy').responseText === ''
  // rbac-helpers:193 fold: no body, an empty wire body and a cut non-JSON body all serialize to the same '' state.
  const stateConflated = ['absent', 'empty', 'cut_text'].filter(
    id => row(id).serializedState === '',
  )
  log(
    'F4',
    `custodyView.responseText absent==lossy=='' -> ${custodyConflated};` +
      ` serializedState '' for [${stateConflated.join(',')}] (indistinguishable states)`,
  )
  assert.equal(row('body').responseText, '{"id":"item_a1"}', 'complete wire text reads whole')
  assert.equal(row('cut').responseText, null, 'a broker-cut body is never read as complete')
  assert.equal(
    row('cut_text').responseText,
    null,
    'a broker-cut text body is never read as complete',
  )
})

test('F5: isReadbackOfAnchor vs EvidenceView.bind([object]) differential', () => {
  const anchor = ex('anchor', { seq: 1 })
  const variants: Record<string, TenancyCanaryExchange> = {
    same: ex('same', { seq: 2 }),
    otherObject: ex('otherObject', { seq: 2, path: '/api/items/item_a2' }),
    otherOrigin: ex('otherOrigin', { seq: 2, origin: 'http://127.0.0.1:4411' }),
    rangeSlice: ex('rangeSlice', {
      seq: 2,
      requestHeaders: { authorization: 'Bearer probe-owner-a-token', range: 'bytes=0-1' },
    }),
    tenantSelector: ex('tenantSelector', {
      seq: 2,
      requestHeaders: { authorization: 'Bearer probe-owner-a-token', 'x-tenant-id': 'tenant-b' },
    }),
    extraQuery: ex('extraQuery', { seq: 2, path: '/api/items/item_a1?view=full' }),
    bodyDiffers: ex('bodyDiffers', { seq: 2, method: 'POST', requestBody: '{"q":1}' }),
  }
  const rows: Record<string, { readback: boolean; bindObject: string }> = {}
  let readbackNotObject = 0,
    objectNotReadback = 0
  for (const [name, y] of Object.entries(variants)) {
    const [fa, fb] = factsOf([anchor, y])
    const readback = isReadbackOfAnchor(anchor, y, fa!, fb!)
    const v = sealFactTranscript([fa!, fb!])
    assert.ok(v, 'pair seals')
    const ra = v.ref(fa!.exchangeId),
      rb = v.ref(fb!.exchangeId)
    assert.ok(!('kind' in ra) && !('kind' in rb), 'both arms sealed')
    const bound = v.bind(rb, ra, ['object'], { baseline: null })
    const bindObject = 'kind' in bound ? `miss:${bound.fact.suffix}` : 'bound'
    rows[name] = { readback, bindObject }
    if (readback && bindObject !== 'bound') readbackNotObject++
    if (!readback && bindObject === 'bound') objectNotReadback++
  }
  log('F5', `matrix ${JSON.stringify(rows)}`)
  log(
    'F5',
    `readback&&!bind.object=${readbackNotObject} (soundness gap if >0);` +
      ` bind.object&&!readback=${objectNotReadback} (readback is the stricter plane)`,
  )
  assert.equal(rows.same!.readback, true)
  assert.equal(rows.same!.bindObject, 'bound')
  assert.equal(readbackNotObject, 0, 'every anchor readback also binds the same object')
  assert.equal(rows.otherObject!.bindObject === 'bound', false, 'another object never binds')
})

test('F6: window-quiet differential on intervening grants / mutations', () => {
  type Stamp = { seq?: number; sentOrder?: number; doneOrder?: number }
  const mk = (id: string, s: Stamp, o: Partial<TenancyCanaryExchange> = {}) =>
    ex(id, { ...s, ...o })
  const grant = { method: 'POST', path: '/api/items/item_a1/share', isShareOrGrantMutation: true }
  const scenarios: Record<string, { start: Stamp; cand: Stamp; end: Stamp }> = {
    seqInside: { start: { seq: 1 }, cand: { seq: 2 }, end: { seq: 3 } },
    seqBefore: { start: { seq: 2 }, cand: { seq: 1 }, end: { seq: 3 } },
    seqAfter: { start: { seq: 1 }, cand: { seq: 3 }, end: { seq: 2 } },
    candUnsequenced: { start: { seq: 1 }, cand: {}, end: { seq: 3 } },
    stampedInside: {
      start: { seq: 1, sentOrder: 1, doneOrder: 2 },
      cand: { seq: 2, sentOrder: 3, doneOrder: 4 },
      end: { seq: 3, sentOrder: 5, doneOrder: 6 },
    },
    stampedOverlap: {
      start: { seq: 1, sentOrder: 1, doneOrder: 4 },
      cand: { seq: 2, sentOrder: 2, doneOrder: 3 },
      end: { seq: 3, sentOrder: 5, doneOrder: 6 },
    },
    stampedBefore: {
      start: { seq: 2, sentOrder: 3, doneOrder: 4 },
      cand: { seq: 1, sentOrder: 1, doneOrder: 2 },
      end: { seq: 3, sentOrder: 5, doneOrder: 6 },
    },
    mixedCandUnstamped: {
      start: { seq: 1, sentOrder: 1, doneOrder: 2 },
      cand: { seq: 2 },
      end: { seq: 3, sentOrder: 5, doneOrder: 6 },
    },
  }
  const rows: Record<string, { veto: boolean; credit: boolean; mayLieIn: boolean | null }> = {}
  let creditWithoutVeto = 0
  const disagree: string[] = []
  for (const [name, s] of Object.entries(scenarios)) {
    const start = mk('start', s.start),
      cand = mk('cand', s.cand, grant),
      end = mk('end', s.end, { actorPersona: 'member_b', actorTenant: 'tenant-b' })
    const veto = isBetweenSeq(cand, start, end)
    const credit = creditsBetweenSeq(cand, start, end)
    const [fs, fc, fe] = factsOf([start, cand, end])
    const view = sealFactCustodyView([fs!, fc!, fe!])
    const lie = view ? view.mayLieIn(fc!, fs!, fe!, []) : null
    rows[name] = { veto, credit, mayLieIn: lie }
    if (credit && !veto) creditWithoutVeto++
    if (lie !== null && lie !== veto) disagree.push(name)
  }
  log('F6', `matrix ${JSON.stringify(rows)}`)
  log(
    'F6',
    `credit&&!veto=${creditWithoutVeto} (window-quiet unsound if >0); isBetweenSeq vs custody mayLieIn` +
      ` disagreements=[${disagree.join(',')}] (adapter stamps an unsequenced row seq=index after sorting it` +
      ` first, so the custody view places it before the window while isBetweenSeq keeps it unplaced)`,
  )
  assert.equal(
    creditWithoutVeto,
    0,
    'anything credited inside a window is also vetoed as possibly inside',
  )
  assert.equal(rows.seqInside!.veto, true, 'an intervening grant inside the window vetoes')
  assert.equal(rows.stampedOverlap!.veto, true, 'a straddling grant vetoes (fail closed)')
  assert.equal(rows.seqBefore!.veto, false, 'a sealed pre-window grant does not veto')
})

test('F9: oracle fact adapter reconstructs wire text from pre-parsed request objects', () => {
  const wire = '{"b":1,  "a":2}'
  const parsed = JSON.parse(wire) as unknown
  const dupWire = '{"id":"item_a1","id":"item_b1"}'
  const dupParsed = JSON.parse(dupWire) as unknown
  const xs = [
    ex('wireText', { seq: 1, method: 'POST', requestBody: wire }),
    ex('preParsed', { seq: 2, method: 'POST', requestBody: parsed }),
    ex('dupWire', { seq: 3, method: 'POST', requestBody: dupWire }),
    ex('dupPreParsed', { seq: 4, method: 'POST', requestBody: dupParsed }),
  ]
  const facts = factsOf(xs)
  const view = sealFactCustodyView(facts)
  assert.ok(view, 'custody view seals')
  const rows = facts.map((f, i) => {
    const p = view.requestPayload(f)
    const sealed = sealFactTranscript([f])
    const r = sealed?.ref(f.exchangeId)
    const op = sealed && r && !('kind' in r) ? sealed.decodedOperation(r) : null
    return {
      id: xs[i]!.exchangeId,
      factRequestBody: f.requestBody,
      payloadKind: p.kind,
      decode: op === null ? 'unsealed' : op.ok ? 'ok' : `${op.source}:${op.reason}`,
    }
  })
  log('F9', `rows ${JSON.stringify(rows)}`)
  const row = (id: string) => rows.find(r => r.id === id)!
  const reconstructed =
    row('preParsed').payloadKind === 'wire' && row('preParsed').factRequestBody !== wire
  const dupHidden = row('dupWire').decode !== row('dupPreParsed').decode
  const corpusPreParsed = loadCorpus().reduce(
    (n, c) => n + c.exchanges.filter(e => e.requestJson !== undefined).length,
    0,
  )
  log(
    'F9',
    `adapter re-serializes pre-parsed bodies as wire=${reconstructed} (Whole<A> sees adapter text, not wire);` +
      ` duplicate-key contradiction lost via pre-parse=${dupHidden}; corpus exchanges with pre-parsed` +
      ` requestJson=${corpusPreParsed}`,
  )
  assert.equal(row('wireText').factRequestBody, wire, 'raw wire text is kept byte-for-byte')
  assert.equal(row('wireText').payloadKind, 'wire')
  assert.deepEqual(
    JSON.parse(row('preParsed').factRequestBody ?? 'null'),
    parsed,
    'any reconstruction is at least value-faithful',
  )
})
