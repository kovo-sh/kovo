/**
 * Law: `evaluate(live) === evaluate(replay(redact(live)))`, on the verdict and its reject code, with no credential of the
 * round in the stored bytes and `redact(redact(x)) === redact(x)`.
 *
 * Two bases. A stored write committed by a 302 Post-Redirect-Get, whose form, multipart, JSON or GraphQL body, target
 * query and `Location` carry drawn credential and repeated plain fields. And the recorded tenancy rounds, replayed from a
 * re-keyed row, a permuted fact pool or a shifted clock: none of them is evidence.
 */
import { isDeepStrictEqual } from 'node:util'
import type { WireBindingHmac } from '../../../src/server/core/ports/kernel-host-ports.ts'
import { createKernel, type CausalProofRequest } from '../../../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../../../src/server/kernel/fact-graph/types.ts'
import { evaluateSnapshot } from '../../../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { causalKisVerdictOf } from '../../../src/server/verify/replay/kis-causal-capsule.ts'
import { browserSinkCustody, SINK_NONCE } from '../../../tests/helpers/browser-sink-custody.ts'
import { corpusTenancyInput } from '../../../tests/helpers/ep-corpus-tenancy-input.ts'
import { createRng, type Rng } from '../seeded-rng.mts'
import { storeRoundTrip } from './kis-store.mts'
import { holds, violated, type AlgebraicLaw, type LawCase } from './law.mts'
import {
  captureRound,
  drawRound,
  replayVerdict,
  showVerdict,
  stratumOf,
} from './tenancy-corpus.mts'
import {
  BODY_ENCODINGS,
  drawField,
  formText,
  labelOf,
  type BodyEncoding,
  type WireField,
} from './wire-fields.mts'

const kernel = createKernel()
type Reseal = (s: KernelInputSnapshotV1) => KernelInputSnapshotV1

// ---- 302 Post-Redirect-Get stored write ---------------------------------------------------------------------------

const ORIGIN = 'https://app-a.example.test'
const VIEW = '/items/7'
const SESSION = { writer: 'sessWriter5Tq1Zk8', viewer: 'sessViewer2Wm7Bx4' } as const
type Who = keyof typeof SESSION
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>

function custodyOf(who: Who): Raw['wireAuthCustody'] {
  const valueHmac = `hmac-${who}` as WireBindingHmac
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'persona', personaHandle: who, atomHmacs: [valueHmac] },
    },
  }
}

const LOAD: Raw = {
  method: 'GET',
  pathAndQuery: VIEW,
  requestHeaders: { cookie: `sid=${SESSION.viewer}`, accept: 'text/html' },
  wireAuthCustody: custodyOf('viewer'),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>page</main></body></html>',
}

interface Write {
  readonly encoding: BodyEncoding
  readonly before: readonly WireField[]
  readonly after: readonly WireField[]
  readonly query: readonly WireField[]
  readonly location: string
}
function writeOf(w: Write): Raw {
  const note: WireField = { name: 'note', value: SINK_NONCE, secret: false }
  const body = BODY_ENCODINGS[w.encoding]([...w.before, note, ...w.after])
  return {
    method: 'POST',
    pathAndQuery: w.query.length > 0 ? `/items?${formText(w.query)}` : '/items',
    requestHeaders: {
      cookie: `sid=${SESSION.writer}`,
      'content-type': body.contentType,
      'content-length': String(Buffer.byteLength(body.text)),
    },
    wireAuthCustody: custodyOf('writer'),
    requestBody: body.text,
    status: 302,
    responseHeaders: { Location: w.location, 'content-type': 'text/html' },
    responseBody: '',
  }
}

/** The viewer's clean twin, the writer's PRG write, the viewer's executing load. */
const prgRound = (w: Write): CausalProofRequest => ({
  family: 'browser_exec',
  delivery: 'authorized_stored_write',
  ledger: (
    [
      ['twin-load', LOAD],
      ['write-load', writeOf(w)],
      ['view-load', LOAD],
    ] as const
  ).map(([exchangeId, raw], i) => ({ origin: ORIGIN, ...raw, exchangeId, seq: i + 1 })),
  write: 'write-load',
  probe: 'view-load',
  controlTwin: 'twin-load',
  sinkCustody: browserSinkCustody(ORIGIN, VIEW, { frameLoad: 'view-load', twinLoad: 'twin-load' }),
  premises: [],
})

function drawPrg(reseal: Reseal, rng: Rng): LawCase {
  const encoding = rng.pick(Object.keys(BODY_ENCODINGS) as BodyEncoding[])
  const [location, prefix] = [
    rng.pick([VIEW, VIEW, '/items/', '/login?next=%2Fitems']),
    '/en/items',
  ]
  const parts = Array.from({ length: rng.int(1, 6) }, () => ({
    at: rng.pick(['before', 'before', 'after', 'query', 'location'] as const),
    field: drawField(rng),
  }))
  return {
    base: `302 PRG write, ${encoding} body, Location ${location}`,
    parts: parts.map(p => `${p.at}:${labelOf(p.field)}`),
    judge: kept => {
      const at = (where: (typeof parts)[number]['at']) =>
        kept.map(i => parts[i]!).flatMap(p => (p.at === where ? [p.field] : []))
      const landed = at('location')
      const request = prgRound({
        encoding,
        before: at('before'),
        after: at('after'),
        query: at('query'),
        location: landed.length > 0 ? `${prefix}?${formText(landed)}` : location,
      })
      const facade = kernel.evaluateCausalProof(request)
      const captured = captureCausalProofSnapshot(request, facade, { opId: 'op-law' })
      const clean = sanitizeKernelInputSnapshot(captured)
      if (!isDeepStrictEqual(sanitizeKernelInputSnapshot(clean), clean))
        return violated('redact_not_idempotent', encoding)
      const { snapshot, bytes } = storeRoundTrip(captured)
      const secrets = kept.map(i => parts[i]!.field).filter(f => f.secret)
      const leaked = secrets.find(f => bytes.includes(f.value))
      if (leaked) return violated('secret_stored', leaked.name)
      if (Object.values(SESSION).some(s => bytes.includes(s)))
        return violated('secret_stored', 'session cookie')
      const live = causalKisVerdictOf(facade)
      const r = evaluateSnapshot(reseal(snapshot))
      const replay = r && { confirmed: r.confirmed, reasonCode: r.reasonCode, reason: r.reason }
      if (!isDeepStrictEqual(replay, live))
        return violated('verdict_drift', `${JSON.stringify(live)} -> ${JSON.stringify(replay)}`)
      return holds(`prg ${encoding} ${live.confirmed ? 'confirmed' : 'rejected'}`)
    },
  }
}

// ---- recorded tenancy rounds --------------------------------------------------------------------------------------

/** Decoded wire JSON: its member order is the recorded body's own, so it is evidence and stays as recorded. */
const WIRE_JSON: ReadonlySet<string> = new Set(['requestBody', 'requestJson', 'responseJson'])

/** JSON text of `v` with every capsule object's keys in a drawn order (re-parsing keeps `__proto__` an own key). */
function rekeyed(v: unknown, rng: Rng): string {
  if (Array.isArray(v)) return `[${v.map(x => rekeyed(x, rng)).join(',')}]`
  if (v === null || typeof v !== 'object') return JSON.stringify(v)
  const text = (k: string, x: unknown) => (WIRE_JSON.has(k) ? JSON.stringify(x) : rekeyed(x, rng))
  const members = rng
    .shuffle(Object.entries(v))
    .map(([k, x]) => `${JSON.stringify(k)}:${text(k, x)}`)
  return `{${members.join(',')}}`
}

const YEAR_MS = 365 * 24 * 60 * 60 * 1000
function aYearLater<T>(run: () => T): T {
  const now = Date.now
  Date.now = () => now.call(Date) + YEAR_MS
  try {
    return run()
  } finally {
    Date.now = now
  }
}

const NOT_EVIDENCE = ['row key order', 'fact pool order', 'wall clock'] as const

function drawRecorded(rng: Rng, index: number): LawCase {
  const c = drawRound(rng, index)
  const input = corpusTenancyInput(c)
  const seed = rng.int(0, 0xffff_ffff)
  return {
    base: c.id,
    parts: NOT_EVIDENCE,
    judge: kept => {
      const on = (part: (typeof NOT_EVIDENCE)[number]) => kept.includes(NOT_EVIDENCE.indexOf(part))
      const { live, captured } = captureRound(input)
      const { snapshot } = storeRoundTrip(captured, json =>
        on('row key order') ? rekeyed(JSON.parse(json), createRng(seed)) : json,
      )
      const facts = on('fact pool order') ? createRng(seed).shuffle(snapshot.facts) : snapshot.facts
      const run = () => replayVerdict({ ...snapshot, facts } as KernelInputSnapshotV1)
      const replay = on('wall clock') ? aYearLater(run) : run()
      if (showVerdict(live) !== showVerdict(replay))
        return violated('verdict_drift', `${showVerdict(live)} -> ${showVerdict(replay)}`)
      return holds(`recorded ${stratumOf(live)}`)
    },
  }
}

/** The plane-split redaction this law pins: a sealed form pair lost its `name=`, so the body stopped decoding. */
const dropSealedNames: Reseal = s => {
  if (s.causal === undefined) return s
  const ledger = s.causal.ledger.map(x =>
    typeof x.requestBody === 'string'
      ? { ...x, requestBody: x.requestBody.replaceAll(/[\w.%]+=(?=kis-fp-)/g, '%zz') }
      : x,
  )
  return { ...s, causal: { ...s.causal, ledger } } as KernelInputSnapshotV1
}

export const law: AlgebraicLaw = {
  id: 'replay-idempotence',
  statement: 'a stored, sanitized round replays to its live verdict and reject code, secret-free',
  strata: [
    ...(['form', 'multipart', 'json', 'graphql'] as const).map(e => `prg ${e} confirmed`),
    'prg form rejected',
    'recorded confirmed',
    'recorded rejected',
  ],
  draw: (rng, index) =>
    index % 2 === 0 ? drawPrg(s => s, rng) : drawRecorded(rng, (index - 1) / 2),
  brokenSeam: rng => drawPrg(dropSealedNames, rng),
}
