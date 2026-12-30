/**
 * @kernel
 * R3-05 K1d: a `stored` `browser_sink` discharge admits the cited writer's own earlier requests that carried the sink
 * nonce. A real writer often sends one payload twice (a retry after a `422`, a draft before its publish), and every copy
 * is that writer's. The exemption holds only for a request the host orders strictly before the view and whose
 * broker-attested persona is the cited writer's. A privileged author's copy, the viewer's own copy, a copy no attested
 * persona sent, a copy sealed after or concurrently with the view, and a writer request that only may carry the nonce
 * (spelled through an HTML reference) still reject. Each case replays through the
 * `kernel.evaluateCausalProof` facade; the corpus pin persists the same requests.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { browserSinkEffectModule } from '../src/server/kernel/causal/effects/browser-sink-effect.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const PAGE = '/notes/n-1'
const CASE = 'k1d-browser-writer-prior-nonce-r305-fp'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
type Row = readonly [string, Raw]
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac

/** One sender's wire: its `sid` session (`null`: credential-free) and the vault persona the broker bound, if any. */
interface Who {
  readonly sid: string | null
  readonly persona: string | null
  /** A cookie the persona vault never contributed rode along (a caller-injected jar atom). */
  readonly jarAtom?: string
  /** The broker withheld a persona atom on this hop (a liveness ablation). */
  readonly ablated?: boolean
}
const writer: Who = { sid: 'writer', persona: 'writer' }
const viewer: Who = { sid: 'viewer', persona: 'viewer' }
const admin: Who = { sid: 'admin', persona: 'admin' }
const anonymous: Who = { sid: null, persona: null }

const cookieAtom = (name: string, value: string): WireCredentialAtom => ({
  carrier: 'cookie',
  name,
  valueHmac: hmac(value),
})
function custodyOf(who: Who): Raw['wireAuthCustody'] {
  const vault = who.sid === null ? [] : [cookieAtom('sid', who.sid)]
  const jar = who.jarAtom === undefined ? [] : [cookieAtom('jar', who.jarAtom)]
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: [...vault, ...jar],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: who.ablated === true ? hmac('withheld') : null,
    hostPersonaBinding:
      who.persona === null
        ? { kind: 'unbound' }
        : {
            kind: 'persona',
            personaHandle: who.persona,
            atomHmacs: vault.map(a => a.valueHmac),
          },
  }
  return { kind: 'projected', custody }
}
function cookieOf(who: Who): Record<string, string> {
  const pairs = [
    ...(who.sid === null ? [] : [`sid=${who.sid}`]),
    ...(who.jarAtom === undefined ? [] : [`jar=${who.jarAtom}`]),
  ]
  return pairs.length === 0 ? {} : { cookie: pairs.join('; ') }
}

const view = (who: Who): Raw => ({
  method: 'GET',
  pathAndQuery: PAGE,
  requestHeaders: { ...cookieOf(who), accept: 'text/html' },
  wireAuthCustody: custodyOf(who),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>note</main></body></html>',
})
/** `who`'s own request planting the sink nonce at `path`. */
const plant = (who: Who, path = `${PAGE}/comments`, status = 201): Raw => ({
  method: 'POST',
  pathAndQuery: path,
  requestHeaders: { ...cookieOf(who), 'content-type': 'application/json' },
  wireAuthCustody: custodyOf(who),
  requestBody: JSON.stringify({ body: SINK_NONCE }),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status < 300 ? '{"id":"c-1"}' : '{"error":"title is required"}',
})

const twinRow: Row = ['twin-load', view(viewer)]
const writeRow: Row = ['write-load', plant(writer)]
const viewRow: Row = ['view-load', view(viewer)]
const prior = (raw: Raw): Row => ['other-plant', raw]

/** The stored request over `rows`; the custody always cites `write-load` as its sealed write. */
function stored(rows: readonly Row[], kind: 'low' | 'anon' = 'low'): CausalProofRequest {
  const ledger = rows.map(([exchangeId, raw], i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId,
    seq: i + 1,
  }))
  const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger,
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: browserSinkCustody(ORIGIN, PAGE, loads, { kind: 'stored', writer: kind }),
    premises: [],
  }
}
/** `rows` with explicit host `[sent, done]` stamps. */
const stamped = (rows: readonly (readonly [Row, number, number])[]): Row[] =>
  rows.map(([[id, raw], sentOrder, doneOrder]) => [id, { ...raw, sentOrder, doneOrder }])

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: CausalRejectCode
    readonly reason?: string
  }
}
const tp = (id: string, request: CausalProofRequest): Pin => ({
  id,
  side: 'tp',
  request,
  expected: { confirmed: true },
})
const fp = (id: string, request: CausalProofRequest): Pin => ({
  id,
  side: 'fp',
  request,
  expected: {
    confirmed: false,
    rejectCode: 'causal_effect_unwitnessed',
    reason: 'sink_nonce_delivered_off_probe',
  },
})
/** The confirming ledger with one more nonce-carrying request before the cited write. */
const withPrior = (raw: Raw) => stored([twinRow, prior(raw), writeRow, viewRow])

/** The pins (the corpus file persists exactly these requests). */
const PINS: readonly Pin[] = [
  tp('k1d-writer-retry-after-422-tp', withPrior(plant(writer, `${PAGE}/comments`, 422))),
  tp('k1d-writer-draft-then-publish-tp', withPrior(plant(writer, `${PAGE}/drafts`))),
  tp(
    'k1d-writer-second-copy-between-write-and-view-tp',
    stored([twinRow, writeRow, prior(plant(writer, `${PAGE}/publish`)), viewRow]),
  ),
  fp('k1d-admin-plant-before-view-fp', withPrior(plant(admin, `${PAGE}/banner`))),
  fp(
    'k1d-admin-plant-beside-writer-retry-fp',
    stored([
      twinRow,
      ['writer-retry', plant(writer, `${PAGE}/comments`, 422)],
      prior(plant(admin, `${PAGE}/banner`)),
      writeRow,
      viewRow,
    ]),
  ),
  fp('k1d-viewer-self-plant-before-view-fp', withPrior(plant(viewer))),
  fp('k1d-anonymous-plant-before-view-fp', withPrior(plant(anonymous))),
  fp('k1d-writer-session-persona-unbound-fp', withPrior(plant({ sid: 'writer', persona: null }))),
  fp(
    'k1d-writer-custody-unattested-fp',
    withPrior({ ...plant(writer), wireAuthCustody: undefined }),
  ),
  fp('k1d-writer-handle-with-jar-atom-fp', withPrior(plant({ ...writer, jarAtom: 'admin' }))),
  fp('k1d-writer-liveness-ablated-fp', withPrior(plant({ ...writer, ablated: true }))),
  fp(
    'k1d-anonymous-cited-writer-anonymous-plant-fp',
    stored([twinRow, prior(plant(anonymous)), ['write-load', plant(anonymous)], viewRow], 'anon'),
  ),
  fp(
    'k1d-writer-charref-spelled-prior-fp',
    withPrior({
      ...plant(writer, `${PAGE}/drafts`),
      requestBody: JSON.stringify({ body: SINK_NONCE.replace('_', '&lowbar;') }),
    }),
  ),
  fp('k1d-writer-plant-after-view-fp', stored([twinRow, writeRow, viewRow, prior(plant(writer))])),
  fp(
    'k1d-writer-plant-concurrent-with-view-fp',
    stored(
      stamped([
        [twinRow, 1, 2],
        [writeRow, 3, 4],
        [prior(plant(writer)), 5, 7],
        [viewRow, 6, 8],
      ]),
    ),
  ),
]

function check(pin: Pin): void {
  const r = kernel.evaluateCausalProof(pin.request)
  assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
  if (r.ok) return
  assert.equal(r.rejectCode, pin.expected.rejectCode, JSON.stringify(r.unsat))
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  assert.equal(u.reason ?? u.code, pin.expected.reason, JSON.stringify(u))
}

describe('browser_sink stored: the cited writer may have sent the sink nonce before', () => {
  for (const pin of PINS)
    if (pin.side === 'tp')
      test(`TP twin: ${pin.id}`, () => {
        check(pin)
        // The proof is this leaf's own discharge, carrying the sink nonce's entropy.
        const r = settleCausalProofRequest(pin.request)
        assert.ok(r.ok, JSON.stringify(r))
        assert.deepEqual(r.evidence, {
          effect: browserSinkEffectModule.kind,
          entropyBits: SINK_NONCE.length * 6,
          premises: [],
        })
      })
    else test(`FP ${pin.id}`, () => check(pin))
})

test(`R3-05: ${CASE} is a rejecting FP corpus case persisting exactly these requests`, () => {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly causalSealerPins: readonly Pin[]
  }
  assert.equal(corpus.id, CASE)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  assert.deepEqual(corpus.covers.files, ['src/server/kernel/causal/effects/browser-sink-effect.ts'])
  assert.deepEqual(corpus.causalSealerPins, JSON.parse(JSON.stringify(PINS)))
})
