/**
 * @kernel
 * QA P1 c60-55430f6672: `aliveAfter` (object-binding-credential-plane.ts) is the live-session leg of every object-binding
 * outsider control. It accepted ANY later 2xx on the denied principal's credential, so an expired-session 403 followed
 * only by a 200 on a public route (`GET /health`, also served 200 credential-free) passed as an authorization denial.
 * A liveness 2xx on a request line a credential-free exchange was also served 2xx on never shows the session is live.
 *   - clean twin (rejecting): 403 control + public `/health` 200 only -> `negative_control_missing_or_csrf` (0 FP);
 *   - vulnerable twin (binding): 403 control + `/api/me` 200, refused 401 credential-free -> `read_reveals`.
 * Corpus pin: `tests/parity/corpus/r305-qa-c60-55430f6672-alive-after-fp.json` (`objectGraphPins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'

const ORIGIN = 'http://127.0.0.1:4700'
const CORPUS_ID = 'r305-qa-c60-55430f6672-alive-after-fp'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
}
interface PinArm extends Omit<Arm, 'who'> {
  readonly who: string | null
}
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: {
    readonly kind: 'wire_created'
    readonly mint: string
    readonly mintedId: string
  }
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CORPUS_ID}.json`, import.meta.url), 'utf8'),
) as CorpusCase

const json = (v: unknown): string | null =>
  v === undefined || v === null ? null : typeof v === 'string' ? v : JSON.stringify(v)
const headersOf = (a: Arm): Record<string, string> => ({
  ...(a.headers ?? {}),
  ...(a.who === null ? {} : { authorization: `Bearer ${a.who.principal}-token` }),
  ...(a.body === undefined ? {} : { 'content-type': 'application/json' }),
})

const who = new Map(corpus.objectGraphPersonas.map(p => [p.principal, p]))
const armsOf = (pin: GraphPin): Arm[] =>
  pin.arms.map(a => {
    const w = a.who === null ? null : who.get(a.who)
    assert.ok(w !== undefined, `${pin.id}: persona ${a.who}`)
    return { ...a, who: w }
  })

const pin = (id: string): GraphPin => corpus.objectGraphPins.find(p => p.id === id)!
const PUBLIC = pin('expired-403-then-public-health-200-only')
const GATED = pin('live-403-then-auth-gated-me-200')
const REJECTED = PUBLIC.expected
const BOUND = GATED.expected

test('corpus r305-qa-c60-55430f6672: a rejecting FP case with a binding clean twin', () => {
  assert.equal(corpus.id, CORPUS_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  for (const f of ['object-binding-credential-plane.ts', 'object-binding-controls.ts'])
    assert.ok(corpus.covers.files.includes(`src/server/kernel/support/${f}`), f)
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'fp'))
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'tp'))
})
