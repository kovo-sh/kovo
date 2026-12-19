/**
 * @kernel
 * `sameWriteBody` (object-binding-audience.ts): a direct write's outsider control sends the probe's body byte for byte
 * but the one mutation-canary span, refilled by a fresh token of the canary's lexical shape. Post-merge R3-05 P0s:
 *   - `kernel-r305-fix-p0-kernel-r3-80d3e243771b-p0-de6c160078`: the body was compared through its address-slot
 *     projection, which carries no boolean, `null` or empty-container leaf, so a control flipping or adding a flag bound;
 *   - `kernel-r305-fix-p0-kernel-r3-2ddee2ac2742-p0-36724f3348`: a numeral canary refilled negative or fractional bound;
 *   - `kernel-r305-fix-p0-kernel-r3-3e348b139fa3-p0-6adbda5c7d`: a whole-numeral canary refilled by a string spelling;
 *   - `kernel-r305-fix-p0-kernel-r3-586a3bd20b22-p0-499d62802b`: a wrong share value in the body (outsider or self).
 * The R3-05 corpus case `r305-c106-write-body-full-value-7757e1926bed-fp` is replayed pin by pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { resolveObjectBindingGraph } from '../src/server/kernel/support/object-binding-graph.ts'
import type {
  BindingExchange,
  ObjectBindingVerdict,
} from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4600'
const json = (v: unknown): string | null =>
  v === undefined || v === null ? null : JSON.stringify(v)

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
  /** The request body text verbatim (a numeral spelling `body` cannot carry through `JSON.stringify`). */
  readonly bodyText?: string
  readonly response?: unknown
}
type Arm = Omit<PinArm, 'who'> & { readonly who: Who | null }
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
  readonly effect: {
    readonly kind: 'write'
    readonly mutationCanary: string
    readonly ownerAfter: string
  }
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface GraphCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

const bodyOf = (a: Arm): string | null => a.bodyText ?? json(a.body)
const headersOf = (a: Arm): Record<string, string> => ({
  ...(a.who === null ? {} : { authorization: `Bearer ${a.who.principal}-credential` }),
  ...(bodyOf(a) === null ? {} : { 'content-type': 'application/json' }),
})

function verdictOf(pin: GraphPin, arms: readonly Arm[], canary: string): ObjectBindingVerdict {
  const view = sealLiveEvidenceView(
    arms.map((a, i) => {
      const headers = headersOf(a)
      const text = json(a.response)
      return {
        exchangeId: a.id,
        epoch: { id: 'epoch-json-type' },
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
          responseHeaders: [['content-type', 'application/json'] as const],
        },
      }
    }),
  )
  const refOf = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: refOf(a.id),
    principal: a.who?.principal ?? null,
    credentialFingerprint: a.who?.principal ?? null,
    tenant: hostTenantHandle(a.who?.tenant),
    roleTier:
      a.who === null
        ? ({ kind: 'absent' } as const)
        : ({ kind: 'host_attested', tier: a.who.tier } as const),
    origin: ORIGIN,
    generation: 'current' as const,
    responseHeaderValues: null,
    request: {
      method: a.method,
      target: a.target,
      headers: foldRequestHeaders(headersOf(a)),
      attestedAuthHeaders: a.who === null ? [] : ['authorization'],
      body: bodyOf(a),
    },
  }))
  const owner = arms.find(a => a.id === pin.origin.mint)?.who
  assert.ok(owner, `${pin.id}: owner of ${pin.origin.mint}`)
  return resolveObjectBindingGraph({
    view,
    ledger,
    probe: refOf(pin.probe),
    owner: owner.principal,
    origin: {
      kind: 'wire_created',
      mintRef: refOf(pin.origin.mint),
      slot: { plane: 'body_json', slotPath: 'id' },
      mintedId: objectBindingKey(victimPrivateObjectHandle(pin.origin.mintedId)),
    },
    canary,
    anchors: pin.anchors,
    effect: {
      kind: 'write',
      mutationCanary: pin.effect.mutationCanary,
      ownerAfter: refOf(pin.effect.ownerAfter),
    },
    isShareFlag: () => false,
  })
}

const CASE_ID = 'r305-c106-write-body-full-value-7757e1926bed-fp'
const corpus = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as GraphCorpusCase

test(`R3-05 corpus ${CASE_ID}: a rejecting FP case over the write-control body`, () => {
  assert.equal(corpus.id, CASE_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  for (const f of [
    'src/server/kernel/support/object-binding-audience.ts',
    'src/server/kernel/support/object-binding-scope.ts',
  ])
    assert.ok(corpus.covers.files.includes(f), `covers ${f}`)
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'fp'))
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'tp'))
})

const personas = new Map(corpus.objectGraphPersonas.map(p => [p.principal, p]))
for (const pin of corpus.objectGraphPins) {
  test(`R3-05 corpus ${CASE_ID} / ${pin.id} (${pin.side})`, () => {
    const arms = pin.arms.map(a => {
      const who = a.who === null ? null : personas.get(a.who)
      assert.ok(who !== undefined, `${pin.id}: persona ${a.who}`)
      return { ...a, who }
    })
    const v = verdictOf(pin, arms, corpus.objectGraphCanary)
    if (pin.expected.kind === 'bound') {
      assert.equal(
        v.kind,
        'bound',
        `${pin.id}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`,
      )
      if (v.kind === 'bound') assert.equal(v.effect.kind, pin.expected.effect, pin.id)
    } else {
      assert.equal(v.kind, 'rejected', pin.id)
      if (v.kind === 'rejected') assert.equal(v.code, pin.expected.code, `${pin.id}: ${v.detail}`)
    }
    assert.equal(pin.side === 'tp', v.kind === 'bound', `${pin.id}: side`)
  })
}
