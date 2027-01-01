/**
 * CC1132-C1 (`exported_artifact_read` source invariance): an HTML owner page whose anti-forgery token rotates on every
 * render is still the same source record. Only a host-attested scrub digest that is the whole value of the same
 * canonical anti-forgery field at the same position may differ; any other byte difference (a new share token included)
 * is a mutated source. The kernel-direct pins live in
 * `tests/parity/corpus/r305-cc1132-c1-exported-artifact-{csrf-mask-fp,csrf-mask-tp,share-token-rotation-fp}.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { brokerCsrfSecretLabel } from '../src/server/boundary/transport/broker-csrf-attestation.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
interface Pin {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
interface Corpus {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly sourceInvariancePins: readonly Pin[]
}
const corpus = (id: string): Corpus =>
  JSON.parse(
    readFileSync(
      new URL(`./parity/corpus/r305-cc1132-c1-exported-artifact-${id}.json`, import.meta.url),
      'utf8',
    ),
  ) as Corpus
const TP = corpus('csrf-mask-tp')
const FP = corpus('csrf-mask-fp')
const SHARE_TOKEN_FP = corpus('share-token-rotation-fp')
const MUTATED = 'source_record_mutated_by_export'
const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'

const reason = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
const scrub = (token: string, name = 'csrf_token'): string =>
  `[redacted:${brokerCsrfSecretLabel('owner', name, token)}]`
const [T1, T2, T3] = [scrub('token-1'), scrub('token-2'), scrub('token-3')]

/** The confirming round with the two owner reads' bodies (and content type) replaced. */
function verdict(before: string, after: string, type = 'text/html; charset=utf-8'): string {
  const base = TP.sourceInvariancePins[0]!.request
  const patch = { responseHeaders: { 'content-type': type } }
  const ledger = base.ledger.map(r => {
    if (r.exchangeId === 'before') return { ...r, ...patch, responseBody: before }
    return r.exchangeId === 'after' ? { ...r, ...patch, responseBody: after } : r
  })
  return reason(settleCausalProofRequest({ ...base, ledger }))
}
const page = (fields: string): string =>
  `<html><body><form method="post">${fields}<textarea name="notes">${CANARY}</textarea></form></body></html>`
const field = (value: string, name = 'csrf_token'): string =>
  `<input type="hidden" name="${name}" value="${value}">`

describe('CC1132-C1 corpus pins (@kernel)', () => {
  for (const [side, c, name] of [
    ['tp', TP, 'rotated token'],
    ['fp', FP, 'changed page'],
    ['fp', SHARE_TOKEN_FP, 'rotated share token'],
  ] as const) {
    it(`the ${side} corpus case (${name}) pins its own side`, () => {
      assert.equal(c.side, side)
      assert.equal(c.expected.confirmed, side === 'tp')
      assert.ok(c.sourceInvariancePins.length > 0)
    })
    for (const pin of c.sourceInvariancePins)
      it(`${side} pin ${pin.id}`, () => {
        assert.equal(pin.side, side)
        assert.equal(pin.expected.confirmed, side === 'tp')
        const r = settleCausalProofRequest(pin.request)
        assert.equal(r.ok && r.confirmed, pin.expected.confirmed, reason(r))
        assert.equal(reason(r), pin.expected.reason)
      })
  }
})

describe('CC1132-C1: a token rotated in place keeps the source invariant', () => {
  it('one hidden field, an unquoted value, a meta tag and two fields that rotate together', () => {
    assert.equal(verdict(page(field(T1)), page(field(T2))), 'confirmed')
    const bare = (v: string) => page(`<input name=csrf_token value=${v}>`)
    assert.equal(verdict(bare(T1), bare(T2)), 'confirmed')
    const meta = (v: string) => `<meta name="csrf-token" content="${v}">${page(field(v))}`
    assert.equal(verdict(meta(T1), meta(T2)), 'confirmed')
  })
  it('a page that never changed still confirms', () => {
    assert.equal(verdict(page(field(T1)), page(field(T1))), 'confirmed')
  })
})

describe('CC1132-C1: every other difference is a mutated source', () => {
  const state = (v: string) => field(v, 'published')
  const cases: readonly (readonly [string, string, string, string?])[] = [
    ['a state field flips beside the rotation', field(T1) + state('0'), field(T2) + state('1')],
    ['a state field flips alone', field(T1) + state('0'), field(T1) + state('1')],
    ['an unattested hidden value changes', field('a'.repeat(64)), field('b'.repeat(64))],
    ['a masked value carries no digest', field('[redacted:csrf:a]'), field('[redacted:csrf:b]')],
    [
      'an upper-case digest is no placeholder',
      field(T1),
      field(T2.replace(/[a-f]/g, h => h.toUpperCase())),
    ],
    ['the token moves to another field name', field(T1, 'aaa'), field(T2, 'bbb')],
    ['the token moves to another position', field(T1) + state('0'), state('0') + field(T2)],
    ['two fields swap their tokens', field(T1) + field(T2, 'b'), field(T2) + field(T1, 'b')],
    ['a token moves into a second field', field(T1) + field(T2, 'b'), field(T3) + field(T1, 'b')],
    [
      'the placeholder label names another carrier',
      field(T1),
      field(scrub('token-2', 'xsrf_token')),
    ],
    ['a field appears', field(T1), field(T2) + field(T3, 'b')],
    [
      'a share token the host scrubbed by its generic name',
      field(scrub('token-1', 'share_token'), 'share_token'),
      field(scrub('token-2', 'share_token'), 'share_token'),
    ],
    [
      'a share token in a meta tag',
      `<meta name="share-token" content="${scrub('token-1', 'share-token')}">`,
      `<meta name="share-token" content="${scrub('token-2', 'share-token')}">`,
    ],
    ['the field has no name', `<input value="${T1}">`, `<input value="${T2}">`],
    ['the digest is page text', `<p>${T1}</p>`, `<p>${T2}</p>`],
    ['the digest is part of a value', field(`x${T1}`), field(`x${T2}`)],
    [
      'the digest is another attribute',
      `<input name="a" id="${T1}">`,
      `<input name="a" id="${T2}">`,
    ],
    ['the field is inside a comment', `<!--${field(T1)}-->`, `<!--${field(T2)}-->`],
    [
      'the field is inside a script',
      `<script>${field(T1)}</script>`,
      `<script>${field(T2)}</script>`,
    ],
    ['the page is no HTML', field(T1), field(T2), 'text/plain'],
  ]
  for (const [name, before, after, type] of cases)
    it(name, () => assert.equal(verdict(page(before), page(after), type), MUTATED))

  it('markup cut inside a tag', () => {
    const cut = (v: string) => `${page(field(v))}<input name="x`
    assert.equal(verdict(cut(T1), cut(T2)), MUTATED)
  })
})
