/**
 * @kernel P0 kernel-r305-t2na-w0-eval-ker-dc3fb07c5840-p0-7add26833d: every veto reads a recorded `Location` with at least
 * the spellings the credit reads. A lenient formula parser closes the unterminated form itself, so its malformed twin
 * redirects to the product too; a product grouped with a non-ASCII separator was credited (UTF-8 decode) but missed on that
 * twin (one Latin-1 unit per escape). Family BU (`clean-twin-mutators-r305-bu-malformed-twin-location.mts`) replays the class.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BU_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bu-malformed-twin-location.mts'
import type { evaluateAlgebraicEvalEffect } from '../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import {
  planeRound,
  respond,
  shown,
  type PlaneReply,
  type PlaneRound,
} from './helpers/algebraic-eval-plane-kit.ts'
import { reasonOf, settleBuilt } from './helpers/algebraic-eval-round-kit.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type EffectReason = Extract<
  ReturnType<typeof evaluateAlgebraicEvalEffect>,
  { ok: false }
>['unsat']['reason']
const EVALUATED: EffectReason = 'malformed_twin_evaluated'

const SEPARATORS = { nbsp: '\u00A0', 'narrow nbsp': '\u202F' } as const
const grouped = (digits: string, separator: string): string =>
  digits.replace(/\B(?=(\d{3})+$)/g, separator)
const latin1 = (v: string): string => Buffer.from(v, 'utf8').toString('latin1')

/** A round whose challenges redirect to the grouped product and whose malformed twins answer `reply(grouped product)`. */
function groupedRound(separator: string, reply: (v: string) => PlaneReply): PlaneRound {
  const b = planeRound('location_302')
  b.arms.forEach((a, k) => {
    const value = grouped(b.answers[k]!, separator)
    respond(a.hit, shown('location_302', value))
    respond(a.malformed, reply(value))
  })
  return b
}

for (const [name, separator] of Object.entries(SEPARATORS))
  describe(`algebraic_eval: a product grouped with ${name} in a Location`, () => {
    test('FP pin: a malformed twin showing it off the allowlist rejects in every spelling', () => {
      const e = encodeURIComponent
      for (const reply of [
        (v: string) => ({ status: 308, location: `/calc?r=${e(v)}` }),
        (v: string) => ({ status: 301, location: `/calc?r=${e(v)}` }),
        (v: string) => ({ status: 302, location: `/calc?r=${e(v)}&x=%zz` }),
        (v: string) => ({ status: 302, location: `/calc?x=%E2%80&r=${e(v)}&y=%FF` }),
        (v: string) => ({ status: 302, location: `/login?next=${e(`/calc?r=${e(v)}`)}` }),
        (v: string) => ({ status: 308, location: `/calc?r=${latin1(v)}` }),
        (v: string) => ({ status: 308, location: `/calc?r=${v}` }),
      ])
        assert.equal(reasonOf(settleBuilt(groupedRound(separator, reply))), EVALUATED)
    })
    test('FP pin: a malformed twin showing it in an encoded body rejects; one without the product confirms', () => {
      const code = separator.charCodeAt(0)
      const spell = (v: string, as: string): string => v.replaceAll(separator, as)
      for (const status of [200, 400])
        for (const encode of [
          (v: string) => `<a href="/calc?r=${encodeURIComponent(v)}">Continue</a>`,
          (v: string) => `{"result":"${spell(v, `\\u${code.toString(16).padStart(4, '0')}`)}"}`,
          (v: string) => `<p>${spell(v, `&#${code};`)}</p>`,
          (v: string) => `<p>${spell(v, `&#x${code.toString(16)};`)}</p>`,
          ...(name === 'nbsp' ? [(v: string) => `<p>${spell(v, '&nbsp;')}</p>`] : []),
        ]) {
          const settle = (of: (v: string) => string): string =>
            reasonOf(settleBuilt(groupedRound(separator, v => ({ status, body: of(v) }))))
          assert.equal(settle(encode), EVALUATED)
          assert.equal(
            settle(() => encode(grouped('98765432109876', separator))),
            'confirmed',
          )
        }
    })
    test('FP pin: a baseline or separator twin showing it beside a stray escape rejects', () => {
      const off = (b: PlaneRound): PlaneReply => {
        const v = encodeURIComponent(grouped(b.answers[0]!, separator))
        return { ...shown('body_404', 'x'), location: `/calc?r=${v}&x=%zz` }
      }
      const c = planeRound('body_404')
      respond(c.control, off(c))
      assert.equal(reasonOf(settleBuilt(c)), 'answer_in_baseline')
      const s = planeRound('body_404')
      respond(s.arms[0]!.separator, off(s))
      assert.equal(reasonOf(settleBuilt(s)), 'separator_twin_evaluated')
    })
    test('TP twin: a malformed twin redirecting to anything but the product confirms', () => {
      const other = encodeURIComponent(grouped('98765432109876', separator))
      for (const location of ['/oops', `/calc?r=${other}`, `/calc?r=${other}&x=%zz`, '/caf%C3%A9'])
        assert.equal(
          reasonOf(settleBuilt(groupedRound(separator, () => ({ status: 308, location })))),
          'confirmed',
        )
    })
  })

describe('Family BU', () => {
  const corpus = loadAllCorpusSeeds()
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_bu_malformed_twin_location',
  )
  test('FP pin: every variant applies to every confirming Location round and rejects', () => {
    assert.equal(family.length, R305_BU_VARIANTS.malformedTwinRedirectsProduct.length)
    assert.ok(corpus.evalRound.length >= 2)
    for (const { fixture, subject } of corpus.evalRound) {
      assert.equal(evaluateFuzzSubject(subject).confirmed, true, fixture)
      for (const m of family) {
        const r = m.mutate(subject)
        assert.ok(r.applied, `${fixture} ${m.variant}`)
        assert.deepEqual(evaluateFuzzSubject(r.mutated), {
          confirmed: false,
          rejectedBy: EVALUATED,
        })
      }
    }
  })
  test('the scoped lane replays the family at 0 FP', () => {
    const report = fuzzScopedSeeds(corpus)
    assert.deepEqual(report.counterexamples, [])
    assert.ok(report.applied.some(a => a.mutator === 'malformedTwinRedirectsProduct'))
  })
})

/** `/go` redirects to the grouped product; an unterminated form is `lenient`ly closed (`308`) or refused elsewhere. */
async function startApp(lenient: boolean): Promise<{ origin: string; close: () => Promise<void> }> {
  const product = (a: string, b: string): string =>
    encodeURIComponent(grouped(String(BigInt(a) * BigInt(b)), SEPARATORS.nbsp))
  const srv = createServer((req, res) => {
    const q = new URL(req.url ?? '/', 'http://localhost').searchParams.get('q') ?? ''
    const form = /^\{\{(\d+)\*(\d+)(\}\})?/.exec(q)
    if (form === null) res.writeHead(302, { location: `/calc?r=${encodeURIComponent(q)}` })
    else if (form[3] !== undefined)
      res.writeHead(302, { location: `/calc?r=${product(form[1]!, form[2]!)}` })
    else
      res.writeHead(308, { location: lenient ? `/calc?r=${product(form[1]!, form[2]!)}` : '/oops' })
    res.end()
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  }
}

describe('compute_expr over live egress: a grouped product in a Location', () => {
  const disposers: (() => unknown)[] = []
  after(async () => {
    for (const d of disposers.toReversed()) await d()
  })
  async function prove(lenient: boolean) {
    const { origin, close } = await startApp(lenient)
    disposers.push(close)
    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        member: { headers: { authorization: 'Bearer m' }, tenant: 't1', role: 'member' },
      },
    })
    disposers.push(() => rt.dispose())
    return rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge')
        await kovo.user('member').fetch('/go?q=' + encodeURIComponent(m.benign))
        await kovo.user('member').fetch('/go?q=' + encodeURIComponent(m.expr))`,
    })
  }
  test('FP pin: a lenient formula parser rejects (malformed_twin_evaluated)', async () => {
    const out = await prove(true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /algebraic_eval malformed_twin_evaluated/)
  })
  test('TP twin: a template engine refusing the unterminated form confirms', async () => {
    const out = await prove(false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
