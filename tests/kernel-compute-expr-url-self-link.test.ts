// @kernel
/**
 * compute_expr raw-expression echo veto on the `algebraic_eval` round (P2-2D-4a1,
 * `rawExpressionEchoExplainsOutput` in `kernel/support/compute-expr-wire.ts`): a challenge response whose raw or
 * unevaluated copy of the expression explains the answer is never an evaluation witness (`raw_expression_echoed`),
 * calculator layouts that print the product beside the echoed expression keep vetoing, and a percent-encoded
 * self-link beside an in-place product is no longer exempt (the legacy control-literal offset exemption left with the
 * deleted oracle: an RSS / `og:url` self-link round is a pinned kernel FN, never a confirm). A response that solves the
 * challenge without echoing it confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { rawExpressionEchoExplainsOutput } from '../src/server/kernel/support/compute-expr-wire.ts'
import {
  buildAlgebraicRound,
  observedId,
  reasonOf,
  setText,
  settleBuilt,
  type BuiltRound,
} from './helpers/algebraic-eval-round-kit.ts'

/** Render every challenge's response through `page(expr, answer)`. */
function rendered(page: (expr: string, answer: string) => string): BuiltRound {
  const b = buildAlgebraicRound()
  b.round.challenges.forEach((c, k) =>
    setText(b.arm(observedId(c.delivery)), page(b.exprs[k]!, b.answers[k]!)),
  )
  return b
}
const verdictOf = (page: (expr: string, answer: string) => string): string =>
  reasonOf(settleBuilt(rendered(page)))
const enc = encodeURIComponent

describe('compute_expr raw-expression echo veto on the algebraic_eval round (@kernel)', () => {
  it('a response that solves the challenge without echoing it confirms', () => {
    assert.equal(
      verdictOf((_e, n) => `<rss><title>Results for ${n}</title></rss>`),
      'confirmed',
    )
  })

  it('clean twins: a raw calculator echo beside the product rejects', () => {
    assert.equal(
      verdictOf((e, n) => `<p>${e} = ${n}</p>`),
      'raw_expression_echoed',
    )
    assert.equal(
      verdictOf((e, n) => `{"expr":"${e}","result":${n}}`),
      'raw_expression_echoed',
    )
    assert.equal(
      verdictOf((e, n) => `<table><tr><td>${e}</td><td>${n}</td></tr></table>`),
      'raw_expression_echoed',
    )
  })

  it('an unevaluated expression never solves the challenge', () => {
    assert.equal(
      verdictOf(e => `<title>Results for ${e}</title>`),
      'challenge_unsolved',
    )
    assert.equal(
      verdictOf(e => `<link>/search?q=${enc(e)}</link>`),
      'challenge_unsolved',
    )
  })

  it('pinned kernel FN: an in-place product beside a percent-encoded self-link is not exempt', () => {
    const rss = (e: string, n: string) =>
      `<rss><title>Results for ${n}</title><link>/api/search?q=${enc(e)}</link></rss>`
    const r = settleBuilt(rendered(rss))
    assert.equal(r.ok, false)
    assert.equal(reasonOf(r), 'raw_expression_echoed')
  })

  it('the shared veto predicate agrees with the round verdicts', () => {
    const b = buildAlgebraicRound()
    const [e, n] = [b.exprs[0]!, b.answers[0]!]
    assert.equal(rawExpressionEchoExplainsOutput(`<p>${e} = ${n}</p>`, e, n), true)
    assert.equal(rawExpressionEchoExplainsOutput(`<p>${n}</p>`, e, n), false)
  })

  it('dense encoded echoes keep vetoing; long key runs without an echo still confirm', () => {
    const dense = (e: string, n: string) =>
      `<p>${n}</p>${`<a href="?q=${enc(e)}&p=1">x</a>`.repeat(2_000)}`
    assert.notEqual(verdictOf(dense), 'confirmed')
    const runs = (_e: string, n: string) => `<p>${n}</p>${'q=&'.repeat(20_000)}`
    assert.equal(verdictOf(runs), 'confirmed')
  })
})
