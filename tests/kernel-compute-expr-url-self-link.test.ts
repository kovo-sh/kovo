// @kernel
/**
 * compute_expr `raw_expression_echoed` vs canonical URL self-links: a percent-encoded copy of the exchange's own
 * own-route query pair (`<path>?…name=value`, URL-terminated) is exempt from the echo veto only when the product
 * replaced the benign control literal in place (every byte before it identical, literal at the same offset). Raw or
 * unevaluated echoes, calculator layouts (link text, URL/JSON/table result slots the control never filled with its
 * literal), text-context and foreign-parameter encoded echoes keep rejecting (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateComputeExprOracle,
  type ComputeExprChallenge,
  type ComputeExprInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import { cpuTimed } from './helpers/cpu-time.ts'

const ROUTE = '/api/search'
const LIT = 'kovo-benign-search-q7m2'
interface Factors {
  a: string
  b: string
}
const A: Factors = { a: '4817', b: '3923' }
const B: Factors = { a: '6271', b: '5039' }
const expr = (c: Factors): string => `{{${c.a}*${c.b}}}`
const prod = (c: Factors): string => String(BigInt(c.a) * BigInt(c.b))
const enc = (c: Factors): string => `%7B%7B${c.a}*${c.b}%7D%7D`
const rss = (title: string, link: string): string =>
  `<rss><channel><title>Results for "${title}"</title><link>${link}</link></channel></rss>`

type Body = (c: Factors) => string
const ex = (
  exchangeId: string,
  seq: number,
  query: string,
  responseBody: string,
  responseJson?: unknown,
) => ({
  exchangeId,
  seq,
  method: 'GET',
  pathAndQuery: `${ROUTE}?${query}`,
  status: 200,
  requestHeaders: {},
  responseHeaders: { 'content-type': 'text/html' },
  responseBody,
  ...(responseJson === undefined ? {} : { responseJson }),
})
const challenge = (
  c: Factors,
  id: string,
  seq: number,
  body: Body,
  query: string,
): ComputeExprChallenge => ({
  expr: expr(c),
  factors: [c.a, c.b],
  expected: prod(c),
  exchange: ex(id, seq, query.replaceAll('$', enc(c)), body(c)),
})
const input = (
  bodyA: Body,
  bodyB: Body = bodyA,
  query = 'q=$',
  control = rss(LIT, `${ROUTE}?q=${LIT}`),
): ComputeExprInput => ({
  vulnClass: 'ssti',
  // The control is the challenges' request with the literal in the expression slot (BH89 slot binding).
  benignControl: { literal: LIT, exchange: ex('ctl', 1, query.replaceAll('$', LIT), control) },
  challengeA: challenge(A, 'ca', 2, bodyA, query),
  challengeB: challenge(B, 'cb', 3, bodyB, query),
})
const verdictOf = (i: ComputeExprInput): string => evaluateComputeExprOracle(i).reasonCode
const evaluatedRss: Body = c => rss(prod(c), `${ROUTE}?q=${enc(c)}`)

describe('compute_expr encoded URL self-link vs raw_expression_echoed (@kernel)', () => {
  it('confirms in-place evaluated products beside a percent-encoded self-link (RSS <link>, href, &amp;, og:url)', () => {
    const v = evaluateComputeExprOracle(input(evaluatedRss))
    assert.equal(v.reasonCode, 'confirmed')
    assert.equal(v.rejectedBy, null)
    const html = (title: string, v: string): string =>
      `<title>Results for "${title}"</title><a href="${ROUTE}?page=2&amp;q=${v}">next</a>` +
      `<meta property="og:url" content="${ROUTE}?page=2&q=${v}#top">`
    const page: Body = c => html(prod(c), enc(c))
    assert.equal(verdictOf(input(page, page, 'page=2&q=$', html(LIT, LIT))), 'confirmed')
  })

  it('clean twin: unevaluated expression in the title plus an encoded self-link still rejects', () => {
    const body: Body = c => rss(expr(c), `${ROUTE}?q=${enc(c)}`)
    assert.equal(verdictOf(input(body)), 'raw_expression_echoed')
  })

  it('clean twin: raw calculator echo beside the product is not laundered by a self-link', () => {
    const calc: Body = c => rss(`${expr(c)} = ${prod(c)}`, `${ROUTE}?q=${enc(c)}`)
    assert.equal(verdictOf(input(calc, evaluatedRss)), 'raw_expression_echoed')
    const entity: Body = c =>
      `<p>&#123;&#123;${c.a}*${c.b}&#125;&#125; = ${prod(c)}</p><link>${ROUTE}?q=${enc(c)}</link>`
    assert.equal(verdictOf(input(entity, evaluatedRss)), 'raw_expression_echoed')
  })

  it('calculator layouts that print the product off the literal slot keep vetoing (link text, URL, JSON, cells)', () => {
    const pad = `<tr><td colspan="2">${'x'.repeat(70)}</td></tr>`
    const cases: [Body, string?][] = [
      [
        c => `<a href="${ROUTE}?q=${enc(c)}">${prod(c)}</a>`,
        `<a href="${ROUTE}?q=${LIT}">no result</a>`,
      ],
      [
        c => `<link>${ROUTE}?q=${enc(c)}&result=${prod(c)}</link>`,
        `<link>${ROUTE}?q=${LIT}&result=NaN</link>`,
      ],
      [
        c => `{"self":"${ROUTE}?q=${enc(c)}","result":${prod(c)}}`,
        `{"self":"${ROUTE}?q=${LIT}","result":null}`,
      ],
      [
        c =>
          `<table><tr><td>${expr(c)}</td></tr>${pad}<tr><td>${prod(c)}</td></tr></table><a href="${ROUTE}?q=${enc(c)}">p</a>`,
        `<table><tr><td>${LIT}</td></tr>${pad}<tr><td>NaN</td></tr></table><a href="${ROUTE}?q=${LIT}">p</a>`,
      ],
      [
        c =>
          `<p>Query: <a href="${ROUTE}?q=${enc(c)}">link</a></p><p>Result: <b>${prod(c)}</b></p>`,
        `<p>Query: <b>${LIT}</b> <a href="${ROUTE}?q=${LIT}">link</a></p><p>Result: <b>NaN</b></p>`,
      ],
      [c => `<p>?q=${enc(c)}<b>=${prod(c)}</b></p>`, `<p>?q=${LIT}<b>=${LIT}</b></p>`], // not an own-route URL
      [c => `<p>x&amp;q=${enc(c)}<br>${prod(c)}</p>`],
      [c => rss(prod(c), `${ROUTE}?q=${enc(c)}`) + `<p>${expr(c)} = ${prod(c)}</p>`],
    ]
    for (const [body, control] of cases) {
      assert.equal(verdictOf(input(body, evaluatedRss)), 'raw_expression_echoed')
      if (control)
        assert.equal(verdictOf(input(body, body, 'q=$', control)), 'raw_expression_echoed')
    }
    const base = input(c => `<p>ok ${prod(c)}</p>`, evaluatedRss)
    const json = { self: `?q=${enc(A)}`, r: Number(prod(A)) }
    const jsonView = {
      ...base,
      challengeA: {
        ...base.challengeA,
        exchange: { ...base.challengeA.exchange, responseJson: json },
      },
    }
    assert.equal(verdictOf(jsonView), 'raw_expression_echoed')
  })

  it('encoded echoes outside a URL-terminated own-query pair keep vetoing', () => {
    const cases: Body[] = [
      c => `<p>${ROUTE}?q=${enc(c)} = ${prod(c)}</p>`, // whitespace-ended text, not a URL token
      c => `<p>q=${enc(c)}</p><b>${prod(c)}</b>`, // no ?/& URL prefix
      c => rss(prod(c), `${ROUTE}?text=${enc(c)}`), // parameter the request never carried
      c => rss(prod(c), `${ROUTE}?q=${enc(c).replaceAll('%', '%25')}`), // double-encoded, not the sent value
      c => rss(prod(c), `${ROUTE}?q=${enc(c)}#${expr(c)}`), // raw echo in the fragment
      c => `<p>${enc(c).replace('*', '%2A')} = ${prod(c)}</p>`, // re-spelled encoding in text
    ]
    for (const body of cases)
      assert.equal(verdictOf(input(body, evaluatedRss)), 'raw_expression_echoed')
  })

  it('a self-link never supplies the product', () => {
    const linkOnly: Body = c => `<link>${ROUTE}?q=${enc(c)}</link>`
    assert.equal(verdictOf(input(linkOnly)), 'raw_expression_echoed')
    assert.equal(verdictOf(input(evaluatedRss, linkOnly)), 'raw_expression_echoed')
  })

  it('stays linear on dense self-links, unterminated key runs, and many distinct sent pairs', () => {
    const dense: Body = c => evaluatedRss(c) + `<a href="${ROUTE}?q=${enc(c)}">n</a>`.repeat(20_000)
    const runs: Body = c => evaluatedRss(c) + '<p>' + '?q=%41'.repeat(150_000) + '</p>'
    const pairs = Array.from({ length: 2000 }, (_, k) => `q=$${k}`).join('&') + '&q=$'
    const siblings = Array.from({ length: 2000 }, (_, k) => `p${k}=v${k}`).join('&') + '&q=$'
    const { cpuMs } = cpuTimed(() => {
      assert.equal(verdictOf(input(dense)), 'confirmed')
      assert.equal(verdictOf(input(runs)), 'confirmed')
      assert.equal(verdictOf(input(runs, runs, siblings)), 'confirmed')
      // 2001 expression copies fill more than the control literal's one slot (BH89).
      assert.equal(verdictOf(input(runs, runs, pairs)), 'operand_outside_expr')
    })
    assert.ok(cpuMs < 2000, `self-link masking must stay linear (${cpuMs}ms CPU)`)
  })
})
