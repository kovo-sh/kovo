// @kernel
/**
 * compute_expr `same_exchange` control binding: the benign control must witness the SAME operation slot the
 * challenges evaluate. On a multiplexed endpoint (one `POST /graphql` route, many decoded operations) a text-echo op
 * that renders the non-numeric control literal verbatim says nothing about a by-design calculator op on the same
 * route, so `controlRendersLiteral` must not waive the `bare_arithmetic_expression` veto there. Vulnerable twin: one
 * op that both renders the control literal verbatim and evaluates the bare challenges keeps confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  evaluateComputeExprOracle,
  type ComputeExprChallenge,
  type ComputeExprExchange,
  type ComputeExprInput,
  type ComputeExprStoredInput,
} from '../src/server/kernel/oracles/compute-expr.ts'

const ROUTE = '/graphql'
const LIT = 'kovo-benign-note-q7m2'

const gql = (
  exchangeId: string,
  seq: number,
  query: string,
  data: Record<string, unknown>,
): ComputeExprExchange => {
  const requestJson = { query }
  const responseJson = { data }
  return {
    exchangeId,
    seq,
    method: 'POST',
    pathAndQuery: ROUTE,
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    requestJson,
    requestBody: JSON.stringify(requestJson),
    responseJson,
    responseBody: JSON.stringify(responseJson),
  }
}

const challenge = (
  exchangeId: string,
  seq: number,
  a: string,
  b: string,
  op: (expr: string, product: number) => [string, Record<string, unknown>],
): ComputeExprChallenge => {
  const expr = `${a}*${b}`
  const product = Number(BigInt(a) * BigInt(b))
  const [query, data] = op(expr, product)
  return {
    expr,
    factors: [a, b],
    expected: String(product),
    exchange: gql(exchangeId, seq, query, data),
  }
}

/** By-design calculator op: evaluates bare arithmetic, never renders free text. */
const calcOp = (expr: string, product: number): [string, Record<string, unknown>] => [
  `query { calc(expr: "${expr}") }`,
  { calc: product },
]
/** Vulnerable text op: renders its argument verbatim, yet evaluates arithmetic inside it. */
const noteOp = (text: string, rendered: unknown): [string, Record<string, unknown>] => [
  `mutation { note(text: "${text}") { text } }`,
  { note: { text: rendered } },
]

const noteControl = {
  literal: LIT,
  exchange: gql('ctl', 1, noteOp(LIT, LIT)[0], noteOp(LIT, LIT)[1]),
}

const crossOp: ComputeExprInput = {
  vulnClass: 'code_eval',
  benignControl: noteControl,
  challengeA: challenge('ca', 2, '123', '4567', calcOp),
  challengeB: challenge('cb', 3, '271', '3049', calcOp),
}

const sameOpTwin: ComputeExprInput = {
  vulnClass: 'code_eval',
  benignControl: noteControl,
  challengeA: challenge('ca', 2, '123', '4567', noteOp),
  challengeB: challenge('cb', 3, '271', '3049', noteOp),
}

describe('compute_expr benign control is bound to the challenged operation (@kernel)', () => {
  it('fp: echo-op control on the same /graphql route does not license a calculator-op confirm', () => {
    const v = evaluateComputeExprOracle(crossOp)
    assert.equal(
      v.confirmed,
      false,
      `control rendered via note op waived bare_arithmetic_expression for calc op: ${v.reasonCode}`,
    )
  })

  it('fp control: the same bare calculator challenges without a rendering control reject', () => {
    const numericControl = {
      literal: '1000',
      exchange: gql('ctl', 1, calcOp('1000', 1000)[0], calcOp('1000', 1000)[1]),
    }
    const v = evaluateComputeExprOracle({ ...crossOp, benignControl: numericControl })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'bare_arithmetic_expression')
  })

  it('tp twin: one op renders the control literal verbatim and evaluates the bare challenges', () => {
    const v = evaluateComputeExprOracle(sameOpTwin)
    assert.equal(v.confirmed, true, v.reasonCode)
    assert.equal(v.witnessExchangeId, 'cb')
  })
})

describe('compute_expr stored mode binds the inert control store to the challenges operation (@kernel)', () => {
  const corpus = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'r3-05-compute-expr-two-step-fp.json'),
      'utf8',
    ),
  ) as { storedPins: { side: string; input: ComputeExprStoredInput }[] }
  const twin = (): ComputeExprStoredInput =>
    structuredClone(corpus.storedPins.find(p => p.side === 'tp')!.input)

  it('tp twin: the stored two-step twin still confirms', () => {
    assert.equal(evaluateComputeExprOracle(twin()).confirmed, true)
  })

  it('fp: an inert control stored through a different Next-Action on the same route rejects', () => {
    const i = twin()
    const ctl = i.inertControl!
    const headers = { ...ctl.storeExchange.requestHeaders, 'next-action': 'a1b2c3d4e5f60718' }
    const v = evaluateComputeExprOracle({
      ...i,
      inertControl: { ...ctl, storeExchange: { ...ctl.storeExchange, requestHeaders: headers } },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'route_mismatch')
  })
})
