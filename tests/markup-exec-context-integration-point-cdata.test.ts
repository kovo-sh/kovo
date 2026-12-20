// @kernel
/**
 * R3-05 P0 (kernel-r305-wc-fix-pack3a-ht-36037ad5a8a7-p0-88d3d65c85): a CDATA section opened directly under an SVG /
 * MathML HTML integration point (`<svg><foreignObject>`, `<math><mi>`) is a real CDATA section in a browser, because the
 * tokenizer's adjusted current node is the foreign integration-point element itself. A start tag after an early `>`
 * inside it is inert CDATA text. The canonical HTML tokenizer cuts the section at that `>` as a bogus comment, so the
 * markup scanner must fail closed under any open foreign ancestor rather than read the inert tag as live. Clean twins:
 * plain HTML CDATA (a bogus comment there too) and a real tag under the integration point still confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessMarkupImpact,
  hasNonceInExecutableMarkupContext,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const N = 'kovoNonce0a02b931c6b4'
const html = { 'content-type': 'text/html; charset=utf-8' }
const actor: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}
const step = (id: string, arm: 'control' | 'probe', q: string, body: string): ImpactStep => ({
  id,
  arm,
  method: 'GET',
  route: '/search',
  pathAndQuery: `/search?q=${q}`,
  status: 200,
  actor,
  responseHeaders: html,
  body,
})
const confirmed = (body: string): boolean =>
  assessMarkupImpact({
    impactClass: 'markup',
    probeNonces: [N],
    steps: [step('c', 'control', 'plain', '<p>plain</p>'), step('p', 'probe', N, body)],
  }).satisfied

const tag = `<img src=x onerror=${N}()>`

describe('foreign CDATA at an HTML integration point (fail closed)', () => {
  const inert = [
    `<svg><foreignObject><![CDATA[ a > ${tag} ]]></foreignObject></svg>`,
    `<svg><desc><![CDATA[ a > ${tag} ]]></desc></svg>`,
    `<math><mi><![CDATA[ a > ${tag} ]]></mi></math>`,
    `<math><annotation-xml><![CDATA[ a > ${tag} ]]></annotation-xml></math>`,
    // An HTML child closed again leaves the integration point as the current node.
    `<svg><foreignObject><b>x</b><![CDATA[ a > ${tag} ]]></foreignObject></svg>`,
    `<svg><foreignObject><svg><g></g></svg><![CDATA[ a > ${tag} ]]></foreignObject></svg>`,
  ]
  for (const body of inert)
    test(`rejects ${body.slice(0, 48)}`, () => {
      assert.equal(hasNonceInExecutableMarkupContext(body, N), false)
      assert.equal(confirmed(body), false)
    })
})

describe('clean twins still confirm', () => {
  const live = [
    `<div><![CDATA[ a > ${tag} ]]></div>`,
    `<svg><foreignObject>${tag}</foreignObject></svg>`,
    `<math><mi>${tag}</mi></math>`,
    `<svg><foreignObject><![CDATA[ a ]]>${tag}</foreignObject></svg>`,
    `<svg></svg><![CDATA[ a > ${tag} ]]>`,
  ]
  for (const body of live)
    test(`confirms ${body.slice(0, 48)}`, () => {
      assert.equal(hasNonceInExecutableMarkupContext(body, N), true)
      assert.equal(confirmed(body), true)
    })
})
