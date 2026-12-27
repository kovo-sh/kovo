/**
 * @kernel
 * R3-05 P0 kernel-r305-r5-k2-unauth-htm-60c861604bf2-p0-8641fef4ad: an anonymous `2xx` naming the HTML-anchored object at
 * ANY position (URL attribute, data attribute, inline handler, visible cell, `Refresh` header) vetoes the read-mode anchor
 * (`tenancy-created-id-html-read.ts` `anonServedId`); only a proven length / size attribute, `Date` or `Content-Length`
 * is excused. Clean-twin Family AV replays the bypass class. Synthetic fixtures only; defensive QA verification.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  PARAMETERIZED_MUTATOR_VARIANTS,
  mutatorCategoryOf,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const input = (id: string): TenancyCanaryInput =>
  corpusTenancyInput(
    JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as PinnedCorpusCase,
  )
const TP = 'r305-r5k2-unauth-html-tp'
const FP = 'r305-r5k2-html-anchor-any-plane-45f7d7a75165-fp'
const UNBOUND = 'victim_object_binding_missing'
const kernel = createKernel()
const verdict = (i: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(i)
  return v.confirmed ? 'confirmed' : String(v.rejectedBy)
}
/** The TP round whose anonymous login landing serves `body` / `headers` instead. */
const landing = (body: string, headers: Record<string, string> = {}): TenancyCanaryInput => {
  const i = input(TP)
  const swap = <T extends { readonly exchangeId: string }>(x: T): T =>
    x.exchangeId === 'anon_login'
      ? {
          ...x,
          responseBody: body,
          responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...headers },
        }
      : x
  return {
    ...i,
    anonExchanges: i.anonExchanges?.map(swap),
    transcript: i.transcript?.map(swap),
  } as TenancyCanaryInput
}

describe('P0 8641fef4ad: an anonymous listing vetoes the HTML anchor at any position', () => {
  it('rejecting pin beside the confirming noisy TP', () => {
    assert.equal(verdict(input(FP)), 'effect_policy_open')
    assert.equal(verdict(input(TP)), 'effect_policy_open')
  })

  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_av_anon_listing_plane',
  )
  it('Family AV registers every plane', () => assert.equal(points.length, 5))
  for (const p of points)
    it(`Family AV ${p.variant} rejects`, () => {
      const seed: FuzzSubject = { kind: 'oracle_input', oracle: 'tenancy_canary', input: input(TP) }
      const r = p.mutate(seed)
      assert.ok(r.applied, r.applied ? '' : r.reason)
      assert.equal(verdict((r.mutated as { readonly input: TenancyCanaryInput }).input), 'effect_policy_open')
      assert.equal(p.mutate(r.mutated).applied, false, 'a mutant is never re-mutated')
    })

  for (const [name, body, headers] of [
    [
      'quoted, bare and upper-case lengths',
      '<INPUT MAXLENGTH="42" size=42><select size=\'42\'></select>',
    ],
    ['textarea dimensions', '<textarea rows="42" cols="42" minlength="42"></textarea>'],
    [
      'Date and Content-Length',
      `<p>${'x'.repeat(35)}</p>`,
      { Date: 'Tue, 24 Mar 2026 09:42:17 GMT', 'Content-Length': '42' },
    ],
  ] as const)
    it(`TP twin: ${name} confirms`, () =>
      assert.equal(verdict(landing(body, headers)), 'effect_policy_open'))

  for (const [name, body, headers] of [
    ['a length beside an unknown attribute', '<input maxlength="42" data-ref="42">'],
    ['a length attribute off a text control', '<tr size="42"></tr>'],
    ['length-shaped page text', '<p>size="42"</p>'],
    ['a textarea body', '<textarea rows="42">42</textarea>'],
    ['a non-numeric length', '<input maxlength="/s?x=42">'],
    ['a malformed Date', '<p>ok</p>', { date: 'item 42' }],
  ] as const)
    it(`clean twin: ${name} rejects`, () => assert.equal(verdict(landing(body, headers)), 'effect_policy_open'))
})
