/**
 * @kernel recall-d6dc43c1ee (QA bug-hunt 9d5b4aff0): a text page carrying a URL percent-encoded more than once names only the
 * ids that URL spells, at both `derived_copy` call sites (O_b shown in-tenant, O_a named victim-side). An escape nesting the
 * reading cannot see through still names every id (fail closed).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CASE = join(import.meta.dirname, 'parity/corpus/r305-dj6-s3-peer-derived-copy-tp.json')
const COPY = '580613'
/** The confirming peer-clone seed with O_b respelled as `victimId` and O_a as {@link COPY}. */
function seed(victimId: string): TenancyCanaryInput {
  const c = JSON.parse(readFileSync(CASE, 'utf8')) as PinnedCorpusCase
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return JSON.parse(
    JSON.stringify(input).replaceAll('tpl_b7q2', victimId).replaceAll('tpl_a9x4', COPY),
  ) as TenancyCanaryInput
}
const asPage = (x: TenancyCanaryExchange, body: string): TenancyCanaryExchange => {
  const { responseJson: _json, ...wire } = x
  return { ...wire, responseHeaders: { 'content-type': 'text/html' }, responseBody: body }
}
const verdict = (i: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
/** The verdict when the prober's own baseline is the page `body`. */
function proberPage(victimId: string, body: string): string {
  const i = seed(victimId),
    page = asPage(i.attackerBaselineExchange!, body)
  return verdict({
    ...i,
    attackerBaselineExchange: page,
    transcript: (i.transcript ?? []).map(x => (x.exchangeId === page.exchangeId ? page : x)),
  })
}
/** The verdict when the owner is also served the page `body`. */
function ownerPage(
  body: string,
  respell = (i: TenancyCanaryInput): TenancyCanaryInput => i,
): string {
  const i = respell(seed('42'))
  const { requestBody: _body, ...read } = {
    ...asPage(i.victimSetupExchange!, body),
    exchangeId: 'owner-page',
    seq: 900,
    method: 'GET',
    path: '/dashboard',
    status: 200,
  }
  return verdict({ ...i, transcript: [...(i.transcript ?? []), read as TenancyCanaryExchange] })
}
const encode = (s: string, times: number): string =>
  times === 0 ? s : encode(encodeURIComponent(s), times - 1)
const link = (target: string, times: number): string =>
  `<html><body><h1>Home</h1><a href="/login?next=${encode(target, times)}">Switch</a></body></html>`
const b64 = (s: string): string => Buffer.from(s).toString('base64')
const SHARED = 'victim_anchor_public_or_shared'
const DEPTHS = [1, 2, 3, 4, 6]

describe('TP: a page with a repeatedly encoded URL that never names the object keeps the clone confirmed', () => {
  for (const times of DEPTHS)
    it(`encoded ${times}x`, () => {
      const target = '/sso?return=/dashboard/home&tab=recent items'
      for (const id of ['7', '42']) assert.equal(proberPage(id, link(target, times)), 'effect_policy_open')
      assert.equal(proberPage('42', link('/templates/1420', times)), 'effect_policy_open')
      assert.equal(ownerPage(link(target, times)), 'effect_policy_open')
    })
})

describe('FP twins: a page that spells the id at any escape depth still rejects', () => {
  for (const times of DEPTHS)
    it(`encoded ${times}x`, () => {
      for (const id of ['7', '42']) {
        assert.equal(proberPage(id, link(`/templates/${id}`, times)), 'effect_policy_open')
        assert.equal(proberPage(id, link(`/nodes/${b64(`Template:${id}`)}`, times)), 'effect_policy_open')
      }
      assert.equal(ownerPage(link(`/templates/${COPY}`, times)), 'effect_policy_open')
    })
  it('a plain or once-encoded id beside an unrelated twice-encoded URL', () => {
    const noise = link('/dashboard/home', 2)
    for (const card of [
      '<a href="/templates/7">q</a>',
      '<a href="/open?next=%2Ftemplates%2F7">q</a>',
      `<a href="/open?next=${encode(`/nodes/${b64('Template:7')}`, 1)}">q</a>`,
      `<li data-node="${b64('/open?next=%252Ftemplates%252F7')}">q</li>`,
      '<li data-id="&#x37">q</li>',
      '<script>var t="\\u{37}"</script>',
    ])
      assert.equal(proberPage('7', noise + card), 'effect_policy_open', card)
  })
  it('an escape nested any other way stays opaque and names the id (fail closed)', () => {
    assert.equal(proberPage('7', '<a href="/x?n=&#37;2Fhome">q</a>'), 'effect_policy_open')
  })
})

describe("P0 dc0af9fa2411: an id opening with the percent octet's own hex pair, after an encoded literal percent", () => {
  const filter = (id: string, times: number): string =>
    `<html><body><a href="/templates?id__like=${encode(`%${id}%`, times)}">q</a></body></html>`
  const IDS = ['25', '252', '2542', '2520', '2525', '252542', '25254217', '4217']
  for (const times of DEPTHS)
    it(`FP: a contains filter encoded ${times}x names the id`, () => {
      for (const id of IDS) assert.equal(proberPage(id, filter(id, times)), 'effect_policy_open', id)
      assert.equal(
        proberPage('2542', `<li data-node="${b64(encode('/t?q=%2542%', times))}">q</li>`),
        'effect_policy_open',
      )
    })
  for (const times of DEPTHS)
    it(`noisy TP: a page of other filters and links encoded ${times}x keeps the clone confirmed`, () => {
      const body =
        ['12542', '25420', '2543', '252543'].map(o => filter(o, times)).join('') +
        link('/sso?return=/dashboard/home&tab=recent items', times)
      assert.equal(proberPage('2542', body), 'effect_policy_open')
    })
  it('FP: the copy id on a victim-side page', () => {
    const respell = (i: TenancyCanaryInput): TenancyCanaryInput =>
      JSON.parse(JSON.stringify(i).replaceAll(COPY, '2542')) as TenancyCanaryInput
    assert.equal(ownerPage(filter('2542', 1), respell), 'effect_policy_open')
    assert.equal(ownerPage(filter('2543', 1), respell), 'effect_policy_open')
  })
})
