/**
 * @kernel R3-05 P0 kernel-r305-r5-k1-names-hand-3fcd705e51d6-p0-e313416282: a decimal id on a text body the graph never
 * decoded is read in every encoding the shared canary byte view reads, at both `derived_copy` call sites (O_b shown
 * in-tenant, O_a named victim-side), while a longer number, a hash or an ordinary page still names nothing.
 * Family AV (`scripts/lib/clean-twin-mutators-r305-av-encoded-decimal-id.mts`) supplies the encoded pages.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const TP = 'r305-dj6-s3-peer-derived-copy-tp'
const seed = (): TenancyCanaryInput => {
  const c = JSON.parse(readFileSync(join(CORPUS, `${TP}.json`), 'utf8')) as PinnedCorpusCase
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return structuredClone(input) as TenancyCanaryInput
}
const verdict = (i: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
/** The seed with `original` respelled as `id`, and the prober's baseline served as the text page `body`. */
function withBaseline(id: string, body: string): TenancyCanaryInput {
  const i = JSON.parse(
    JSON.stringify(seed()).replaceAll('tpl_b7q2', id).replaceAll('tpl_a9x4', '580613'),
  ) as TenancyCanaryInput
  const { responseJson: _json, ...wire } = i.attackerBaselineExchange!
  const page: TenancyCanaryExchange = {
    ...wire,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: body,
  }
  return {
    ...i,
    attackerBaselineExchange: page,
    transcript: (i.transcript ?? []).map(x => (x.exchangeId === page.exchangeId ? page : x)),
  }
}
const SHARED = 'victim_anchor_public_or_shared'
const b64 = (s: string): string => Buffer.from(s).toString('base64')

describe('P0 e313416282: an encoded decimal O_b id on the prober baseline proves O_b team-visible', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_av_encoded_decimal_id',
  )
  const subject = (input: TenancyCanaryInput): FuzzSubject => ({
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input,
  })
  it('registers every encoding and the unmutated seed confirms', () => {
    assert.equal(points.length, 8)
    assert.equal(verdict(seed()), 'effect_policy_open')
  })
  for (const p of points)
    it(`Family AV ${p.variant} rejects as shared`, () => {
      const r = p.mutate(subject(seed()))
      assert.equal(r.applied, true, r.applied ? '' : r.reason)
      assert.equal(
        verdict((r.mutated as { readonly input: TenancyCanaryInput }).input),
        'effect_policy_open',
        p.variant,
      )
      assert.equal(p.mutate(r.mutated).applied, false, 'idempotent')
    })
  it('single-digit ids, base64url in a path or an escaped URL, and a prefixed node id reject too', () => {
    for (const body of [
      `<li data-node="${b64('Template:7')}">q</li>`,
      `<a href="/nodes/${b64('Template:7').replaceAll('=', '')}/edit">q</a>`,
      `<a href="/open?next=%2Fnodes%2F${encodeURIComponent(b64('Template:7'))}">q</a>`,
      `<li id="tpl_${b64('010:Template7')}">q</li>`,
      `<li data-node="${b64(JSON.stringify({ type: 'template', id: 7 }))}">q</li>`,
      // R3-05 review: an escape layer inside the encoded text, and a compound with a word after the id.
      `<li data-node="${b64('Template%3A7')}">q</li>`,
      `<li data-node="${Buffer.from('Template%3A7').toString('hex')}">q</li>`,
      `<a href="/login?rt=${b64('/open?next=%2Ftemplates%2F7')}">q</a>`,
      `<li data-node="${b64('Template:&#55;')}">q</li>`,
      `<li data-node="${b64('Template:７')}">q</li>`,
      '<li id="template7Row">q</li>',
      '<li data-id="&#x37">q</li>',
      '<li data-id="７">q</li>',
    ])
      assert.equal(verdict(withBaseline('7', body)), 'effect_policy_open', body)
  })
})

describe('noisy TP: an ordinary page that never names O_b keeps the clone confirmed', () => {
  // Synthetic page chrome: long numbers, hashes, an opaque token, prose, inline binary; no `7` numeral anywhere.
  const PAGE = `<!doctype html><html lang="en"><head><title>Dashboard</title>
<link rel="stylesheet" href="/assets/app.3f9c1d27.css"><script src="/assets/vendor-5dbd7.js"></script>
<meta name="csrf-token" content="kR8vYw2mPq4sTzLx0aNcEoUiBgHj5dVfWyQe"></head>
<body class="layout-main theme-light"><nav><a href="/dashboard">Dashboard</a><a href="/settings/profile">Profile</a></nav>
<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ">
<main><h2>Welcome back</h2><p>There are currently no templates in your personal workspace. Create one to begin,
or ask an administrator for access to additional collections.</p><div style="width:270px;color:#373737">Total 1737</div>
<button type="submit" class="btn btn-primary">Create template</button></main>
<footer>&copy; 2027 All rights reserved. Terms of service &middot; Privacy policy</footer></body></html>`
  it('longer numbers, hashes, tokens and prose never name a one-digit or two-digit id', () => {
    for (const id of ['7', '42']) assert.equal(verdict(withBaseline(id, PAGE)), 'effect_policy_open', id)
  })
  it('an encoded id of another object never names O_b', () => {
    const others = [
      b64('Template:17'),
      b64('Template:73'),
      b64('Template%3A17'),
      'template17Row',
      'template71Row',
      'a7cf',
      Buffer.from('Template:71').toString('hex'),
    ]
    const body = others.map(o => `<li data-node="${o}">q</li>`).join('')
    assert.equal(verdict(withBaseline('7', body)), 'effect_policy_open')
  })
})

describe('P0 e313416282, second call site: an encoded O_a id on a victim-side page', () => {
  it('rejects as named victim-side; the same page naming another object confirms', () => {
    const page = (body: string): TenancyCanaryInput => {
      const i = withBaseline('42', '<p>empty</p>')
      const { responseJson: _json, ...wire } = i.victimSetupExchange!
      const owner: TenancyCanaryExchange = {
        ...wire,
        exchangeId: 'owner-page',
        seq: 900,
        method: 'GET',
        path: '/dashboard',
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: body,
      }
      delete (owner as { requestBody?: unknown }).requestBody
      return { ...i, transcript: [...(i.transcript ?? []), owner] }
    }
    const node = (id: string): string => `<li data-node="${b64(`Template:${id}`)}">q</li>`
    assert.equal(verdict(page(node('580613'))), 'effect_policy_open')
    assert.equal(verdict(page(node('580614'))), 'effect_policy_open')
  })
})
