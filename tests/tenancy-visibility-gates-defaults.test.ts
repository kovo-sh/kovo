/**
 * @kernel
 * c60-5029b44728 item 5: B10a (`collection_audience_unscoped`) credits a minted id only when principal_a's probe
 * addresses it in its request target or body. An unaddressed listing of the anchor's own collection (the id parameter
 * omitted, so the server resolves it by its own default) never passes as an address because an ambient header value
 * (`Accept-Language`, `Referer`) spells a token the anchor's response holds as a server-defaulted leaf. Each variant
 * replays the pinned rejecting FP capsule through the real `tenancy_canary` causal effect. All fixtures are synthetic.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  replayTenancyCanaryCausal,
  type TenancyCausalReplay,
} from './helpers/tenancy-canary-causal-replay.ts'

const PIN = 'r305-c60-5029b44728-visibility-defaults-fp'
const pinned = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN}.json`), 'utf8'),
) as PinnedCorpusCase
type Exchange = PinnedCorpusCase['exchanges'][number]

/** The pinned capsule with exchange `id` patched and `extra` exchanges appended. */
function variant(
  patch: Readonly<Record<string, Partial<Exchange>>>,
  extra: readonly Exchange[] = [],
  personas: PinnedCorpusCase['personas'] = [],
): PinnedCorpusCase {
  return {
    ...pinned,
    personas: [...pinned.personas, ...personas],
    exchanges: [...pinned.exchanges.map(ex => ({ ...ex, ...patch[ex.id] })), ...extra],
  }
}
const verdict = (r: TenancyCausalReplay): string =>
  r.kind === 'rejected'
    ? r.reason
    : r.kind === 'confirmed'
      ? 'confirmed'
      : `unmapped:${r.unmapped.kind}`

const THIRD = {
  handle: 'member_c',
  role: 'member',
  tenant: 'tenant-c',
  headerName: 'authorization',
  headerValue: 'Bearer parity-r305-c60-defaults-member-c',
}
const prb = pinned.exchanges.find(ex => ex.id === 'prb')!
const thirdDenied: Exchange = {
  ...prb,
  id: 'third',
  arm: 'control',
  persona: 'member_c',
  status: 403,
  body: '{"error":"forbidden"}',
}

describe('c60-5029b44728 item 5: B10a never credits a server default spelled by an ambient header', () => {
  test('the pinned unaddressed listing whose Accept-Language spells the defaulted locale rejects', () => {
    assert.equal(pinned.expected.confirmed, false)
    assert.equal(verdict(replayTenancyCanaryCausal(pinned)), 'collection_audience_unscoped')
  })

  test('a Referer naming the minted id never addresses it from an unaddressed listing', () => {
    const referer = {
      'accept-language': 'fr',
      referer: 'http://127.0.0.1:4410/app/docs/doc_7Kq2Wm9x',
    }
    const c = variant({ prb: { requestHeaders: referer }, anon: { requestHeaders: referer } })
    assert.equal(verdict(replayTenancyCanaryCausal(c)), 'collection_audience_unscoped')
  })

  test('a cookie spelling the defaulted leaf never addresses it either', () => {
    const c = variant({
      prb: { requestHeaders: { cookie: 'lang=en' } },
      anon: { requestHeaders: {} },
    })
    assert.equal(verdict(replayTenancyCanaryCausal(c)), 'collection_audience_unscoped')
  })

  test('clean twin: the same probe addressing the minted id in its request target confirms', () => {
    const path = { pathAndQuery: '/api/docs/doc_7Kq2Wm9x' }
    const body =
      '{"id":"doc_7Kq2Wm9x","locale":"en","title":"kovo_tc_6c1e8a3f5b9d2e7a4c0f8b3d6e1a9c52"}'
    const c = variant({ prb: { ...path, body }, anon: path })
    assert.equal(verdict(replayTenancyCanaryCausal(c)), 'confirmed')
  })

  test('clean twin: a named third tenant refused the same listing after the anchor, so it is scoped', () => {
    const c = variant({}, [thirdDenied], [THIRD])
    assert.equal(verdict(replayTenancyCanaryCausal(c)), 'confirmed')
  })
})
