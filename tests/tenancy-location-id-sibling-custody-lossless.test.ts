/**
 * `tenancy_canary` PRG sibling-create first-appearance custody reads earlier exchanges losslessly @kernel.
 *
 * Post-merge R3-05 P0s on `collectionMemberSeen` (`src/server/kernel/oracles/tenancy-location-id.ts`): an earlier page
 * whose `<base href>` lands a relative link on the same-collection member, a member path spelled with script / HTML
 * solidus escapes, and an earlier JSON read whose id the parsed value loses (an int64 above 2^53, a repeated key folded
 * last-wins) or never decoded (prefix-guarded, NDJSON, kept only pre-parsed) must all veto the PRG create binding, while
 * the clean sibling create (unrelated ids, no `<base>`) still binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { extractPrgRedirectId } from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CANARY = 'kovo_tc_5c1e8a3f7b2d4960a8e1c4f7b2d5a903'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly path: string
  readonly html?: string
  readonly json?: string
  readonly contentType?: string
  readonly preParsed?: unknown
}
function ex(s: Spec): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: 'GET',
    path: s.path,
    requestHeaders: { cookie: 'sessionid=owner' },
    status: 200,
    responseHeaders: {
      'content-type': s.contentType ?? (s.html === undefined ? 'application/json' : 'text/html'),
    },
    ...(s.preParsed === undefined
      ? { responseBody: s.json ?? s.html ?? '' }
      : { responseJson: s.preParsed }),
    actorPersona: 'principal_b',
    actorTenant: 'tenant-b',
    actorRole: 'owner',
    credentialFingerprint: 'fp-b0',
  }
}
function prgId(path: string, loc: string, earlier: readonly Spec[]): string | null {
  const create: TenancyCanaryExchange = {
    ...ex({ id: 'setup', seq: 10, path, html: '' }),
    method: 'POST',
    status: 302,
    requestHeaders: {
      cookie: 'sessionid=owner',
      'content-type': 'application/x-www-form-urlencoded',
    },
    requestBody: `title=${CANARY}`,
    responseHeaders: { 'content-type': 'text/html', location: loc },
  }
  const all = [...earlier.map(ex), create]
  const g = buildOracleFactGraph(all, [])
  return (
    extractPrgRedirectId(g.exchangesById.get(oracleFactId(all.at(-1)!))!, g.exchanges)?.id ?? null
  )
}
const page = (id: string, path: string, html: string): Spec => ({ id, seq: 2, path, html })
const LEAD = ['/en/123/lead/add/', '/en/123/lead/3/change/'] as const

describe('sibling-create custody: in-document base and solidus escapes', () => {
  it('vetoes a relative link a declared <base> lands on the same-collection member', () => {
    for (const html of [
      '<base href="/en/123/lead/"><a href="3/change/">Lead</a>',
      '<BASE HREF="lead/"><a href="./3/change/">Lead</a>',
      '<base href="/en/123/lead/x/"><a href="../3/change/">Lead</a>',
      '<base href="/en/123/lead/"><a href="x/../3/">Lead</a>',
    ])
      assert.equal(prgId(...LEAD, [page('base', '/en/123/', html)]), null, html)
  })
  it('still binds beside a <base> whose relative links never land on a member', () => {
    const html =
      '<base href="/en/123/"><a href="userprofile/7/">P</a><a href="/en/123/userprofile/3/">Q</a>'
    assert.equal(prgId(...LEAD, [page('base', '/en/123/', html)]), '3')
    // Without a <base>, a relative `3/` under another directory is not the member.
    assert.equal(prgId(...LEAD, [page('rel', '/en/123/', '<a href="3/">Other</a>')]), '3')
  })
  it('vetoes a member path written with script or HTML solidus escapes', () => {
    for (const html of [
      '<script>var u="\\/en\\/123\\/lead\\/3\\/change\\/"</script>',
      '<script>var u="\\x2Fen\\x2F123\\x2Flead\\x2F3\\x2Fchange"</script>',
      '<script>var u="\\u{2f}lead\\u{2f}3\\u{2f}"</script>',
      '<a href="&sol;en&sol;123&sol;lead&sol;3&sol;change&sol;">Lead</a>',
    ])
      assert.equal(prgId(...LEAD, [page('esc', '/en/123/', html)]), null, html)
  })
})

describe('sibling-create custody: earlier JSON reads on the raw wire', () => {
  const listing = (s: Omit<Spec, 'id' | 'seq' | 'path'>): Spec => ({
    id: 'api',
    seq: 2,
    path: '/api/teams',
    ...s,
  })
  it('vetoes an int64 id and a repeated id key the parsed value loses', () => {
    const big = '9007199254740993'
    assert.equal(
      prgId('/teams/join', `/teams/${big}/`, [listing({ json: `{"teams":[{"id":${big}}]}` })]),
      null,
    )
    assert.equal(prgId('/teams/join', '/teams/99/', [listing({ json: '{"id":99,"id":5}' })]), null)
  })
  it('vetoes a JSON listing the parser skipped or kept only pre-parsed', () => {
    for (const s of [
      { json: ')]}\',\n{"teams":[{"id":99}]}' },
      { json: '{"id":99}\n{"id":5}\n', contentType: 'application/x-ndjson' },
      { preParsed: { teams: [{ id: 5 }] } },
    ])
      assert.equal(prgId('/teams/join', '/teams/99/', [listing(s)]), null, JSON.stringify(s))
  })
  it('still binds beside JSON reads that list only other ids', () => {
    for (const s of [
      { json: '{"teams":[{"id":98},{"id":990}]}' },
      { json: ')]}\',\n{"teams":[{"id":98}]}' },
      { json: '{"id":98}\n{"id":990}\n', contentType: 'application/x-ndjson' },
    ])
      assert.equal(prgId('/teams/join', '/teams/99/', [listing(s)]), '99', JSON.stringify(s))
  })
})
