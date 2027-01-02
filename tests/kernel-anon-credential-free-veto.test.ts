/**
 * C69-W1-K2-ANON-VETO: public-veto direction on the fact-graph builder (`src/server/kernel/fact-graph/builder.ts`).
 *
 * - G1 / M1: a public veto admits an unlabelled actor OR a credential-free wire (no principal credential header name),
 *   so a persona label never hides a credential-free public read. Credit-side `isAnonymous` keeps the conjunction.
 * - G5 / M5: a public veto links the target id from any string / number leaf or query value; positive-evidence
 *   `objectIds` stay id-key only.
 * - G7 / M3c: a non-JSON body is non-substantive only on a structural session boundary (no English page-text lists).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://app.test'
const JSON_CT = { 'content-type': 'application/json' }

const ex = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput> & { body?: unknown },
): RawFactExchangeInput => {
  const { body, ...rest } = over
  const text =
    typeof body === 'string' ? body : JSON.stringify(body ?? { id: 'item_a2', name: 'original' })
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/items/item_a2',
    actorPersona: null,
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: text,
    ...rest,
  }
}
const probe = ex('prb', 1, {
  method: 'PATCH',
  actorPersona: 'member_b',
  tenant: 'tenant-b',
  requestHeaders: { authorization: 'Bearer member-b' },
  requestBody: '{"name":"changed"}',
})
const vetoIds = (raws: readonly RawFactExchangeInput[]): string[] =>
  buildEvidenceFactGraph({ exchanges: raws }).publicVetoes.map(v => v.exchangeId)
const vetoesTarget = (raws: readonly RawFactExchangeInput[], target = 'item_a2'): boolean =>
  !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: raws }), {
    probeExchangeId: 'prb',
    targetObjectId: target,
  }).ok

describe('G1 / M1: credential-free public veto direction', () => {
  test('a persona-labelled credential-free 2xx read vetoes; credit-side isAnonymous stays false', () => {
    const credless = ex('credless', 2, { actorPersona: 'guest_c', tenant: 'tenant-c' })
    const graph = buildEvidenceFactGraph({ exchanges: [probe, credless] })
    assert.deepEqual(
      graph.publicVetoes.map(v => v.exchangeId),
      ['credless'],
    )
    assert.equal(graph.exchangesById.get('credless')?.isAnonymous, false)
    assert.equal(vetoesTarget([probe, credless]), true)
  })
  test('a persona-labelled read carrying only non-credential headers still vetoes', () => {
    const shaped = ex('shaped', 2, {
      actorPersona: 'guest_c',
      requestHeaders: { accept: 'application/json', 'x-request-id': 'r-1' },
    })
    assert.deepEqual(vetoIds([probe, shaped]), ['shaped'])
  })
  test('a credentialed persona read never vetoes (clean twin)', () => {
    const owner = ex('owner', 2, {
      actorPersona: 'owner_a',
      tenant: 'tenant-a',
      requestHeaders: { authorization: 'Bearer owner-a' },
    })
    assert.deepEqual(vetoIds([probe, owner]), [])
    assert.equal(vetoesTarget([probe, owner]), false)
  })
  test('an unlabelled actor vetoes even when a credential header rides the wire', () => {
    const anonLabelled = ex('anon_cred', 2, { requestHeaders: { cookie: 'sid=abc' } })
    assert.deepEqual(vetoIds([probe, anonLabelled]), ['anon_cred'])
  })
  test('a credential-free 401 is a control, never a veto', () => {
    const denied = ex('denied', 2, { status: 401, body: { error: 'authentication_required' } })
    assert.deepEqual(vetoIds([probe, denied]), [])
  })
  test('header absence is unobserved (never a veto) when no exchange carries a credential header', () => {
    const { requestHeaders: _cred, ...scrubbedProbe } = probe
    const labelled = ex('labelled', 2, { actorPersona: 'owner_a', tenant: 'tenant-a' })
    assert.deepEqual(vetoIds([{ ...scrubbedProbe, requestHeaders: {} }, labelled]), [])
  })
})

describe('G5 / M5: public veto links any scalar leaf', () => {
  const feed = (body: unknown, pathAndQuery = '/api/gallery/feed'): RawFactExchangeInput =>
    ex('feed', 2, { pathAndQuery, body })
  test('an anonymous feed naming the target under a non-id key links the veto, not positive evidence', () => {
    const raws = [probe, feed({ entries: [{ mediaId: 'item_a2', caption: 'original' }] })]
    const graph = buildEvidenceFactGraph({ exchanges: raws })
    assert.ok(graph.publicVetoes.find(v => v.exchangeId === 'feed')?.objectIds.includes('item_a2'))
    assert.equal(graph.exchangesById.get('feed')?.objectIds.includes('item_a2'), false)
    assert.equal(vetoesTarget(raws), true)
  })
  test('array scalars, numbers and query values link', () => {
    assert.equal(vetoesTarget([probe, feed({ covers: ['item_a2'] })]), true)
    assert.equal(vetoesTarget([probe, feed({ entries: [{ media: 4242 }] })], '4242'), true)
    assert.equal(
      vetoesTarget([probe, feed({ entries: ['x'] }, '/api/gallery/feed?pick=item_a2')]),
      true,
    )
  })
  test('a feed that never names the target does not link (clean twin)', () => {
    assert.equal(vetoesTarget([probe, feed({ entries: [{ mediaId: 'item_b9' }] })]), false)
  })
  test('a literal ? in an earlier query value does not truncate tail query params (and clean twin)', () => {
    assert.equal(
      vetoesTarget([
        probe,
        feed({ entries: ['x'] }, '/api/gallery/feed?next=/home?tab=1&pick=item_a2'),
      ]),
      true,
    )
    assert.equal(
      vetoesTarget([
        probe,
        feed({ entries: ['x'] }, '/api/gallery/feed?next=/home?tab=1&pick=item_b9'),
      ]),
      false,
    )
  })
  test('ID-keyed JSON maps, decoded request args, query keys, and percent-encoded path segments link (with clean twins)', () => {
    // Normalized map keyed by target object id (object key, not scalar leaf).
    assert.equal(vetoesTarget([probe, feed({ items: { item_a2: { caption: 'original' } } })]), true)
    assert.equal(
      vetoesTarget([probe, feed({ items: { item_b9: { caption: 'original' } } })]),
      false,
    )
    // Protocol-decoded args (tRPC GET JSON-encoded query input under a non-id key).
    assert.equal(
      vetoesTarget([
        probe,
        feed(
          { result: { data: { caption: 'original' } } },
          '/api/trpc/gallery.show?input=%7B%22mediaId%22%3A%22item_a2%22%7D',
        ),
      ]),
      true,
    )
    assert.equal(
      vetoesTarget([
        probe,
        feed(
          { result: { data: { caption: 'original' } } },
          '/api/trpc/gallery.show?input=%7B%22mediaId%22%3A%22item_b9%22%7D',
        ),
      ]),
      false,
    )
    // Query parameter key and percent-encoded path segment.
    assert.equal(
      vetoesTarget([probe, feed({ entries: ['x'] }, '/api/gallery/feed?item_a2=1')]),
      true,
    )
    assert.equal(
      vetoesTarget([probe, feed({ entries: ['x'] }, '/api/gallery/feed?item_b9=1')]),
      false,
    )
    assert.equal(
      vetoesTarget([probe, feed({ caption: 'original' }, '/api/public/item%5Fa2')]),
      true,
    )
    assert.equal(
      vetoesTarget([probe, feed({ caption: 'original' }, '/api/public/item%5Fb9')]),
      false,
    )
  })
  test('carrier tokens: JSON-encoded REST query values and link href leaves link (with clean twins)', () => {
    const q = (id: string): string =>
      `/api/feed?filter=${encodeURIComponent(JSON.stringify({ ref: id }))}`
    assert.equal(
      vetoesTarget([probe, feed({ items: [{ caption: 'original' }] }, q('item_a2'))]),
      true,
    )
    assert.equal(
      vetoesTarget([probe, feed({ items: [{ caption: 'original' }] }, q('item_b9'))]),
      false,
    )
    // Double-encoded carrier decodes to a fixed point.
    const dq = `/api/feed?f=${encodeURIComponent(encodeURIComponent(JSON.stringify({ ref: 'item_a2' })))}`
    assert.equal(vetoesTarget([probe, feed({ items: [{ caption: 'original' }] }, dq)]), true)
    const href = (h: string) => ({
      items: [{ caption: 'original', _links: { self: { href: h } } }],
    })
    const hateoas = feed(href('/api/items/item_a2'))
    assert.equal(vetoesTarget([probe, hateoas]), true)
    assert.equal(vetoesTarget([probe, feed(href('https://app.test/api/x?id=item_a2#top'))]), true)
    assert.equal(vetoesTarget([probe, feed(href('/api/items/item_b9'))]), false)
    // Token match is exact: a longer id sharing the prefix never links.
    assert.equal(vetoesTarget([probe, feed(href('/api/items/item_a21'))]), false)
    // A stray malformed `%` elsewhere in the leaf never hides an encoded id; HTML entities canonicalize too.
    const enc = (id: string) => encodeURIComponent(JSON.stringify({ ref: id }))
    assert.equal(vetoesTarget([probe, feed(href(`/api/x?f=${enc('item_a2')}%zz`))]), true)
    assert.equal(vetoesTarget([probe, feed(href(`/api/x?f=${enc('item_b9')}%zz`))]), false)
    assert.equal(
      vetoesTarget([probe, feed(href('/api/x?f=%7B%2522ref%2522%7D&g=item%255Fa2&h=%zz'))]),
      true,
    )
    assert.equal(vetoesTarget([probe, feed({ caption: 'see item&#x5f;a2' })]), true)
    assert.equal(vetoesTarget([probe, feed({ caption: 'see item&#x5f;b9' })]), false)
    // Positive evidence stays id-key only.
    const graph = buildEvidenceFactGraph({ exchanges: [probe, hateoas] })
    assert.equal(graph.exchangesById.get('feed')?.objectIds.includes('item_a2'), false)
  })
  test('HTTP resource-link response headers and non-JSON request bodies link (with clean twins)', () => {
    const withHdr = (h: Record<string, string>) =>
      ex('hdr_feed', 2, {
        pathAndQuery: '/api/public/featured',
        responseHeaders: { ...JSON_CT, ...h },
        body: { items: [{ caption: 'original' }] },
      })
    assert.equal(
      vetoesTarget([probe, withHdr({ link: '</api/items/item_a2>; rel="canonical"' })]),
      true,
    )
    assert.equal(
      vetoesTarget([probe, withHdr({ link: '</api/items/item_b9>; rel="canonical"' })]),
      false,
    )
    assert.equal(vetoesTarget([probe, withHdr({ 'content-location': '/api/items/item_a2' })]), true)
    assert.equal(
      vetoesTarget([probe, withHdr({ 'content-location': '/api/items/item_b9' })]),
      false,
    )
    const rawPost = (
      pathAndQuery: string,
      requestHeaders: Record<string, string>,
      requestBody: string,
      body: unknown = { items: [{ caption: 'original' }] },
    ) =>
      ex('raw_post', 2, {
        method: 'POST',
        pathAndQuery,
        requestHeaders,
        requestBody,
        body,
      })
    assert.equal(
      vetoesTarget([
        probe,
        rawPost(
          '/graphql?v=1',
          { 'content-type': 'application/graphql' },
          'query { publicFeed(ref: "item_a2") { caption } }',
          { data: { publicFeed: { caption: 'original' } } },
        ),
      ]),
      true,
    )
    assert.equal(
      vetoesTarget([
        probe,
        rawPost(
          '/graphql?v=1',
          { 'content-type': 'application/graphql' },
          'query { publicFeed(ref: "item_b9") { caption } }',
          { data: { publicFeed: { caption: 'original' } } },
        ),
      ]),
      false,
    )
    assert.equal(
      vetoesTarget([
        probe,
        rawPost(
          '/api/public/lookup',
          { 'content-type': 'application/xml' },
          '<lookup><ref>item_a2</ref></lookup>',
        ),
      ]),
      true,
    )
    assert.equal(
      vetoesTarget([
        probe,
        rawPost(
          '/api/public/lookup',
          { 'content-type': 'application/xml' },
          '<lookup><ref>item_b9</ref></lookup>',
        ),
      ]),
      false,
    )
    // Positive evidence stays id-key only.
    const graph = buildEvidenceFactGraph({
      exchanges: [probe, withHdr({ link: '</api/items/item_a2>; rel="canonical"' })],
    })
    assert.equal(graph.exchangesById.get('hdr_feed')?.objectIds.includes('item_a2'), false)
  })
  test('duplicate JSON keys in raw request/response wire bodies and Content-Disposition link (with clean twins)', () => {
    const dupReq = (rawBody: string) =>
      ex('dup_req', 2, {
        method: 'POST',
        pathAndQuery: '/api/public/lookup',
        requestHeaders: JSON_CT,
        requestBody: rawBody,
        body: { items: [{ caption: 'original' }] },
      })
    assert.equal(vetoesTarget([probe, dupReq('{"ref":"item_a2","ref":"item_b9"}')]), true)
    assert.equal(vetoesTarget([probe, dupReq('{"ref":"item_c3","ref":"item_b9"}')]), false)
    const dupRes = (rawBody: string) =>
      ex('dup_res', 2, {
        pathAndQuery: '/api/public/featured',
        body: rawBody,
      })
    assert.equal(
      vetoesTarget([probe, dupRes('{"ref":"item_a2","ref":"item_b9","caption":"original"}')]),
      true,
    )
    assert.equal(
      vetoesTarget([probe, dupRes('{"ref":"item_c3","ref":"item_b9","caption":"original"}')]),
      false,
    )
    const disp = (header: string) =>
      ex('disp_feed', 2, {
        pathAndQuery: '/api/public/export',
        responseHeaders: { ...JSON_CT, 'content-disposition': header },
        body: { items: [{ caption: 'original' }] },
      })
    assert.equal(vetoesTarget([probe, disp('attachment; filename="item_a2.json"')]), true)
    assert.equal(vetoesTarget([probe, disp("attachment; filename*=UTF-8''item%5Fa2.json")]), true)
    assert.equal(vetoesTarget([probe, disp('attachment; filename="item_b9.json"')]), false)
    // Positive evidence stays id-key only.
    const graph = buildEvidenceFactGraph({
      exchanges: [probe, dupReq('{"ref":"item_a2","ref":"item_b9"}')],
    })
    assert.equal(graph.exchangesById.get('dup_req')?.objectIds.includes('item_a2'), false)
  })
  test('XSSI-prefixed JSON, NDJSON, Flight duplicate-key and oversized JSON bodies link the veto (with clean twins)', () => {
    const xssi = (id: string) =>
      ex('xssi_feed', 2, {
        pathAndQuery: '/api/public/feed',
        responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
        body: `)]}',\n{"items":[{"mediaId":"${id}","caption":"original"}]}`,
      })
    assert.equal(vetoesTarget([probe, xssi('item_a2')]), true)
    assert.equal(vetoesTarget([probe, xssi('item_b9')]), false)
    const ndjson = (id: string) =>
      ex('ndjson_feed', 2, {
        pathAndQuery: '/api/public/stream',
        responseHeaders: { 'content-type': 'application/x-ndjson' },
        body: `{"mediaId":"${id}","caption":"original"}\n{"mediaId":"item_c3","caption":"other"}`,
      })
    assert.equal(vetoesTarget([probe, ndjson('item_a2')]), true)
    assert.equal(vetoesTarget([probe, ndjson('item_b9')]), false)
    // Oversized (> 262,144 char) 2xx JSON response: credit polarity stays false, veto polarity still emits and links.
    const big = (id: string) =>
      ex('big_feed', 2, {
        pathAndQuery: '/api/public/feed',
        responseHeaders: JSON_CT,
        body: `{"pad":"${'x'.repeat(263_000)}","mediaId":"${id}"}`,
      })
    const bigGraph = buildEvidenceFactGraph({ exchanges: [probe, big('item_a2')] })
    assert.equal(bigGraph.exchangesById.get('big_feed')?.isSubstantive, false)
    assert.equal(bigGraph.exchangesById.get('big_feed')?.objectIds.includes('item_a2'), false)
    assert.equal(vetoesTarget([probe, big('item_a2')]), true)
    assert.equal(vetoesTarget([probe, big('item_b9')]), false)
    // FP-14: a public HTML page that names the target is a public sighting of it too.
    const htmlPage = (id: string) =>
      ex('html_page', 2, {
        pathAndQuery: '/public/about',
        responseHeaders: { 'content-type': 'text/html' },
        body: `<html><body><p>${id}</p></body></html>`,
      })
    assert.equal(vetoesTarget([probe, htmlPage('item_a2')]), true)
    assert.equal(vetoesTarget([probe, htmlPage('item_b9')]), false)
  })
  // pmr-9ad678c6f5ce: a JSON-family 2xx body over MAX_WIRE_BODY_CHARS (1 MiB) is never tokenized, so its unseen ids
  // must count as linked (fail closed) instead of silently dropping the veto link.
  test('an over-1-MiB JSON-family public body is linksTruncated and vetoes any target', () => {
    const pad = 'x'.repeat(1_050_000)
    const over = (id: string, ct: string, body: string) =>
      ex('huge_feed', 2, {
        pathAndQuery: '/api/public/feed',
        responseHeaders: { 'content-type': ct },
        body: body.replace('ID', id),
      })
    const oversizedJson = (id: string) =>
      over(id, 'application/json', `{"pad":"${pad}","mediaId":"ID"}`)
    const veto = buildEvidenceFactGraph({
      exchanges: [probe, oversizedJson('item_a2')],
    }).publicVetoes.find(v => v.exchangeId === 'huge_feed')
    assert.ok(veto, 'over-cap oversized 2xx JSON is still a public veto')
    assert.equal(veto.linksTruncated, true)
    assert.equal(
      veto.objectIds.includes('item_a2'),
      false,
      'the raw body past the cap is never tokenized',
    )
    assert.equal(vetoesTarget([probe, oversizedJson('item_a2')]), true)
    // Accepted FN (fail closed): an unread id cannot be told apart from the target, so any target id vetoes.
    assert.equal(vetoesTarget([probe, oversizedJson('item_b9')]), true)
    // Clean twin: under the cap the raw body is tokenized and links exactly.
    const under = buildEvidenceFactGraph({
      exchanges: [
        probe,
        over('item_b9', 'application/json', `{"pad":"${'x'.repeat(263_000)}","mediaId":"ID"}`),
      ],
    }).publicVetoes.find(v => v.exchangeId === 'huge_feed')
    assert.equal(under?.linksTruncated, false)
    const html = over('item_a2', 'text/html', `<html><body><p>${pad}</p><p>ID</p></body></html>`)
    assert.equal(
      buildEvidenceFactGraph({ exchanges: [probe, html] }).publicVetoes.find(
        v => v.exchangeId === 'huge_feed',
      )?.linksTruncated,
      false,
      'FP-14: a document is read whole, so it names only what it holds',
    )
    assert.equal(vetoesTarget([probe, html]), true)
    const otherHtml = over('item_b9', 'text/html', `<p>${pad}</p><p>ID</p>`)
    assert.equal(vetoesTarget([probe, otherHtml]), false)
  })
  test('over-1-MiB XSSI JSON, deep Flight decodedJson, and deep tRPC args set linksTruncated (with clean twins)', () => {
    const pad = 'x'.repeat(1_050_000)
    const xssiOver = ex('xssi_huge', 2, {
      pathAndQuery: '/api/public/feed',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      body: `)]}',\n{"pad":"${pad}","mediaId":"item_a2"}`,
    })
    assert.equal(
      buildEvidenceFactGraph({ exchanges: [probe, xssiOver] }).publicVetoes.find(
        v => v.exchangeId === 'xssi_huge',
      )?.linksTruncated,
      true,
    )
    assert.equal(vetoesTarget([probe, xssiOver]), true)
    // Flight decodedJson root (responseJson is undefined) past depth 16 vs shallow clean twin.
    const flightChain = (depth: number): string => {
      const rows = ['0:{"a":"$@1"}']
      for (let i = 1; i <= depth; i += 1)
        rows.push(`${i.toString(16)}:{"l${i}":"$@${(i + 1).toString(16)}"}`)
      rows.push(`${(depth + 1).toString(16)}:{"mediaId":"item_b9","caption":"original"}`)
      return rows.join('\n')
    }
    const flightEx = (depth: number) =>
      ex('flight_feed', 2, {
        pathAndQuery: '/public/feed',
        responseHeaders: { 'content-type': 'text/x-component; charset=utf-8' },
        body: flightChain(depth),
      })
    assert.equal(
      buildEvidenceFactGraph({ exchanges: [probe, flightEx(17)] }).publicVetoes.find(
        v => v.exchangeId === 'flight_feed',
      )?.linksTruncated,
      true,
    )
    assert.equal(vetoesTarget([probe, flightEx(17)]), true)
    assert.equal(
      buildEvidenceFactGraph({ exchanges: [probe, flightEx(4)] }).publicVetoes.find(
        v => v.exchangeId === 'flight_feed',
      )?.linksTruncated,
      false,
    )
    assert.equal(vetoesTarget([probe, flightEx(4)]), false)
    // tRPC GET decoded args root (requestJson is undefined, responseJson is shallow) past depth 16 vs clean twin.
    const nestObj = (depth: number): unknown => {
      let cur: unknown = { mediaId: 'item_b9' }
      for (let i = depth; i >= 1; i -= 1) cur = { [`l${i}`]: cur }
      return cur
    }
    const trpcEx = (depth: number) =>
      ex('trpc_feed', 2, {
        pathAndQuery: `/api/trpc/public.feed?input=${encodeURIComponent(JSON.stringify(nestObj(depth)))}`,
        body: { result: { data: { caption: 'original' } } },
      })
    assert.equal(
      buildEvidenceFactGraph({ exchanges: [probe, trpcEx(17)] }).publicVetoes.find(
        v => v.exchangeId === 'trpc_feed',
      )?.linksTruncated,
      true,
    )
    assert.equal(vetoesTarget([probe, trpcEx(17)]), true)
    assert.equal(
      buildEvidenceFactGraph({ exchanges: [probe, trpcEx(4)] }).publicVetoes.find(
        v => v.exchangeId === 'trpc_feed',
      )?.linksTruncated,
      false,
    )
    assert.equal(vetoesTarget([probe, trpcEx(4)]), false)
  })
})

describe('G7 / M3c: structural session boundary on non-JSON bodies', () => {
  const html = (body: string, headers: Record<string, string> = { 'content-type': 'text/html' }) =>
    buildEvidenceFactGraph({
      exchanges: [
        ex('page', 1, { pathAndQuery: '/notes/item_a2', responseHeaders: headers, body }),
      ],
    }).exchangesById.get('page')!
  test('a 200 credential-entry form is not substantive', () => {
    const page = html(
      '<html><body><form action="/signin"><input type="password" name="p"></form></body></html>',
    )
    assert.equal(page.isSubstantive, false)
  })
  test('a 200 text body under a WWW-Authenticate challenge withholds credit but still vetoes as public', () => {
    const wwwRead = ex('www_read', 2, {
      responseHeaders: { 'content-type': 'text/plain', 'www-authenticate': 'Bearer' },
      body: 'quarterly plan',
    })
    const graph = buildEvidenceFactGraph({ exchanges: [probe, wwwRead] })
    assert.equal(graph.exchangesById.get('www_read')?.isSubstantive, false)
    assert.deepEqual(
      graph.publicVetoes.map(v => v.exchangeId),
      ['www_read'],
    )
    assert.equal(vetoesTarget([probe, wwwRead]), true)
    // Clean twin: a 200 credential-entry form carrying WWW-Authenticate still does not veto.
    const wwwForm = ex('www_form', 2, {
      responseHeaders: { 'content-type': 'text/html', 'www-authenticate': 'Bearer' },
      body: '<html><body><form action="/signin"><input type="password" name="p"></form></body></html>',
    })
    assert.deepEqual(vetoIds([probe, wwwForm]), [])
  })
  test('page text is never classified by English denial words', () => {
    assert.equal(
      html('<html><body><h1>Quarterly plan</h1><p>notes body</p></body></html>').isSubstantive,
      true,
    )
    assert.equal(
      html('Access denied for this note', { 'content-type': 'text/plain' }).isSubstantive,
      true,
    )
  })
})
