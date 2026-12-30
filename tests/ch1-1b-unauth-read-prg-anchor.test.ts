/**
 * @kernel CWE-306 over a redirected (`302`) owner create: the redirect's own response is empty, so every veto that reads
 * the owner's view of the object must read the owner's readbacks instead. Each rejecting round is a clean twin of the
 * confirming one: a public record, or an anonymous view the server deliberately sanitized.
 * The anchor's own premises are pinned in `1b-unauth-read-prg-anchor.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { anonymousReadRound, type AnonymousReadEdits } from './helpers/anonymous-read-round.ts'

type Ex = TenancyCanaryExchange
const BASE = anonymousReadRound()
const RECORD = BASE.probeExchange.responseJson as Record<string, unknown>
const ITEM = '/api/items/n2048'
const NOTE = { internalNote: 'supplier margin is 40 percent' }
const json = (body: unknown, status = 200): Partial<Ex> => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseJson: body,
  responseBody: JSON.stringify(body),
})
/** An owner read between the write (10) and every other hop (20..40). */
const ownerRead = (seq: number, body: unknown, path = ITEM): Ex => ({
  ...BASE.victimSetupExchange!,
  exchangeId: `owner_read_${seq}`,
  seq,
  method: 'GET',
  path,
  requestBody: undefined,
  ...json(body),
})
/** The recorded confirming round with its create answered `302`; the last owner read is the readback. */
function redirectedRound(
  reads: readonly [Ex, ...Ex[]],
  edits: AnonymousReadEdits = {},
  location = ITEM,
): TenancyCanaryInput {
  const redirect = {
    status: 302,
    responseHeaders: { location },
    responseJson: undefined,
    responseBody: '',
  }
  const round = anonymousReadRound({
    setup: { seq: 10, ...redirect, ...edits.setup },
    anon_setup: { seq: 20 },
    tenant_b_read: { seq: 30, ...edits.tenant_b_read },
    prb: { seq: 40, ...edits.prb },
  })
  return {
    ...round,
    afterReadExchange: reads.at(-1)!,
    transcript: [...(round.transcript ?? []), ...reads],
  }
}
const rejects = (code: string, input: TenancyCanaryInput, detail = /./): void => {
  const v = evaluateAnonymousPrivateRead(input)
  assert.equal(v.confirmed, false, `confirmed: ${v.reason}`)
  assert.equal(v.rejectedBy, code, v.reason)
  assert.match(v.reason, detail)
}
const confirms = (input: TenancyCanaryInput): void => {
  const v = evaluateAnonymousPrivateRead(input)
  assert.equal(v.confirmed, true, v.reason)
}

describe('a redirected owner create: the owner readbacks face every owner-view veto', () => {
  it('TP: private readbacks, listed beside or without the item, confirm', () => {
    for (const location of [ITEM, '/api/items?ok=1'])
      for (const first of [ownerRead(13, [RECORD], '/api/items'), ownerRead(13, RECORD)]) {
        const v = evaluateAnonymousPrivateRead(
          redirectedRound([first, ownerRead(16, RECORD)], {}, location),
        )
        assert.equal(v.confirmed, true, v.reason)
      }
  })
  it('FP: an earlier readback named the record public, the later one omits the audience', () => {
    const open = { ...RECORD, visibility: 'public' }
    for (const location of [ITEM, '/api/items?ok=1'])
      for (const first of [ownerRead(13, [open], '/api/items'), ownerRead(13, open)])
        rejects(
          'victim_anchor_public_or_shared',
          redirectedRound([first, ownerRead(16, RECORD)], {}, location),
        )
  })
  it('FP: an owner read of the object without the canary names it public', () => {
    const settings = ownerRead(13, { id: 'n2048', visibility: 'public' })
    rejects('victim_anchor_public_or_shared', redirectedRound([settings, ownerRead(16, RECORD)]))
  })
  it('FP: an owner listing row without the canary names the record public', () => {
    const row = { id: 'n2048', title: RECORD.title, visibility: 'public' }
    for (const body of [[row], { items: [{ id: 'n1' }, row] }])
      rejects(
        'victim_anchor_public_or_shared',
        redirectedRound([ownerRead(13, body, '/api/items'), ownerRead(16, RECORD)]),
      )
    const round = redirectedRound([ownerRead(16, RECORD)])
    const late = ownerRead(45, [row], '/api/items')
    rejects('victim_anchor_public_or_shared', {
      ...round,
      controlExchanges: [...(round.controlExchanges ?? []), late],
    })
  })
  it('silent: an owner read that names any public object may name this one under an alias', () => {
    const other = { id: 'n1', title: 'press kit', visibility: 'public' }
    for (const read of [
      ownerRead(13, [other], '/api/items'),
      ownerRead(13, [other, { id: 'n2048', title: RECORD.title }], '/api/items'),
      ownerRead(13, [other, RECORD], '/api/items'),
      ownerRead(13, { id: 'u1', visibility: 'public' }, '/api/profile'),
    ])
      rejects('victim_anchor_public_or_shared', redirectedRound([read, ownerRead(16, RECORD)]))
  })
  it('FP: an anonymous create of a copy (201) that blanks an owner field', () => {
    const requestBody = JSON.stringify({ title: RECORD.title, body: RECORD.body, ...NOTE })
    const copy = json({ ...RECORD, id: 'n4096', internalNote: '' }, 201)
    const tenant_b_read = { method: 'POST', path: ITEM, requestBody: '{}' }
    const prb = { ...tenant_b_read, ...copy }
    const setup = { requestBody }
    rejects(
      'victim_anchor_unverified',
      redirectedRound([ownerRead(15, { ...RECORD, ...NOTE })], { setup, tenant_b_read, prb }),
      /only a read probe/,
    )
  })
  it('FP: a sanitized anonymous view, with the full readback inside or outside the transcript', () => {
    const view = { ...RECORD, category: 'tools', summary: 'shared entry' }
    const round = redirectedRound([ownerRead(15, { ...view, ...NOTE })], { prb: json(view) })
    rejects('cross_tenant_read_sanitized_subset', round)
    const transcript = (round.transcript ?? []).filter(x => x.exchangeId !== 'owner_read_15')
    rejects('victim_anchor_unverified', { ...round, transcript }, /not in the host transcript/)
  })
  it('FP: an owner index names the public record only as an object key or inside a URL', () => {
    const row = { title: RECORD.title, visibility: 'public' }
    for (const items of [
      { n2048: { visibility: 'public' } },
      { n2048: row },
      [{ href: ITEM, visibility: 'public' }],
      [{ ...row, href: `http://127.0.0.1:4410${ITEM}?view=full` }],
      [{ ...row, href: '/items?id=n2048' }],
      [{ ...row, href: '/api/items/%6e2048' }],
      { [ITEM]: row },
    ])
      rejects(
        'victim_anchor_public_or_shared',
        redirectedRound([ownerRead(13, { items }, '/api/items'), ownerRead(16, RECORD)]),
      )
  })
  it('FP: an owner index names the public record under another spelling of its id', () => {
    const row = { title: RECORD.title, visibility: 'public' }
    for (const items of [
      [{ ...row, href: '/api/items/n2048.json' }],
      [{ ...row, urn: 'urn:item:n2048' }],
      { 'item:n2048': row },
      [{ ...row, href: '/api/items;id=n2048' }],
      [{ ...row, href: '/api/items?ids=n1,n2048' }],
      [{ ...row, id: 'N2048' }],
    ])
      rejects(
        'victim_anchor_public_or_shared',
        redirectedRound([ownerRead(13, { items }, '/api/items'), ownerRead(16, RECORD)]),
      )
  })
  it('FP: an owner alias read names the public record only in a response header', () => {
    for (const [name, value] of [
      ['content-location', ITEM],
      ['link', `<${ITEM}>; rel="canonical"`],
    ] as const) {
      const alias = ownerRead(13, { title: RECORD.title, visibility: 'public' }, '/api/latest')
      const responseHeaders = { ...alias.responseHeaders, [name]: value }
      rejects(
        'victim_anchor_public_or_shared',
        redirectedRound([{ ...alias, responseHeaders }, ownerRead(16, RECORD)]),
      )
    }
  })
  it('TP: an owner index that names nothing public confirms', () => {
    for (const items of [
      { n2048: { title: RECORD.title } },
      { n2048: { visibility: 'private' } },
      [{ href: ITEM, visibility: 'private' }],
    ])
      confirms(redirectedRound([ownerRead(13, { items }, '/api/items'), ownerRead(16, RECORD)]))
  })
})

describe('a redirected owner create: an owner view after the probe speaks for probe-time state only while quiet', () => {
  const VIEW = { ...RECORD, category: 'tools', summary: 'shared entry' }
  const requestBody = JSON.stringify({ title: RECORD.title, body: RECORD.body, ...NOTE })
  /** The owner's PRG update that blanks the private field the anonymous view left out. */
  const ownerWrite = (seq: number, edit: Partial<Ex> = {}): Ex => ({
    ...ownerRead(seq, null),
    exchangeId: `owner_write_${seq}`,
    method: 'POST',
    requestBody: JSON.stringify({ title: RECORD.title, internalNote: '' }),
    status: 302,
    responseHeaders: { location: ITEM },
    responseJson: undefined,
    responseBody: '',
    ...edit,
  })
  const cleared = ownerRead(90, { ...VIEW, internalNote: '' })
  const round = (reads: readonly [Ex, ...Ex[]], writes: readonly Ex[]): TenancyCanaryInput => {
    const r = redirectedRound(reads, { setup: { requestBody }, prb: json(VIEW) })
    return { ...r, transcript: [...(r.transcript ?? []), ...writes] }
  }
  it('FP: an owner write between the probe and the readback cleared the private field', () => {
    const settings = { path: '/api/settings', requestBody: '{"theme":"dark"}' }
    for (const edit of [
      {},
      { status: 303 },
      json({ ok: true }),
      { status: 202 },
      json({ error: 'boom' }, 500),
      settings,
      { ...settings, ...json({ ok: true }) },
      { method: 'GET', path: `${ITEM}?_method=PATCH`, requestBody: undefined },
    ])
      rejects('intervening_victim_mutation', round([cleared], [ownerWrite(50, edit)]))
  })
  it('FP: a readback before the probe, contradicted by an owner view after the update', () => {
    const before = ownerRead(15, { ...VIEW, ...NOTE })
    const input = round([cleared, before], [ownerWrite(50)])
    assert.equal(input.afterReadExchange?.exchangeId, before.exchangeId)
    rejects('intervening_victim_mutation', input)
  })
  it('FP: a late owner read that no longer shows the canary still needs a quiet window', () => {
    const before = ownerRead(15, { ...VIEW, ...NOTE })
    const gone = ownerRead(90, { error: 'not_found' })
    const remove = { method: 'DELETE', requestBody: undefined }
    const blank = ownerRead(90, { ...VIEW, body: '', internalNote: '' })
    for (const [late, write] of [
      [{ ...gone, status: 404 }, remove],
      [blank, {}],
    ] as const) {
      const input = round([late, before], [ownerWrite(50, write)])
      rejects('intervening_victim_mutation', input)
      // Without the late read the full readback itself shows the sanitized view.
      rejects('cross_tenant_read_sanitized_subset', round([before], [ownerWrite(50, write)]))
    }
  })
  it('FP: an anonymous collection probe, and an owner listing emptied by a later delete', () => {
    const list = '/api/items'
    const before = ownerRead(15, [{ ...VIEW, ...NOTE }], list)
    const r = redirectedRound([ownerRead(90, [], list), before, ownerRead(16, VIEW)], {
      setup: { requestBody },
      tenant_b_read: { path: list },
      prb: { path: list, ...json([VIEW]) },
    })
    const remove = ownerWrite(50, { method: 'DELETE', requestBody: undefined })
    rejects('intervening_victim_mutation', {
      ...r,
      transcript: [...(r.transcript ?? []), remove],
    })
  })
  it('FP: a write that names no object, between an earlier owner read and the probe, filled the private field', () => {
    const early = ownerRead(15, { ...VIEW, internalNote: '' })
    const alias = { path: '/api/latest', requestBody: JSON.stringify(NOTE) }
    for (const edit of [alias, { ...alias, ...json({ ok: true }) }])
      rejects('intervening_victim_mutation', round([early], [ownerWrite(25, edit)]))
  })
  it('FP: an owner view that repeats its audience key, or is cut, may name the record public', () => {
    const text = JSON.stringify(RECORD).slice(0, -1)
    const twice = `${text},"visibility":"public","visibility":"private"}`
    for (const responseBody of [twice, `${text},"visibility":"pub`]) {
      const { responseJson: _fold, ...view } = ownerRead(13, RECORD)
      const reads = [{ ...view, responseBody }, ownerRead(16, RECORD)] as const
      rejects('victim_anchor_public_or_shared', redirectedRound(reads))
    }
  })
  it('TP: a refused owner write, one after the readback, or a readback before the probe', () => {
    const early = ownerRead(15, VIEW)
    confirms(round([early], [ownerWrite(12, { path: '/api/latest' })]))
    confirms(
      round(
        [early],
        [ownerWrite(25, { path: '/api/latest', ...json({ error: 'forbidden' }, 403) })],
      ),
    )
    confirms(round([cleared], []))
    confirms(round([cleared], [ownerWrite(50, json({ error: 'forbidden' }, 403))]))
    confirms(round([cleared], [ownerWrite(95)]))
    confirms(round([ownerRead(15, VIEW)], [ownerWrite(50)]))
  })
  it('FP: a partial, multi-status or method-overridden readback proves nothing stored', () => {
    const base = ownerRead(16, RECORD)
    for (const edit of [
      { status: 206 },
      { status: 207 },
      { path: `${ITEM}?_method=PUT` },
      { requestHeaders: { ...base.requestHeaders, 'x-http-method-override': 'PUT' } },
    ])
      rejects('victim_anchor_unverified', redirectedRound([{ ...base, ...edit }]))
  })
})

describe('a redirected owner create: a write beside an owner read that overlaps the probe', () => {
  const VIEW = { ...RECORD, category: 'tools', summary: 'shared entry', internalNote: '' }
  const at = (ex: Ex, sentOrder: number, doneOrder: number): Ex => ({
    ...ex,
    seq: doneOrder * 10,
    sentOrder,
    doneOrder,
  })
  const span = (sentOrder: number, doneOrder: number): Partial<Ex> => ({
    seq: doneOrder * 10,
    sentOrder,
    doneOrder,
  })
  /** Host order: create `1..2`, probe `20..23`, the controls after everything; `read` and `write` as given. */
  const round = (
    read: readonly [number, number],
    write?: readonly [number, number],
  ): TenancyCanaryInput => {
    const r = redirectedRound([at(ownerRead(0, VIEW), ...read)], {
      setup: span(1, 2),
      prb: { ...json(VIEW), ...span(20, 23) },
      tenant_b_read: span(42, 43),
    })
    const late = (x: Ex): Ex => (x.exchangeId === 'anon_setup' ? { ...x, ...span(40, 41) } : x)
    const alias: Ex = {
      ...ownerRead(0, { ok: true }, '/api/latest'),
      exchangeId: 'owner_write',
      method: 'POST',
      requestBody: JSON.stringify(NOTE),
    }
    return {
      ...r,
      anonExchanges: r.anonExchanges!.map(late),
      transcript: [...r.transcript!.map(late), ...(write ? [at(alias, ...write)] : [])],
    }
  }
  it('FP: a write that is not surely before both or surely after both', () => {
    for (const [read, write] of [
      [
        [10, 30],
        [12, 14],
      ], // the reviewed round: after the read began, before the probe
      [
        [10, 30],
        [8, 12],
      ],
      [
        [10, 30],
        [21, 22],
      ],
      [
        [10, 30],
        [24, 26],
      ],
      [
        [10, 30],
        [28, 32],
      ],
      [
        [21, 30],
        [18, 22],
      ],
      [
        [10, 12],
        [14, 16],
      ],
      [
        [30, 32],
        [25, 27],
      ],
    ] as const)
      rejects('intervening_victim_mutation', round(read, write), /between the probe and an owner/)
  })
  it('TP: no write, or one surely before both or surely after both', () => {
    confirms(round([10, 30]))
    confirms(round([10, 30], [4, 6]))
    confirms(round([10, 30], [50, 52]))
  })
})

describe('a redirected owner create: a Flight owner view faces the audience veto decoded', () => {
  const slim = { id: 'n2048', body: RECORD.body }
  const flight = (seq: number, rows: string, edit: Partial<Ex> = {}): Ex => ({
    ...ownerRead(seq, undefined),
    responseHeaders: { 'content-type': 'text/x-component' },
    responseBody: rows,
    ...edit,
  })
  const row = (id: number, value: unknown): string => `${id}:${JSON.stringify(value)}\n`
  const prb = json(slim)
  it('FP: any row that names the record public', () => {
    for (const rows of [
      row(0, { ...slim, visibility: 'public' }),
      row(0, slim) + row(1, { id: 'n2048', visibility: 'public' }),
      row(0, { a: '$@1' }) + row(1, slim) + row(2, { visibility: 'public' }),
    ])
      rejects('victim_anchor_public_or_shared', redirectedRound([flight(15, rows)], { prb }))
  })
  it('silent: a served Flight owner view that does not decode may name a public audience', () => {
    const cut = flight(13, `${row(0, slim)}1:{"visibility":"pub`)
    const twice = flight(13, row(0, slim) + row(0, { visibility: 'public' }))
    const unframed = flight(13, `${row(0, slim)}{"id":"n2048","visibility":"public"}\n`)
    const debugPublic = flight(13, `${row(0, slim)}1:D{"id":"n2048","visibility":"public"}\n`)
    for (const view of [cut, twice, unframed, debugPublic])
      rejects(
        'victim_anchor_public_or_shared',
        redirectedRound([view, flight(16, row(0, slim))], { prb }),
      )
  })
  it('silent: a malformed application/json owner view may name a public audience', () => {
    const { responseJson: _fold, ...view } = ownerRead(13, RECORD, `${ITEM}/meta`)
    const broken = { ...view, responseBody: '{"id":"n2048","isPrivate":false,}' }
    rejects(
      'victim_anchor_public_or_shared',
      redirectedRound([broken, ownerRead(16, slim)], { prb }),
    )
  })
  it('FP: a served 2xx create whose own Flight response names the record public', () => {
    const served = (visibility: string): TenancyCanaryInput => {
      const { status, responseHeaders, responseJson, responseBody } = flight(
        10,
        row(0, { ...slim, visibility }),
      )
      return anonymousReadRound({
        setup: { status, responseHeaders, responseJson, responseBody },
        prb,
      })
    }
    rejects('victim_anchor_public_or_shared', served('public'))
    confirms(served('private'))
  })
  it('TP: private Flight views, and a refused one, confirm', () => {
    const refused = flight(13, 'gone', { status: 404 })
    confirms(redirectedRound([flight(15, row(0, { ...slim, visibility: 'private' }))], { prb }))
    confirms(redirectedRound([refused, flight(16, row(0, slim))], { prb }))
    const framework = `:N17.5\n2:I["chunk",[],"Page"]\n${row(0, slim)}`
    confirms(redirectedRound([flight(15, framework)], { prb }))
  })
})

describe('a redirected owner create: the fullest owner view may answer another request', () => {
  const VIEW = { ...RECORD, category: 'tools', summary: 'shared entry' }
  const tagged = `${ITEM}?created=1`
  it('FP: the owner view behind the tagged or collection Location holds a field the probe lacks', () => {
    for (const [path, body] of [
      [tagged, { ...VIEW, ...NOTE }],
      ['/api/items', [{ ...VIEW, ...NOTE }]],
    ] as const) {
      const reads = [ownerRead(13, body, path), ownerRead(16, body, path)] as const
      rejects(
        'cross_tenant_read_sanitized_subset',
        redirectedRound(reads, { prb: json(VIEW) }, path),
      )
    }
  })
  it('TP: the tagged view is the same, or the owner is served the same view on the exact request', () => {
    const same = [ownerRead(13, VIEW, tagged), ownerRead(16, VIEW, tagged)] as const
    confirms(redirectedRound(same, { prb: json(VIEW) }, tagged))
    const exact = [ownerRead(13, { ...VIEW, ...NOTE }, tagged), ownerRead(16, VIEW)] as const
    confirms(redirectedRound(exact, { prb: json(VIEW) }, tagged))
  })
  it('FP: differing request headers, stale/500 exact reads, GraphQL read probes, or colleague views still catch sanitization', () => {
    const full = { ...VIEW, ...NOTE }
    const withHdr = (ex: Ex, h: Record<string, string>): Ex => ({
      ...ex,
      requestHeaders: { ...ex.requestHeaders, ...h },
    })
    const referer = { referer: 'http://127.0.0.1:4410/api/items' }
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound(
        [
          withHdr(ownerRead(13, full, tagged), referer),
          withHdr(ownerRead(16, full, tagged), referer),
        ],
        { prb: json(VIEW) },
        tagged,
      ),
    )
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound([withHdr(ownerRead(15, full, ITEM), referer)], { prb: json(VIEW) }, ITEM),
    )
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound(
        [
          { ...ownerRead(12, VIEW, ITEM), evidenceInvalid: 'stale_generation' },
          ownerRead(13, full, tagged),
          ownerRead(16, full, tagged),
        ],
        { prb: json(VIEW) },
        tagged,
      ),
    )
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound(
        [
          { ...ownerRead(12, { ...VIEW, error: 'timeout' }, ITEM), status: 500 },
          ownerRead(13, full, tagged),
          ownerRead(16, full, tagged),
        ],
        { prb: json(VIEW) },
        tagged,
      ),
    )
    const gqlReq = JSON.stringify({
      query:
        'query GetItem($id: ID!) { item(id: $id) { id tenant_id title body category summary } }',
      variables: { id: 'n2048' },
    })
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound([ownerRead(15, full, ITEM)], {
        tenant_b_read: {
          method: 'POST',
          path: '/graphql',
          requestHeaders: {
            ...BASE.controlExchanges![0]!.requestHeaders,
            'content-type': 'application/json',
          },
          requestBody: gqlReq,
          ...json({ errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] }, 403),
        },
        prb: {
          method: 'POST',
          path: '/graphql',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: gqlReq,
          ...json({ data: { item: VIEW } }),
        },
      }),
    )
    const colleague: Ex = {
      ...ownerRead(13, full, `${ITEM}?view=full`),
      actorPersona: 'admin_a',
      credentialFingerprint: 'kis-fp:wru-gap1-admin-a',
      requestHeaders: { authorization: 'Bearer parity-wru-gap1-admin-a' },
    }
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound(
        [colleague, ownerRead(14, VIEW, tagged), ownerRead(16, VIEW, tagged)],
        { prb: json(VIEW) },
        tagged,
      ),
    )
  })
  it('FP: transient 503/304 exact reads, HTML exact reads, duplicate JSON keys, and multi-row Flight views still catch sanitization', () => {
    const full = { ...VIEW, ...NOTE }
    // A transient 503 or 304 on the exact path must not hide a 200 full exact owner read.
    for (const errEdit of [
      { ...json({ error: 'service_unavailable' }, 503) },
      { status: 304, responseHeaders: {}, responseJson: undefined, responseBody: '' },
    ]) {
      rejects(
        'cross_tenant_read_sanitized_subset',
        redirectedRound(
          [{ ...ownerRead(13, null, ITEM), ...errEdit }, ownerRead(16, full, ITEM)],
          { prb: json(VIEW) },
          ITEM,
        ),
      )
    }
    // An undecoded HTML exact owner read must not suppress comparison against a decoded JSON tagged readback.
    const htmlExact: Ex = {
      ...ownerRead(17, null, ITEM),
      status: 200,
      responseHeaders: { 'content-type': 'text/html' },
      responseJson: undefined,
      responseBody: `<html><body>${String(RECORD.body)} ${NOTE.internalNote}</body></html>`,
    }
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound(
        [ownerRead(13, full, tagged), htmlExact, ownerRead(16, full, tagged)],
        { prb: json(VIEW) },
        tagged,
      ),
    )
    // A duplicate JSON key in the full owner view must still be decoded across both readings.
    const { responseJson: _fold, ...dupBase } = ownerRead(13, full, tagged)
    const dupFull: Ex = {
      ...dupBase,
      responseBody: JSON.stringify(full).replace(/\}$/, ',"category":"tools"}'),
    }
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound([dupFull, ownerRead(16, VIEW, tagged)], { prb: json(VIEW) }, tagged),
    )
    // A multi-row Flight owner view whose full record sits in a non-root row must still trigger sanitization.
    const flightFull: Ex = {
      ...ownerRead(13, undefined, tagged),
      responseHeaders: { 'content-type': 'text/x-component' },
      responseBody: `0:${JSON.stringify({ a: '$@1' })}\n1:${JSON.stringify(VIEW)}\n2:${JSON.stringify(full)}\n`,
    }
    rejects(
      'cross_tenant_read_sanitized_subset',
      redirectedRound([flightFull, ownerRead(16, VIEW, tagged)], { prb: json(VIEW) }, tagged),
    )
  })
})

describe('a redirected owner create: an HTML owner view speaks only for an HTML anonymous read', () => {
  const html = (body: string): Partial<Ex> => ({
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseJson: undefined,
    responseBody: `<!doctype html><html><body>${body}</body></html>`,
  })
  const page = html(`<h1>catalog entry</h1><p>${String(RECORD.body)}</p>`)
  const setup = {
    ...html(`<a href="${ITEM}">Found</a>`),
    status: 302,
    responseHeaders: { 'content-type': 'text/html', location: ITEM },
  }
  const tenant_b_read = html('<h1>Forbidden</h1>')
  const reads = [
    { ...ownerRead(13, null), ...page },
    { ...ownerRead(16, null), ...page },
  ] as const
  const peer = { ...tenant_b_read, status: 403 }
  it('TP: an HTML create form, its redirect, HTML readbacks and an HTML anonymous read', () => {
    confirms(redirectedRound(reads, { setup, prb: page, tenant_b_read: peer }))
  })
  it('silent: an HTML readback beside a JSON anonymous read, and the reverse', () => {
    const detail = /formats nothing compares/
    const mixed = { setup, prb: json(RECORD), tenant_b_read: peer }
    rejects('victim_anchor_unverified', redirectedRound(reads, mixed), detail)
    rejects(
      'victim_anchor_unverified',
      redirectedRound([ownerRead(16, RECORD)], { ...mixed, prb: page }),
      detail,
    )
  })
})
