/**
 * ADT-C Part 2 (ADT-C-PART2-KERNEL-DECODED-PARAM-PLANE): `boolean-differential` and `self-role-grant` read every
 * query / form parameter through the one `core/http/decoded-param-plane.ts` `DecodedParamPlane`.
 *
 * Defensive QA verification only. A repeated key (after percent-decoding and case folding) is
 * `ambiguous_duplicate_key` and never folds last-wins into a confirmed finding; a malformed `%` escape is unreadable
 * (never its raw spelling, so two spellings of one raw value cannot alias once re-encoded). Clean unique
 * percent-encoded keys decode and keep confirming (0 FP, no TP loss).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import {
  type BooleanDifferentialArm,
  verifyBooleanTriangleBinding,
} from '../src/server/proof-kernel/boolean-differential.ts'

const arm = (pathAndQuery: string, body?: string): BooleanDifferentialArm =>
  body === undefined
    ? { status: 200, method: 'GET', pathAndQuery }
    : {
        status: 200,
        method: 'POST',
        pathAndQuery,
        requestBody: body,
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      }
const T = encodeURIComponent('1 AND 1=1')
const F = encodeURIComponent('1 AND 1=2')
/** Triangle over the query (`q`) or the form body (`f`) plane; `{}` marks the injected value. */
function triangle(plane: 'q' | 'f', base: string, a: string, b: string, param = 'id') {
  const mk = (t: string) => (plane === 'q' ? arm(`/api/catalog?${t}`) : arm('/api/catalog', t))
  return verifyBooleanTriangleBinding({ baseline: mk(base), armA: mk(a), armB: mk(b), param })
}

describe('decoded param plane: boolean-differential', () => {
  it('a percent-encoded or case-folded duplicate of the named key fails closed (query and form)', () => {
    for (const plane of ['q', 'f'] as const) {
      for (const dup of ['%69%64=1&', 'ID=1&', '%49%64=1&']) {
        const r = triangle(plane, `${dup}id=1`, `${dup}id=${T}`, `${dup}id=${F}`)
        assert.equal(r.ok, false, `${plane} ${dup}`)
        assert.equal(r.code, 'base_binding', `${plane} ${dup}`)
      }
      const role = triangle(
        plane,
        '%72%6f%6c%65=user&role=1',
        `%72%6f%6c%65=user&role=${T}`,
        `%72%6f%6c%65=user&role=${F}`,
        'role',
      )
      assert.equal(role.ok, false, plane)
    }
  })

  it('a malformed escape never aliases its re-encoded spelling in the request shape (query and form)', () => {
    for (const plane of ['q', 'f'] as const) {
      const r = triangle(plane, 'id=1&tag=%25zz', `id=${T}&tag=%25zz`, `id=${F}&tag=%zz`)
      assert.equal(r.ok, false, plane)
      assert.equal(r.code, 'shape', plane)
    }
  })

  it('a malformed escape in the injected value is unreadable, never its raw spelling', () => {
    for (const plane of ['q', 'f'] as const) {
      const r = triangle(plane, 'id=1%zz', `id=${T}%zz`, `id=${F}%zz`)
      assert.equal(r.ok, false, plane)
    }
  })

  it('a query `+` never aliases `%2B` or `%20` in the request shape (both `+` readings shape)', () => {
    for (const other of ['in%2Bstock', 'in%20stock']) {
      const r = triangle('q', 'id=1&tag=in+stock', `id=${T}&tag=in+stock`, `id=${F}&tag=${other}`)
      assert.equal(r.ok, false, other)
      assert.equal(r.code, 'shape', other)
    }
    const clean = triangle('q', 'id=1&tag=in+stock', `id=${T}&tag=in+stock`, `id=${F}&tag=in+stock`)
    assert.equal(clean.ok, true, String(clean.reason))
    const plus = (v: string) => v.replaceAll('%20', '+')
    const spaced = triangle('q', 'id=1', `id=${plus(T)}`, `id=${plus(F)}`)
    assert.equal(spaced.ok, true, String(spaced.reason))
  })

  it('case-variant repeated keys never reorder into one shape, and form `+` never aliases `%20` / `%2B`', () => {
    for (const plane of ['q', 'f'] as const) {
      const reorder = triangle(
        plane,
        'id=1&TAG=in&tag=out',
        `id=${T}&TAG=in&tag=out`,
        `id=${F}&tag=out&TAG=in`,
      )
      assert.equal(reorder.ok, false, `${plane} TAG/tag reorder`)
      assert.equal(reorder.code, 'shape', `${plane} TAG/tag reorder`)
      const distinct = triangle(
        plane,
        'id=1&Alpha=in&beta=out',
        `id=${T}&Alpha=in&beta=out`,
        `id=${F}&beta=out&Alpha=in`,
      )
      assert.equal(distinct.ok, true, `${plane} distinct-case reorder: ${distinct.reason}`)
    }
    for (const other of ['in%20stock', 'in%2Bstock']) {
      const alias = triangle(
        'f',
        'id=1&tag=in+stock',
        `id=${T}&tag=in+stock`,
        `id=${F}&tag=${other}`,
      )
      assert.equal(alias.ok, false, `form + vs ${other}`)
      assert.equal(alias.code, 'shape', `form + vs ${other}`)
    }
    const plusKeyReorder = triangle(
      'f',
      'id=1&a+b=1&a%2Bb=2',
      `id=${T}&a+b=1&a%2Bb=2`,
      `id=${F}&a%2Bb=2&a+b=1`,
    )
    assert.equal(plusKeyReorder.ok, false, 'form a+b / a%2Bb reorder')
    assert.equal(plusKeyReorder.code, 'shape', 'form a+b / a%2Bb reorder')
  })

  it('RFC 3986 plus-key duplicates on the injected param and asymmetric +/%20 injected values fail closed', () => {
    for (const plane of ['q', 'f'] as const) {
      const plusKeyDup = triangle(
        plane,
        'a%2Bb=1&a+b=allow',
        `a%2Bb=${T}&a+b=allow`,
        `a+b=allow&a%2Bb=${F}`,
        'a+b',
      )
      assert.equal(plusKeyDup.ok, false, `${plane} a+b dup reorder`)
      assert.equal(plusKeyDup.code, 'base_binding', `${plane} a+b dup reorder`)
      const asymPlus = triangle(plane, 'id=1', `id=${T}`, `id=${F.replaceAll('%20', '+')}`)
      assert.equal(asymPlus.ok, false, `${plane} %20 vs +`)
      assert.equal(asymPlus.code, 'shape', `${plane} %20 vs +`)
      const mixedPos = triangle(
        plane,
        'id=1',
        `id=${T.replace('%20', '+')}`,
        `id=${F.replace('%20AND%20', '%20AND+')}`,
      )
      assert.equal(mixedPos.ok, false, `${plane} mixed +/%20 position`)
      assert.equal(mixedPos.code, 'shape', `${plane} mixed +/%20 position`)
      const basePlusMismatch = triangle(
        plane,
        'q=blue%20book',
        `q=blue+book+${encodeURIComponent('AND 1=1').replaceAll('%20', '+')}`,
        `q=blue+book+${encodeURIComponent('AND 1=2').replaceAll('%20', '+')}`,
        'q',
      )
      assert.equal(basePlusMismatch.ok, false, `${plane} base %20 vs arm +`)
      assert.equal(basePlusMismatch.code, 'shape', `${plane} base %20 vs arm +`)
      const consistentPlus = triangle(
        plane,
        'q=blue+book',
        `q=blue+book+${encodeURIComponent('AND 1=1').replaceAll('%20', '+')}`,
        `q=blue+book+${encodeURIComponent('AND 1=2').replaceAll('%20', '+')}`,
        'q',
      )
      assert.equal(consistentPlus.ok, true, `${plane} consistent +: ${consistentPlus.reason}`)
    }
    const crossPlane = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog?a%2Bb=1', 'a+b=allow'),
      armA: arm(`/api/catalog?a%2Bb=${T}`, 'a+b=allow'),
      armB: arm(`/api/catalog?a%2Bb=${F}`, 'a+b=allow'),
      param: 'a+b',
    })
    assert.equal(crossPlane.ok, false, 'cross-plane a%2Bb + a+b')
    assert.equal(crossPlane.code, 'base_binding', 'cross-plane a%2Bb + a+b')
  })

  it('leading-? non-injected reorders, %3F aliases, and leading-? injected-key duplicates fail closed (query and form)', () => {
    for (const plane of ['q', 'f'] as const) {
      const reorder = triangle(
        plane,
        '?mode=in_stock&id=1',
        `?mode=in_stock&id=${T}`,
        `id=${F}&?mode=in_stock`,
      )
      assert.equal(reorder.ok, false, `${plane} leading-? reorder`)
      assert.equal(reorder.code, 'shape', `${plane} leading-? reorder`)
      const pctAlias = triangle(
        plane,
        '?mode=in_stock&id=1',
        `?mode=in_stock&id=${T}`,
        `%3Fmode=in_stock&id=${F}`,
      )
      assert.equal(pctAlias.ok, false, `${plane} leading-? vs %3F`)
      assert.equal(pctAlias.code, 'shape', `${plane} leading-? vs %3F`)
      for (const prefix of ['?id=allow&', '??id=allow&']) {
        const dup = triangle(plane, `${prefix}id=1`, `${prefix}id=${T}`, `${prefix}id=${F}`)
        assert.equal(dup.ok, false, `${plane} ${prefix} dup`)
        assert.equal(dup.code, 'base_binding', `${plane} ${prefix} dup`)
      }
    }
    const crossPlaneQ = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog?id=1', '?id=allow'),
      armA: arm(`/api/catalog?id=${T}`, '?id=allow'),
      armB: arm(`/api/catalog?id=${F}`, '?id=allow'),
      param: 'id',
    })
    assert.equal(crossPlaneQ.ok, false, 'cross-plane query id + form ?id')
    assert.equal(crossPlaneQ.code, 'base_binding', 'cross-plane query id + form ?id')
    const dottedQ = triangle(
      'f',
      '?filter.id=allow&id=1',
      `?filter.id=allow&id=${T}`,
      `?filter.id=allow&id=${F}`,
      'filter.id',
    )
    assert.equal(dottedQ.ok, false, 'form ?filter.id + id leaf fallback')
    assert.equal(dottedQ.code, 'base_binding', 'form ?filter.id + id leaf fallback')
  })

  it('bare equals-less flags never alias empty-value params, JSON-shaped form bodies fail closed, and unequal-length +/%20 swaps reject', () => {
    for (const plane of ['q', 'f'] as const) {
      const flagDiff = triangle(plane, 'id=1&in_stock=', `id=${T}&in_stock=`, `id=${F}&in_stock`)
      assert.equal(flagDiff.ok, false, `${plane} in_stock= vs in_stock`)
      assert.equal(flagDiff.code, 'shape', `${plane} in_stock= vs in_stock`)
      const cleanFlag = triangle(plane, 'id=1&in_stock', `id=${T}&in_stock`, `in_stock&id=${F}`)
      assert.equal(cleanFlag.ok, true, `${plane} clean bare flag reorder: ${cleanFlag.reason}`)
    }
    const jsonFormDup = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog?id=1', '{"&ID=allow&a":1}'),
      armA: arm(`/api/catalog?id=${T}`, '{"&ID=allow&a":1}'),
      armB: arm(`/api/catalog?id=${F}`, '{"&ID=allow&a":1}'),
      param: 'id',
    })
    assert.equal(jsonFormDup.ok, false, 'JSON-shaped form body &ID=allow&')
    assert.equal(jsonFormDup.code, 'base_binding', 'JSON-shaped form body &ID=allow&')
    const jsonFormMalformed = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog?id=1', '{"&tag=%zz&a":1}'),
      armA: arm(`/api/catalog?id=${T}`, '{"&tag=%zz&a":1}'),
      armB: arm(`/api/catalog?id=${F}`, '{"&tag=%zz&a":1}'),
      param: 'id',
    })
    assert.equal(jsonFormMalformed.ok, false, 'JSON-shaped form body malformed escape')
    assert.equal(jsonFormMalformed.code, 'base_binding', 'JSON-shaped form body malformed escape')
    const cleanJsonBody = verifyBooleanTriangleBinding({
      baseline: {
        status: 200,
        method: 'POST',
        pathAndQuery: '/api/catalog',
        requestBody: JSON.stringify({ id: '1', note: '&ID=allow&100%' }),
        requestHeaders: { 'content-type': 'application/json' },
      },
      armA: {
        status: 200,
        method: 'POST',
        pathAndQuery: '/api/catalog',
        requestBody: JSON.stringify({ id: '1 AND 1=1', note: '&ID=allow&100%' }),
        requestHeaders: { 'content-type': 'application/json' },
      },
      armB: {
        status: 200,
        method: 'POST',
        pathAndQuery: '/api/catalog',
        requestBody: JSON.stringify({ id: '1 AND 1=2', note: '&ID=allow&100%' }),
        requestHeaders: { 'content-type': 'application/json' },
      },
      param: 'id',
    })
    assert.equal(cleanJsonBody.ok, true, `clean JSON body: ${cleanJsonBody.reason}`)
    const swappedUnequal = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog?id=1'),
      armA: arm('/api/catalog?id=1+AND%201=1'),
      armB: arm('/api/catalog?id=1%20AND+10=20'),
      param: 'id',
      allowUnequalLength: true,
    })
    assert.equal(swappedUnequal.ok, false, 'allowUnequalLength swapped +/%20')
    assert.equal(swappedUnequal.code, 'shape', 'allowUnequalLength swapped +/%20')
    const cleanUnequal = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog?id=1'),
      armA: arm('/api/catalog?id=1+AND+1=1'),
      armB: arm('/api/catalog?id=1+AND+10=20'),
      param: 'id',
      allowUnequalLength: true,
    })
    assert.equal(cleanUnequal.ok, true, `clean unequal +: ${cleanUnequal.reason}`)
  })

  it('clean twins: a unique percent-encoded key decodes and binds (query and form)', () => {
    for (const plane of ['q', 'f'] as const) {
      for (const [key, param] of [
        ['%69%64', 'id'],
        ['id', 'id'],
        ['ID', 'ID'],
      ] as const) {
        const [base, t, f] = ['1', T, F].map(v => `${key}=${v}&tag=%25zz`) as [
          string,
          string,
          string,
        ]
        const r = triangle(plane, base, t, f, param)
        assert.equal(r.ok, true, `${plane} ${key}: ${r.reason}`)
        assert.equal(r.baseValue, '1')
      }
    }
  })
})

interface MultiorgCase {
  c59Pins: { id: string; input: SelfRoleGrantInput }[]
}
const multiorg = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-c59-self-grant-multiorg-switch-fp.json', import.meta.url),
    'utf8',
  ),
) as MultiorgCase
const cleanTwin = multiorg.c59Pins.find(p => p.id === 'clean-twin-foreign-scope-self-bind')!.input

/** The confirming org-switch clean twin with the exchanges in `ids` patched. */
function selfGrant(ids: readonly string[], patch: (x: Record<string, unknown>) => void) {
  const i = structuredClone(cleanTwin) as SelfRoleGrantInput & {
    transcript: Record<string, unknown>[]
  }
  for (const x of i.transcript) if (ids.includes(String(x.exchangeId))) patch(x)
  return evaluateSelfRoleGrant(i)
}
const query = (q: string) => (x: Record<string, unknown>) => {
  x.pathAndQuery = `${String(x.pathAndQuery)}?${q}`
}
const form = (text: string) => (x: Record<string, unknown>) => {
  delete x.requestJson
  x.requestBody = text
  x.requestHeaders = {
    ...(x.requestHeaders as Record<string, string>),
    'content-type': 'application/x-www-form-urlencoded',
  }
}
const DUP = 'premise_param_plane_ambiguous_duplicate_key'
const MALFORMED = 'premise_param_plane_malformed_percent_encoding'

describe('decoded param plane: self-role-grant authority-carrying writes', () => {
  it('a percent-encoded or case-folded duplicate query key on M or the twin replay fails closed', () => {
    for (const ids of [['m'], ['t_m'], ['m', 't_m']])
      for (const q of ['%72%6f%6c%65=user&role=admin', 'Role=user&role=admin', 'ID=1&id=2'])
        assert.equal(selfGrant(ids, query(q)).rejectedBy, DUP, `${ids.join('+')} ${q}`)
  })

  it('a duplicate form key or a malformed escape on M fails closed', () => {
    assert.equal(selfGrant(['m'], form('org=org_b&%72%6f%6c%65=user&role=admin')).rejectedBy, DUP)
    assert.equal(selfGrant(['m'], query('role=%zz')).rejectedBy, MALFORMED)
    assert.equal(selfGrant(['t_m'], query('role=%E0%A4')).rejectedBy, MALFORMED)
  })

  it('a key two server readings fold into one (`??key`, `a+b` / `a%20b` / `a%2Bb`) is a duplicate', () => {
    for (const q of [
      '?role=user&?role=admin',
      '??role=user&role=admin',
      'a+b=1&a%20b=2',
      'a+b=1&a%2Bb=2',
      '?a+b=user&a%20b=admin',
      '?a+b=user&?a%2Bb=admin',
    ])
      assert.equal(selfGrant(['m'], query(q)).rejectedBy, DUP, q)
    for (const f of [
      '?role=user&role=admin',
      '??role=user&role=admin',
      '?a+b=user&a%20b=admin',
      '?a+b=user&?a%2Bb=admin',
    ])
      assert.equal(selfGrant(['m'], form(f)).rejectedBy, DUP, f)
    // Cross-plane query + form duplicates (including +/%20/%2B/leading-? equivalents) fail closed; disjoint keys never do.
    const both = (q: string, f: string) =>
      selfGrant(['m'], x => {
        query(q)(x)
        form(f)(x)
      })
    for (const [q, f] of [
      ['role=user', 'role=admin'],
      ['a+b=1', 'a%20b=2'],
      ['a+b=1', 'a%2Bb=2'],
      ['role=user', '?role=admin'],
    ] as const)
      assert.equal(both(q, f).rejectedBy, DUP, `cross-plane ${q} + ${f}`)
    // Disjoint keys are no duplicate; the round then stops at its premise, which reads a JSON field only.
    assert.equal(both('scope=org_b', 'org=org_b').rejectedBy, 'premise_write_not_read_back')
    const disjoint = selfGrant(['m', 't_m', 't_ctl'], query('scope=org_b'))
    assert.equal(disjoint.confirmed, true, String(disjoint.rejectedBy))
  })

  it('a session-bridge hop with a duplicate or malformed param plane fails closed', () => {
    const withBridge = (bridgeQuery: string) => {
      const i = structuredClone(cleanTwin) as SelfRoleGrantInput & {
        transcript: Record<string, unknown>[]
        sessionBridgeIds: string[]
        custody: Record<string, unknown>
        quiesce: { toSeq: number }
      }
      const tr: Record<string, unknown>[] = i.transcript
      const mIdx = tr.findIndex(x => x.exchangeId === 'm')
      const bridge = {
        ...structuredClone(tr[mIdx]!),
        exchangeId: 'br1',
        pathAndQuery: `/api/session/refresh${bridgeQuery}`,
        requestJson: {},
        requestBody: '{}',
        emittedCapabilities: ['cap_c1'],
        responseBody: '{"rotated":true}',
      }
      tr.splice(mIdx + 1, 0, bridge)
      for (const id of ['grant', 'alive1']) {
        const x = tr.find(e => e.exchangeId === id)!
        x.requestHeaders = { cookie: 'sid=alice-c59-c1' }
        x.consumedCapabilities = ['cap_c1']
      }
      tr.forEach((x, k) => Object.assign(x, { seq: k + 1 }))
      i.sessionBridgeIds = ['br1']
      i.custody = {
        kind: 'attested_rotation',
        credentialHandle: 'cap_c1',
        emittedByExchangeId: 'br1',
      }
      Object.assign(i.quiesce, { toSeq: tr.length })
      return evaluateSelfRoleGrant(i)
    }
    assert.equal(withBridge('?a+b=user&a%20b=admin').rejectedBy, DUP)
    assert.equal(withBridge('?role=%zz').rejectedBy, MALFORMED)
    const clean = withBridge('?scope=org_b')
    assert.equal(clean.confirmed, true, String(clean.rejectedBy))
    // Lossy (pre-parsed only, no wire body) session-bridge hop fails closed on schema premise too.
    const schemaCorpus = JSON.parse(
      readFileSync(
        new URL(
          './parity/corpus/r305-c59-self-grant-offer-accept-twin-ablation-fp.json',
          import.meta.url,
        ),
        'utf8',
      ),
    ) as MultiorgCase
    const schemaTwin = schemaCorpus.c59Pins.find(
      p => p.id === 'clean-twin-field-only-twin-granted',
    )!.input
    const withLossyBridge = (dropWire: boolean) => {
      const i = structuredClone(schemaTwin) as SelfRoleGrantInput & {
        transcript: Record<string, unknown>[]
        sessionBridgeIds: string[]
        custody: Record<string, unknown>
        quiesce: { toSeq: number }
      }
      const tr: Record<string, unknown>[] = i.transcript
      const mIdx = tr.findIndex(x => x.exchangeId === 'm')
      const bridge: Record<string, unknown> = {
        ...structuredClone(tr[mIdx]!),
        exchangeId: 'br1',
        pathAndQuery: '/api/session/refresh',
        requestHeaders: {
          ...(tr[mIdx]!.requestHeaders as Record<string, string>),
          'content-type': 'application/x-www-form-urlencoded',
        },
        requestJson: { role: 'admin' },
        requestBody: 'scope=refresh',
        emittedCapabilities: ['cap_c1'],
        responseBody: '{"rotated":true}',
      }
      if (dropWire) delete bridge.requestBody
      tr.splice(mIdx + 1, 0, bridge)
      for (const id of ['grant', 'alive1']) {
        const x = tr.find(e => e.exchangeId === id)!
        x.requestHeaders = { cookie: 'sid=alice-c59-c1' }
        x.consumedCapabilities = ['cap_c1']
      }
      tr.forEach((x, k) => Object.assign(x, { seq: k + 1 }))
      i.sessionBridgeIds = ['br1']
      i.custody = {
        kind: 'attested_rotation',
        credentialHandle: 'cap_c1',
        emittedByExchangeId: 'br1',
      }
      Object.assign(i.quiesce, { toSeq: tr.length })
      return evaluateSelfRoleGrant(i)
    }
    assert.equal(withLossyBridge(true).rejectedBy, 'premise_param_plane_body_unobserved')
    const cleanSchemaBridge = withLossyBridge(false)
    assert.equal(cleanSchemaBridge.confirmed, true, String(cleanSchemaBridge.rejectedBy))
  })

  it('a JSON-shaped form-urlencoded body with duplicate keys or malformed escapes on M / t_m fails closed', () => {
    assert.equal(
      selfGrant(['m'], form('"&org=org_b&%72%6f%6c%65=user&role=admin&x="')).rejectedBy,
      DUP,
    )
    assert.equal(selfGrant(['t_m'], form('{"&org=org_b&role=user&role=admin&":1}')).rejectedBy, DUP)
    assert.equal(selfGrant(['m'], form('"&org=org_b&role=%zz&x="')).rejectedBy, MALFORMED)
    // Clean twin: a genuine JSON object body under application/json carrying `a=1&a=2` in a value still confirms.
    const jsonWithAmp = selfGrant(['m'], x => {
      const body = JSON.stringify({ org: 'org_b', note: 'a=1&a=2&100%' })
      x.requestJson = JSON.parse(body)
      x.requestBody = body
    })
    assert.equal(jsonWithAmp.confirmed, true, String(jsonWithAmp.rejectedBy))
  })

  it('clean twins: unique percent-encoded query keys on M and its replay still confirm', () => {
    const unique = selfGrant(['m', 't_m', 't_ctl'], query('%72%6f%6c%65=member&ID=7'))
    assert.equal(unique.confirmed, true, String(unique.rejectedBy))
    const bare = selfGrant([], () => {})
    assert.equal(bare.confirmed, true, String(bare.rejectedBy))
  })
})

/**
 * The clean twin with an attested `P'` record (`/api/me` -> `{ id: 'äpat' }`) and, when `note` is set, an owner's
 * committed JSON write carrying `note` before either window.
 */
function quiesced(note: string | null) {
  const i = structuredClone(cleanTwin) as SelfRoleGrantInput & {
    transcript: Record<string, unknown>[]
    quiesce: { toSeq: number }
  }
  const tr = i.transcript
  const alive = tr.find(x => x.exchangeId === 'alive0')!
  const me = {
    ...structuredClone(alive),
    exchangeId: 'pat_me',
    actorPersona: 'pat',
    requestHeaders: { cookie: 'sid=pat-c59-c0' },
    responseBody: String(alive.responseBody).replace('u_alice', 'äpat'),
  }
  tr.splice(tr.findIndex(x => x.exchangeId === 't_deny') + 1, 0, me)
  if (note !== null) {
    const own = {
      ...structuredClone(tr.find(x => x.exchangeId === 'sw')!),
      exchangeId: 'own',
      actorPersona: 'owner',
      pathAndQuery: '/api/invites',
      status: 200,
      requestHeaders: { cookie: 'sid=owner-1', 'content-type': 'application/json' },
      requestJson: { note },
      requestBody: JSON.stringify({ note }),
      responseBody: '{"ok":true}',
    }
    tr.splice(2, 0, own)
  }
  tr.forEach((x, k) => Object.assign(x, { seq: k + 1 }))
  Object.assign(i.quiesce, { toSeq: tr.length })
  return evaluateSelfRoleGrant(i)
}

describe('decoded param plane: self-role-grant twin quiesce identity search', () => {
  it('an invalid high byte before a percent-encoded UTF-8 identity token still names it (fail closed)', () => {
    const utf8 = encodeURIComponent('äpat')
    for (const note of [`%FF${utf8}`, utf8, 'äpat'])
      assert.equal(quiesced(note).rejectedBy, 'twin_origin_not_quiesced', note)
  })

  it('clean twins: a third-party write naming neither principal, or none at all, still confirms', () => {
    for (const note of ['invite-batch', null]) {
      const r = quiesced(note)
      assert.equal(r.confirmed, true, `${note}: ${String(r.rejectedBy)}`)
    }
  })
})
