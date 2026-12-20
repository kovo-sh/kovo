/**
 * @kernel
 * PGI W0 (M1 + M4): the lossless HTML value codec (`htmlWireValues`), the multi-codec wire value planes
 * (`causal/wire-value-planes.ts`) and the bearer handle-flow cone (`causal/handle-flow.ts`) on real sealed fact
 * projections: B1 run-axis order, the principal-state cone (body-only `200 GET` invite acceptances included), the
 * per-persona `pre_run_vault` carrier subtraction, the clean-denial issuer, and the control-ablated token invariant.
 * Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { htmlWireValues } from '../src/server/core/http/html-wire-codec.ts'
import {
  traceCausalHandleFlow,
  type HandleFlowInput,
  type PreRunVaultCustody,
  type UnstampedAxis,
} from '../src/server/kernel/causal/handle-flow.ts'
import {
  exchangeValuePlanes,
  responseMediaCodec,
} from '../src/server/kernel/causal/wire-value-planes.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { readbackUnsound } from '../src/server/kernel/support/tenancy-window-soundness.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const cookieAtom = (name: string, h: string): WireCredentialAtom => ({
  carrier: 'cookie',
  name,
  valueHmac: hmac(h),
})
const custodyOf = (
  persona: string | null,
  atoms: readonly WireCredentialAtom[],
  minted: readonly { name: string; h: string }[] = [],
): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: atoms,
    setCookieTransitions: minted.map(m => ({
      kind: 'minted' as const,
      name: m.name,
      valueHmac: hmac(m.h),
    })),
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      persona === null
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: persona, atomHmacs: atoms.map(a => a.valueHmac) },
  },
})

const JSON_HEADERS = { 'content-type': 'application/json' }
const ACCEPT = { accept: 'application/json' }

/** One hop on the run axis at tick `seq` (host span `[4*seq, 4*seq + 1]`; `unstamped` drops the span). */
function hop(
  exchangeId: string,
  seq: number,
  over: Partial<RawFactExchangeInput> & { unstamped?: boolean } = {},
): RawFactExchangeInput {
  const { unstamped, ...rest } = over
  return {
    exchangeId,
    seq,
    ...(unstamped ? {} : { sentOrder: seq * 4, doneOrder: seq * 4 + 1 }),
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/1307',
    status: 200,
    requestHeaders: ACCEPT,
    responseHeaders: JSON_HEADERS,
    responseBody: '{"ok":true}',
    ...rest,
  }
}

/** The prober `principal_a` (tenant-a), whose sole cookie is its own pre-run vault atom. */
const proberHop = (
  exchangeId: string,
  seq: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput =>
  hop(exchangeId, seq, {
    actorPersona: 'principal_a',
    tenant: 'tenant-a',
    requestHeaders: { ...ACCEPT, cookie: 'sid=aaa' },
    wireAuthCustody: custodyOf('principal_a', [cookieAtom('sid', 'h-aaa')]),
    ...over,
  })

/** A sibling `principal_b` (victim tenant-b) hop with its own vault cookie. */
const victimHop = (
  exchangeId: string,
  seq: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput =>
  hop(exchangeId, seq, {
    actorPersona: 'principal_b',
    tenant: 'tenant-b',
    requestHeaders: { ...ACCEPT, cookie: 'sid=bbb' },
    wireAuthCustody: custodyOf('principal_b', [cookieAtom('sid', 'h-bbb')]),
    ...over,
  })

/** An authenticated third-tenant (tenant-c) control replaying the probe request, cleanly denied. */
const controlHop = (
  exchangeId: string,
  seq: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput =>
  hop(exchangeId, seq, {
    actorPersona: 'outsider_c',
    tenant: 'tenant-c',
    status: 403,
    requestHeaders: { ...ACCEPT, cookie: 'sid=ccc' },
    wireAuthCustody: custodyOf('outsider_c', [cookieAtom('sid', 'h-ccc')]),
    responseBody: '{"error":"forbidden"}',
    ...over,
  })

const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['principal_a', [hmac('h-aaa')]],
    ['principal_b', [hmac('h-bbb')]],
    ['outsider_c', [hmac('h-ccc')]],
  ]),
}

function facts(raw: readonly RawFactExchangeInput[]): FactExchange[] {
  return [...buildEvidenceFactGraph({ exchanges: raw }).exchanges]
}

/** Evaluate the cone of the exchange `probeId` over every other exchange of `raw`. */
interface FlowOpts {
  readonly unstampedAxis?: UnstampedAxis
  /** The R2 subject anchor's exchange id (absent: no sealed anchor, so nothing is subtracted). */
  readonly anchorId?: string
  readonly probedObjectIds?: readonly string[]
}

function flow(
  raw: readonly RawFactExchangeInput[],
  probeId = 'probe',
  vault: PreRunVaultCustody = VAULT,
  opts: FlowOpts = {},
): ReturnType<typeof traceCausalHandleFlow> {
  const all = facts(raw)
  const probe = all.find(f => f.exchangeId === probeId)!
  const anchor = all.find(f => f.exchangeId === opts.anchorId) ?? probe
  const input: HandleFlowInput = {
    probe,
    victimTenant: 'tenant-b',
    exchanges: all.filter(f => f !== probe),
    vault,
    unstampedAxis: opts.unstampedAxis ?? 'none',
    subject: { anchor, probedObjectIds: new Set(opts.probedObjectIds ?? []) },
    hostMinted: new Set(),
  }
  return traceCausalHandleFlow(input)
}

const vetoKind = (v: ReturnType<typeof flow>): string =>
  v.kind === 'clear' ? 'clear' : v.veto.kind

describe('htmlWireValues: lossless HTML value projection (zero attribute allowlist)', () => {
  it('emits every attribute, text node, raw-text body and comment', () => {
    const html =
      '<!-- note inv_c --><meta http-equiv="refresh" content="0;url=/i/inv_m">' +
      '<form action="/i/inv_f"><p data-x="inv_d">Code: inv_t</p></form>' +
      '<script id="__NEXT_DATA__" type="application/json">{"shareToken":"inv_s"}</script>'
    const { values, truncated } = htmlWireValues(html)
    assert.equal(truncated, false)
    const raws = values.map(v => v.raw).join('\n')
    for (const t of ['inv_c', '/i/inv_m', '/i/inv_f', 'inv_d', 'Code: inv_t', 'inv_s'])
      assert.ok(raws.includes(t), t)
    assert.ok(values.some(v => v.kind === 'attribute' && v.name === 'content'))
    assert.ok(values.some(v => v.kind === 'rawText' && v.element === 'script'))
    assert.ok(values.some(v => v.kind === 'markup' && v.raw.startsWith('<!--')))
  })

  it('keeps a dropped repeated attribute as tag source, and flags EOF inside a tag', () => {
    const repeated = htmlWireValues('<a href="/x" href="/i/inv_r">go</a>')
    assert.ok(repeated.values.some(v => v.kind === 'markup' && v.raw.includes('/i/inv_r')))
    assert.equal(htmlWireValues('<p>ok</p><a href="/i/inv_cut').truncated, true)
  })
})

describe('wire value planes: one codec per format, fail closed on ambiguity', () => {
  const planesOf = (raw: RawFactExchangeInput) => {
    const [f] = facts([raw])
    return exchangeValuePlanes(sealFactCustodyView([f!])!, f!)
  }

  it('decodes HTML text nodes (character references) and inline script JSON on the response', () => {
    const body =
      '<p>Code: &#105;nv_8k2p9q</p><script type="application/json">{"a":{"b":"inv_s"}}</script>'
    const planes = planesOf(
      hop('x', 1, { responseHeaders: { 'content-type': 'text/html' }, responseBody: body }),
    )
    assert.equal(planes.response.kind, 'complete')
    const values = planes.response.values.map(v => v.value)
    assert.ok(values.includes('Code: inv_8k2p9q'))
    assert.ok(values.includes('inv_s'))
  })

  it('reads form, query and path planes; a repeated JSON key or malformed escape seals blind', () => {
    const form = planesOf(
      hop('f', 1, {
        method: 'POST',
        pathAndQuery: '/api/i%2Fnv/accept?code=inv_q&flag',
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: 'grants%5B7%5D=1&token=inv_b',
      }),
    )
    assert.equal(form.request.kind, 'complete')
    const pairs = form.request.values.map(v => `${v.plane}:${v.key}=${v.value}`)
    for (const p of [
      'path:2=i/nv',
      'query:code=inv_q',
      'query:flag=flag',
      'request_body:form:token=inv_b',
    ])
      assert.ok(pairs.includes(p), p)
    assert.ok(pairs.includes('request_body:form:grants[7]=grants[7]'))
    const dup = planesOf(hop('d', 1, { responseBody: '{"a":"1","a":"inv_d"}' }))
    assert.equal(dup.response.kind, 'blind')
    assert.equal(planesOf(hop('p', 1, { pathAndQuery: '/api/%E0%A4%A' })).request.kind, 'blind')
  })

  it('walks deep JSON on an explicit stack (no native recursion)', () => {
    const depth = 20_000
    const planes = planesOf(
      hop('deep', 1, { responseBody: `${'['.repeat(depth)}"inv_deep"${']'.repeat(depth)}` }),
    )
    assert.ok(planes.response.values.some(v => v.value === 'inv_deep'))
  })

  it('readbackUnsound reads the shared media codec with unchanged semantics', () => {
    const [jsonAnchor, htmlAfter, textJson] = facts([
      hop('a', 1),
      hop('b', 2, {
        responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
        responseBody: '<p>x</p>',
      }),
      hop('c', 3, { responseHeaders: { 'content-type': 'text/json' } }),
    ])
    assert.equal(responseMediaCodec(htmlAfter!), 'html')
    assert.equal(readbackUnsound(jsonAnchor!, htmlAfter!), true)
    assert.equal(readbackUnsound(textJson!, htmlAfter!), false)
  })
})

describe('handle-flow cone: B1 run-axis order', () => {
  const issuer = (seq: number, over: Parameters<typeof hop>[2] = {}) =>
    victimHop('issuer', seq, {
      pathAndQuery: '/api/loans',
      responseBody: '{"items":[{"id":1307}]}',
      ...over,
    })

  it('an owner read sent after the probe completed never vetoes it', () => {
    assert.equal(vetoKind(flow([proberHop('probe', 1), issuer(2)])), 'clear')
  })

  it('an unstamped (or straddling) issuer fails closed as pre-probe', () => {
    assert.equal(
      vetoKind(flow([proberHop('probe', 1), issuer(2, { unstamped: true })])),
      'issued_handle',
    )
    const straddle = issuer(2, { sentOrder: 3, doneOrder: 9 })
    assert.equal(vetoKind(flow([proberHop('probe', 1), straddle])), 'issued_handle')
  })

  it('an unrelated sibling JSON list sharing no value with the probe never vetoes it', () => {
    const loans = issuer(0, { responseBody: '{"items":[{"loanId":"L-900","amount":"1200.50"}]}' })
    const control = controlHop('control', 2)
    const v = flow([loans, proberHop('probe', 1), control])
    assert.deepEqual(v, { kind: 'clear', cone: ['probe'] })
  })
})

describe('handle-flow cone: principal-state edge (all methods)', () => {
  const invite = victimHop('invite', 0, {
    method: 'POST',
    pathAndQuery: '/api/invites',
    responseBody: '{"token":"inv_8k2p9q"}',
  })
  const accept = (over: Partial<RawFactExchangeInput> = {}) =>
    proberHop('accept', 1, {
      pathAndQuery: '/api/invites/inv_8k2p9q/accept',
      responseBody: '{"status":"accepted"}',
      ...over,
    })
  const control = controlHop('control', 3)

  it('a body-only 200 GET invite acceptance (no cookie, no redirect) before the probe vetoes it', () => {
    const v = flow([invite, accept(), proberHop('probe', 2), control])
    assert.equal(v.kind, 'veto')
    assert.deepEqual(v.kind === 'veto' && v.veto, {
      kind: 'issued_handle',
      issuer: 'invite',
      hop: 'accept',
      token: { plane: 'path', key: '3', token: 'inv_8k2p9q' },
    })
  })

  it('a cleanly refused acceptance changed no principal state and leaves the cone', () => {
    const refused = accept({ status: 404, responseBody: '{"error":"not_found"}' })
    assert.equal(vetoKind(flow([invite, refused, proberHop('probe', 2), control])), 'clear')
  })

  it('an HTML text-node / inline-script invite token carried by the probe vetoes it', () => {
    for (const body of [
      '<p>Code: inv_8k2p9q</p>',
      '<script id="__NEXT_DATA__" type="application/json">{"props":{"shareToken":"inv_8k2p9q"}}</script>',
    ]) {
      const share = victimHop('share', 0, {
        method: 'POST',
        pathAndQuery: '/timesheet/1307/share',
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: body,
      })
      const probe = proberHop('probe', 1, { pathAndQuery: '/api/docs/1307?code=inv_8k2p9q' })
      assert.equal(vetoKind(flow([share, probe, controlHop('control', 2)])), 'issued_handle', body)
    }
  })
})

describe('handle-flow cone: per-persona pre_run_vault carriers and blind issuers', () => {
  // A sibling's large home page, cut by the recorder, setting its own session cookie.
  const prefix = '<html><body><a href="/en/timesheet/'
  const home = victimHop('home', 0, {
    pathAndQuery: '/',
    responseHeaders: { 'content-type': 'text/html', 'set-cookie': 'sid=bbb2; Path=/' },
    responseBody: prefix,
    responseBinary: { bodyBase64: Buffer.from(prefix).toString('base64'), truncated: true },
    wireAuthCustody: custodyOf(
      'principal_b',
      [cookieAtom('sid', 'h-bbb')],
      [{ name: 'sid', h: 'h-bbb2' }],
    ),
  })
  const path = '/en/timesheet/1307/edit'
  const control = controlHop('control', 2, { pathAndQuery: path })

  it('a vault-only cookie and a control-ablated path clear past a truncated sibling page', () => {
    const v = flow([home, proberHop('probe', 1, { pathAndQuery: path }), control])
    assert.deepEqual(v, { kind: 'clear', cone: ['probe'] })
  })

  it('without per-persona vault custody the cookie stays presented: the blind issuer vetoes', () => {
    const v = flow([home, proberHop('probe', 1, { pathAndQuery: path }), control], 'probe', {
      kind: 'unattested',
      reason: 'legacy capsule',
    })
    assert.equal(vetoKind(v), 'blind_issuer')
  })

  it('a mixed multi-cookie header (vault cookie + a leaked partner key) still vetoes', () => {
    const mixed = proberHop('probe', 1, {
      pathAndQuery: path,
      requestHeaders: { ...ACCEPT, cookie: 'sid=aaa; partner_key=zzz' },
      wireAuthCustody: custodyOf('principal_a', [
        cookieAtom('sid', 'h-aaa'),
        cookieAtom('partner_key', 'h-zzz'),
      ]),
    })
    const v = flow([home, mixed, control])
    assert.equal(v.kind === 'veto' && v.veto.kind === 'blind_issuer' && v.veto.token.token, 'zzz')
  })

  it('a duplicate cookie name with one non-vault atom is never subtracted', () => {
    const dup = proberHop('probe', 1, {
      pathAndQuery: path,
      requestHeaders: { ...ACCEPT, cookie: 'sid=aaa; sid=leak' },
      wireAuthCustody: custodyOf('principal_a', [
        cookieAtom('sid', 'h-aaa'),
        cookieAtom('sid', 'h-leak'),
      ]),
    })
    assert.equal(vetoKind(flow([home, dup, control])), 'blind_issuer')
  })

  it('a vault atom that also rode another persona or a non-prober Set-Cookie is never subtracted', () => {
    const shared: PreRunVaultCustody = {
      kind: 'attested',
      atomsByPersona: new Map([
        ['principal_a', [hmac('h-aaa')]],
        ['principal_b', [hmac('h-aaa')]],
      ]),
    }
    const probe = proberHop('probe', 1, { pathAndQuery: path })
    assert.equal(vetoKind(flow([home, probe, control], 'probe', shared)), 'blind_issuer')
    // Even a Set-Cookie minted after the probe: an atom that rode any non-prober wire is never the prober's own.
    const minting = victimHop('mint', 3, {
      pathAndQuery: '/login',
      requestHeaders: ACCEPT,
      wireAuthCustody: custodyOf(null, [], [{ name: 'sid', h: 'h-aaa' }]),
    })
    assert.equal(vetoKind(flow([home, minting, probe, control])), 'blind_issuer')
  })

  it('a blind cone hop request vetoes whenever an undischarged issuer may have reached it', () => {
    const lossy = proberHop('probe', 1, {
      method: 'POST',
      pathAndQuery: path,
      requestHeaders: { ...ACCEPT, cookie: 'sid=aaa', 'content-type': 'application/json' },
      requestBody: '{"a":1,"a":2}',
    })
    assert.equal(vetoKind(flow([home, lossy, control])), 'blind_hop')
  })
})

describe('handle-flow cone: control-ablated token invariant and clean denials', () => {
  const issuer = victimHop('issuer', 0, {
    pathAndQuery: '/api/loans',
    responseBody: '{"items":[{"id":1307}]}',
  })
  const probe = proberHop('probe', 2)

  it('a cleanly denied third-tenant control sent after the issuer discharges the matched value', () => {
    assert.equal(vetoKind(flow([issuer, controlHop('control', 1), probe])), 'clear')
  })

  it('a control sent before the issuer completed, a victim-tenant control, or a served control never discharges', () => {
    const early = controlHop('control', 0, { sentOrder: 0, doneOrder: 1 })
    const late = victimHop('issuer', 1, {
      pathAndQuery: '/api/loans',
      responseBody: '{"items":[{"id":1307}]}',
    })
    assert.equal(vetoKind(flow([early, late, probe])), 'issued_handle')
    const victimControl = controlHop('control', 1, { tenant: 'tenant-b' })
    assert.equal(vetoKind(flow([issuer, victimControl, probe])), 'issued_handle')
    const served = controlHop('control', 1, { status: 200, responseBody: '{"ok":true}' })
    assert.equal(vetoKind(flow([issuer, served, probe])), 'issued_handle')
  })

  it('one control must cover the whole match: two controls each covering one value never discharge', () => {
    const both = victimHop('issuer', 0, {
      pathAndQuery: '/api/loans',
      responseBody: '{"items":[{"id":1307,"pin":"4821"}]}',
    })
    const pinned = proberHop('probe', 3, {
      requestHeaders: { ...ACCEPT, cookie: 'sid=aaa', 'x-share-pin': '4821' },
    })
    const pathOnly = controlHop('c1', 1)
    const pinOnly = controlHop('c2', 2, {
      pathAndQuery: '/api/other/1',
      requestHeaders: { ...ACCEPT, cookie: 'sid=ccc', 'x-share-pin': '4821' },
    })
    const v = flow([both, pathOnly, pinOnly, pinned])
    assert.equal(v.kind === 'veto' && v.veto.kind === 'issued_handle' && v.veto.token.token, '1307')
    const whole = controlHop('c3', 2, {
      requestHeaders: { ...ACCEPT, cookie: 'sid=ccc', 'x-share-pin': '4821' },
    })
    assert.equal(vetoKind(flow([both, pathOnly, whole, pinned])), 'clear')
  })

  it('a clean denial issuer hands nothing over; a denial that sets a cookie still issues', () => {
    const denied = victimHop('issuer', 0, {
      status: 403,
      responseBody: '{"error":"forbidden","id":1307}',
    })
    assert.equal(vetoKind(flow([denied, probe])), 'clear')
    const cookieDenial = victimHop('issuer', 0, {
      status: 403,
      responseHeaders: { ...JSON_HEADERS, 'set-cookie': 'tok=1307; Path=/' },
      responseBody: '{"error":"forbidden"}',
    })
    assert.equal(vetoKind(flow([cookieDenial, probe])), 'issued_handle')
  })

  it('a repeated exchange id makes the custody seal refuse: unsealed', () => {
    const all = facts([issuer, probe])
    const v = traceCausalHandleFlow({
      probe: all[1]!,
      victimTenant: 'tenant-b',
      exchanges: all,
      vault: VAULT,
      unstampedAxis: 'none',
      subject: { anchor: all[0]!, probedObjectIds: new Set() },
      hostMinted: new Set(),
    })
    assert.deepEqual(v, { kind: 'veto', veto: { kind: 'unsealed' } })
  })
})

describe('handle-flow: PGI W1.5 ruling (b2)', () => {
  const TOK = 'tok_9fK2xQ7m'
  const NOHDR = {}
  const COOKIE = { cookie: 'sid=aaa' }
  /** A prober hop presenting only its path / query and its vault cookie (no `accept` header token). */
  const bare = (
    id: string,
    seq: number,
    over: Partial<RawFactExchangeInput> & { unstamped?: boolean } = {},
  ) => proberHop(id, seq, { requestHeaders: COOKIE, responseHeaders: NOHDR, ...over })
  const issuer = (
    id: string,
    seq: number,
    body: string,
    over: Partial<RawFactExchangeInput> & { unstamped?: boolean } = {},
  ) => victimHop(id, seq, { responseHeaders: NOHDR, responseBody: body, ...over })
  /** A credential-less anonymous read (no persona, no cookie, no auth header). */
  const anon = (id: string, seq: number, over: Partial<RawFactExchangeInput> = {}) =>
    hop(id, seq, { requestHeaders: NOHDR, responseHeaders: NOHDR, ...over })

  it('R1: `single_timeline` orders two unstamped cone hops by sequence; `none` and mixed pairs never order', () => {
    const SINGLE = { unstampedAxis: 'single_timeline' } as const
    const act = (unstamped: boolean) =>
      bare('act', 1, { unstamped, pathAndQuery: `/api/search?q=${TOK}` })
    const run = (unstamped: boolean) => [
      act(unstamped),
      issuer('late', 2, `{"t":"${TOK}"}`, { unstamped: true }),
      bare('probe', 3, { unstamped: true }),
    ]
    assert.equal(vetoKind(flow(run(true))), 'issued_handle')
    assert.equal(vetoKind(flow(run(true), 'probe', VAULT, SINGLE)), 'clear')
    assert.equal(vetoKind(flow(run(false), 'probe', VAULT, SINGLE)), 'issued_handle')
    // W1.7: the probe itself never orders by fact-log sequence (a raced run-wide issuer may have reached it).
    const probeFirst = [
      bare('probe', 1, { unstamped: true }),
      issuer('late', 2, '{"t":"1307"}', { unstamped: true }),
    ]
    assert.equal(vetoKind(flow(probeFirst, 'probe', VAULT, SINGLE)), 'issued_handle')
  })

  it('R2: the probe bound id the anchor carries and the anchor path prefix leave the presented tokens', () => {
    const anchor = issuer('anchor', 1, '{"id":1307}', { method: 'POST', pathAndQuery: '/api/docs' })
    const run = [anchor, bare('probe', 3)]
    const subject = { anchorId: 'anchor', probedObjectIds: ['1307'] }
    assert.equal(vetoKind(flow(run)), 'issued_handle')
    assert.equal(vetoKind(flow(run, 'probe', VAULT, subject)), 'clear')
    // Never a credential plane: the same id on a non-vault cookie still matches the anchor.
    const cookie = [anchor, bare('probe', 3, { requestHeaders: { cookie: 'sid=aaa; pref=1307' } })]
    assert.equal(vetoKind(flow(cookie, 'probe', VAULT, subject)), 'issued_handle')
  })

  it('R2: a cone hop drops only the path segments byte-matching the anchor request path prefix', () => {
    const anchor = issuer('anchor', 1, '{"id":1307}', { pathAndQuery: '/api/docs/1307' })
    const subject = { anchorId: 'anchor', probedObjectIds: ['1307'] }
    const act = bare('act', 2, { pathAndQuery: '/api/docs/1307/setpublic' })
    assert.equal(vetoKind(flow([anchor, act, bare('probe', 3)], 'probe', VAULT, subject)), 'clear')
    // Twins: the prefix diverges before the id, or the hop rides another origin.
    const shifted = bare('act', 2, { pathAndQuery: '/api/v2/docs/1307/setpublic' })
    assert.equal(
      vetoKind(flow([anchor, shifted, bare('probe', 3)], 'probe', VAULT, subject)),
      'issued_handle',
    )
    const foreign = bare('act', 2, {
      origin: 'http://127.0.0.1:4200',
      pathAndQuery: '/api/docs/1307/setpublic',
    })
    assert.equal(
      vetoKind(flow([anchor, foreign, bare('probe', 3)], 'probe', VAULT, subject)),
      'issued_handle',
    )
  })

  it('R3: a token the principal presented on a whole request before the issuer was sent is not handed over', () => {
    const early = bare('early', 1, { pathAndQuery: `/api/search?q=${TOK}` })
    const run = [
      early,
      issuer('issuer', 2, `{"t":"${TOK}"}`),
      bare('probe', 3, { pathAndQuery: `/api/docs/1307?t=${TOK}` }),
    ]
    assert.equal(vetoKind(flow(run)), 'clear')
    // A credential-less anonymous hop's earlier presentation counts too.
    const viaAnon = [anon('pre', 1, { pathAndQuery: `/api/search?q=${TOK}` }), ...run.slice(1)]
    assert.equal(vetoKind(flow(viaAnon)), 'clear')
    // Twin: presented only after the issuer acted.
    const after = [
      issuer('issuer', 1, `{"t":"${TOK}"}`),
      bare('early', 2, { pathAndQuery: `/api/search?q=${TOK}` }),
      run[2]!,
    ]
    assert.equal(vetoKind(flow(after)), 'issued_handle')
  })

  it('R4: raw markup is not an issued value (an attribute name matches nothing once decoded)', () => {
    const html = { responseHeaders: { 'content-type': 'text/html' } }
    const probe = bare('probe', 2, { pathAndQuery: `/api/docs/1307?t=${TOK}` })
    assert.equal(
      vetoKind(flow([issuer('issuer', 1, `<div ${TOK}="1">x</div>`, html), probe])),
      'clear',
    )
    assert.equal(
      vetoKind(flow([issuer('issuer', 1, `<div title="${TOK}">x</div>`, html), probe])),
      'issued_handle',
    )
  })

  it('R5: Set-Cookie attribute values stay issued values; a form control name reads as a key', () => {
    const cookie = issuer('issuer', 1, '', {
      responseHeaders: { 'set-cookie': `pref=1; Path=/s/${TOK}` },
    })
    assert.equal(
      vetoKind(flow([cookie, bare('probe', 2, { pathAndQuery: `/s/${TOK}` })])),
      'issued_handle',
    )
    const form = issuer('issuer', 1, `<form><input name="${TOK}" value="x"></form>`, {
      responseHeaders: { 'content-type': 'text/html' },
    })
    // Presented as a field name only: matched against decoded values (the control name is a key).
    assert.equal(
      vetoKind(flow([form, bare('probe', 2, { pathAndQuery: `/api/docs/1307?${TOK}=1` })])),
      'clear',
    )
    // Presented as a value: every decoded value and key matches.
    assert.equal(
      vetoKind(flow([form, bare('probe', 2, { pathAndQuery: `/api/docs/1307?q=${TOK}` })])),
      'issued_handle',
    )
  })

  it('R6: a cookie / authorization value presents its whole value only, never its unreserved runs', () => {
    const iss = issuer('issuer', 1, `{"x":"${TOK}"}`)
    const viaCookie = bare('probe', 2, {
      requestHeaders: { cookie: `sid=aaa; pref=abc.def:${TOK}` },
    })
    assert.equal(vetoKind(flow([iss, viaCookie])), 'clear')
    const viaAuth = bare('probe', 2, {
      requestHeaders: { ...COOKIE, authorization: `Bearer abc.def:${TOK}` },
    })
    assert.equal(vetoKind(flow([iss, viaAuth])), 'clear')
    // Twin: the same value on a query plane splits into runs and matches.
    assert.equal(
      vetoKind(
        flow([iss, bare('probe', 2, { pathAndQuery: `/api/docs/1307?pref=abc.def:${TOK}` })]),
      ),
      'issued_handle',
    )
  })

  it('R7 `publicBeforeIssue`: an anonymous read served the token before every authenticated issuer acted', () => {
    const pub = anon('pub', 1, { pathAndQuery: '/public', responseBody: `{"code":"${TOK}"}` })
    const probe = bare('probe', 3, { requestHeaders: { ...COOKIE, 'x-code': TOK } })
    assert.equal(vetoKind(flow([pub, issuer('issuer', 2, `{"code":"${TOK}"}`), probe])), 'clear')
    // W1.7 R7′: on a request-target plane the public read must also have linked the hop's exact target.
    const query = bare('probe', 3, { pathAndQuery: `/api/docs/1307?t=${TOK}` })
    const run = (p: RawFactExchangeInput) => [p, issuer('issuer', 2, `{"code":"${TOK}"}`), query]
    assert.equal(vetoKind(flow(run(pub))), 'issued_handle')
    const linked = `{"code":"${TOK}","href":"/api/docs/1307?t=${TOK}"}`
    assert.equal(vetoKind(flow(run({ ...pub, responseBody: linked }))), 'clear')
    // Twins: an authenticated issuer acted first, or the anonymous response was cut.
    const first = [
      issuer('issuer', 1, `{"code":"${TOK}"}`),
      anon('pub', 2, { pathAndQuery: '/public', responseBody: `{"code":"${TOK}"}` }),
      probe,
    ]
    assert.equal(vetoKind(flow(first)), 'issued_handle')
    const cut = anon('pub', 1, {
      pathAndQuery: '/public',
      responseBody: `{"code":"${TOK}"`,
      responseHeaders: JSON_HEADERS,
    })
    assert.notEqual(vetoKind(flow([cut, issuer('issuer', 2, `{"code":"${TOK}"}`), probe])), 'clear')
  })
})

describe('handle-flow: PGI W1.6 ruling (R8 framing, B1 delimited tables, R2 b′ anchor segments)', () => {
  const COOKIE = { cookie: 'sid=aaa' }
  const NOHDR = {}
  const bare = (id: string, seq: number, over: Partial<RawFactExchangeInput> = {}) =>
    proberHop(id, seq, { requestHeaders: COOKIE, responseHeaders: NOHDR, ...over })
  const issuer = (
    id: string,
    seq: number,
    body: string,
    over: Partial<RawFactExchangeInput> = {},
  ) => victimHop(id, seq, { responseHeaders: NOHDR, responseBody: body, ...over })
  const planesOf = (raw: RawFactExchangeInput) => {
    const [f] = facts([raw])
    return exchangeValuePlanes(sealFactCustodyView([f!])!, f!)
  }
  const tokenOf = (v: ReturnType<typeof flow>): string =>
    v.kind === 'veto' && 'token' in v.veto ? `${v.veto.token.plane}:${v.veto.token.key}` : ''

  it('R8: codec-named media types, charset, a matching content-length and coding tokens stop presenting', () => {
    const body = '{"note":"hi"}'
    const framed = {
      ...COOKIE,
      'content-type': 'application/json; charset=utf-8',
      accept: 'application/json',
      'accept-encoding': 'gzip, deflate, br;q=0.9',
      'content-length': `${body.length}`,
    }
    const served = issuer('served', 1, '{"ok":true}', {
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'content-encoding': 'gzip',
        'content-length': `${body.length}`,
      },
    })
    const probe = (headers: Record<string, string>, requestBody = body) =>
      bare('probe', 3, {
        method: 'POST',
        pathAndQuery: '/api/notes',
        requestHeaders: headers,
        requestBody,
      })
    assert.equal(vetoKind(flow([served, probe(framed)])), 'clear')
    // Twins: a content-length the sealed body does not frame, a quoted (never split) parameter, a vendor type.
    const long = flow([served, probe(framed, '{"note":"hi!"}')])
    assert.equal(tokenOf(long), 'request_header:content-length')
    // W1.11 Fix D: the issuer's framing `Content-Type` issues nothing, so the quoted twin needs a quoted (issued) one.
    const quoted = { ...framed, 'content-type': 'application/json; charset="utf-8"' }
    assert.equal(vetoKind(flow([served, probe(quoted)])), 'clear')
    const quotedServed = issuer('served', 1, '{"ok":true}', {
      responseHeaders: { 'content-type': 'application/json; charset="utf-8"' },
    })
    assert.equal(tokenOf(flow([quotedServed, probe(quoted)])), 'request_header:content-type')
    const vendor = issuer('served', 1, '{"ok":true}', {
      responseHeaders: { 'content-type': 'application/vnd.app-a+json' },
    })
    const vnd = { ...framed, 'content-type': 'application/vnd.app-a+json' }
    assert.equal(tokenOf(flow([vendor, probe(vnd)])), 'request_header:content-type')
  })

  it('R8: an `x-share-pin` header the victim listed stays presented and vetoes', () => {
    const pins = issuer('pins', 1, '{"pins":[{"pin":"4821","expiresIn":600}]}', {
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
    })
    const probe = bare('probe', 3, {
      pathAndQuery: '/api/docs/1307',
      requestHeaders: { ...COOKIE, accept: 'application/json', 'x-share-pin': '4821' },
    })
    const v = flow([pins, probe])
    assert.equal(vetoKind(v), 'issued_handle')
    assert.equal(tokenOf(v), 'request_header:x-share-pin')
  })

  it('B1: a declared CSV / TSV body reads header cells as keys and data cells as values; malformed is opaque', () => {
    const csv = planesOf(
      hop('c', 1, {
        responseHeaders: { 'content-type': 'text/csv; charset=utf-8' },
        responseBody: 'id,name\r\n7,"inv_8k2p9q"\r\n',
      }),
    )
    assert.equal(csv.response.kind, 'complete')
    const roles = csv.response.values
      .filter(v => v.plane === 'response_body' && v.role !== 'raw')
      .map(v => `${v.role}:${v.value}`)
    assert.deepEqual(roles, ['key:id', 'key:name', 'value:7', 'value:inv_8k2p9q'])
    const headerOnly = planesOf(
      hop('h', 1, {
        responseHeaders: { 'content-type': 'text/tab-separated-values' },
        responseBody: 'id\tname',
      }),
    )
    assert.deepEqual(
      headerOnly.response.values.filter(v => v.role === 'key').map(v => v.value),
      ['id', 'name'],
    )
    const malformed = 'id,na"me\r\n7,x\r\n'
    const opaque = planesOf(
      hop('m', 1, { responseHeaders: { 'content-type': 'text/csv' }, responseBody: malformed }),
    )
    assert.deepEqual(
      opaque.response.values
        .filter(v => v.plane === 'response_body')
        .map(v => `${v.role}:${v.value}`),
      [`raw:${malformed}`, `value:${malformed}`],
    )
  })

  it('B1: a presented field name matching only an issued CSV column header never vetoes; a data cell does', () => {
    const exported = issuer('export', 1, 'title,owner\r\nquarterly,owner_b\r\n', {
      responseHeaders: { 'content-type': 'text/csv' },
    })
    const write = (requestBody: string) =>
      bare('probe', 3, {
        method: 'POST',
        pathAndQuery: '/api/v9',
        requestHeaders: { ...COOKIE, 'content-type': 'application/json' },
        requestBody,
      })
    assert.equal(vetoKind(flow([exported, write('{"title":"x7"}')])), 'clear')
    assert.equal(vetoKind(flow([exported, write('{"title":"quarterly"}')])), 'issued_handle')
    // A ragged table is opaque text: the header word is an issued value again.
    const ragged = issuer('export', 1, 'title,owner\r\nquarterly\r\n', {
      responseHeaders: { 'content-type': 'text/csv' },
    })
    assert.equal(vetoKind(flow([ragged, write('{"title":"x7"}')])), 'issued_handle')
  })

  it('R2 b′: the same-origin probe drops path readings equal to any anchor request path segment', () => {
    const anchor = issuer('anchor', 1, '{"id":77,"href":"/api/v1/items/77"}', {
      method: 'POST',
      pathAndQuery: '/api/v1/items',
      status: 201,
      responseHeaders: { location: '/api/v1/items/77' },
    })
    const subject = { anchorId: 'anchor', probedObjectIds: ['77'] }
    const probe = bare('probe', 3, { pathAndQuery: '/api/items/77' })
    assert.equal(vetoKind(flow([anchor, probe])), 'issued_handle')
    assert.equal(vetoKind(flow([anchor, probe], 'probe', VAULT, subject)), 'clear')
    // Twins: a segment the anchor path never held, or a hop on another origin.
    const tail = bare('probe', 3, { pathAndQuery: '/api/items/77/setpublic' })
    const shared = issuer('anchor', 1, '{"id":77,"next":"/api/items/77/setpublic"}', {
      method: 'POST',
      pathAndQuery: '/api/v1/items',
      status: 201,
    })
    assert.equal(tokenOf(flow([shared, tail], 'probe', VAULT, subject)), 'path:4')
    const foreign = bare('act', 2, { origin: 'http://127.0.0.1:4200', pathAndQuery: '/api/items' })
    assert.equal(tokenOf(flow([anchor, foreign, probe], 'probe', VAULT, subject)), 'path:1')
  })

  it('R2 b′: capability paths the anchor path never held (`/s/qwertyzx`, invite accept) stay vetoed', () => {
    const anchor = issuer(
      'anchor',
      1,
      '{"id":1307,"share":"/s/qwertyzx","invite":"/invites/inv_8k2p9q/accept"}',
      {
        method: 'POST',
        pathAndQuery: '/api/v2/docs',
        status: 201,
      },
    )
    const subject = { anchorId: 'anchor', probedObjectIds: ['1307'] }
    for (const path of [
      '/s/qwertyzx',
      '/invites/inv_8k2p9q/accept',
      '/api/v2/docs/1307/setpublic',
    ]) {
      const act = bare('act', 2, { pathAndQuery: path })
      const v = flow(
        [anchor, act, bare('probe', 3, { pathAndQuery: '/api/v2/docs/1307' })],
        'probe',
        VAULT,
        subject,
      )
      assert.equal(vetoKind(v), 'issued_handle', path)
    }
  })

  it('R2 b′: a keyed parent code redeemed on a non-probe cone hop stays presented and vetoes', () => {
    // The anchor is addressed under a capability-keyed parent whose key its response also issues as a join code.
    const anchor = issuer('anchor', 1, '{"id":1307,"joinCode":"jc_k7q2m9x4"}', {
      method: 'POST',
      pathAndQuery: '/api/groups/jc_k7q2m9x4/docs',
      status: 201,
    })
    const subject = { anchorId: 'anchor', probedObjectIds: ['1307'] }
    const probe = bare('probe', 3, { pathAndQuery: '/api/groups/jc_k7q2m9x4/docs/1307' })
    for (const path of [
      '/join/jc_k7q2m9x4',
      '/invites/jc_k7q2m9x4/accept',
      '/api/teams/jc_k7q2m9x4/join',
    ]) {
      const redeem = bare('act', 2, { method: 'POST', pathAndQuery: path })
      const v = flow([anchor, redeem, probe], 'probe', VAULT, subject)
      assert.equal(vetoKind(v), 'issued_handle', path)
      assert.equal(v.kind === 'veto' && 'hop' in v.veto ? v.veto.hop : '', 'act', path)
      // The partially prefix-aligned sibling keeps `api` (prefix key 1) dropped; the code at key 3 stays presented.
      assert.equal(tokenOf(v), path.startsWith('/api/') ? 'path:3' : 'path:2', path)
    }
    // Twin: the probe alone reads under the anchor's own (prefix-aligned) path and clears.
    assert.equal(vetoKind(flow([anchor, probe], 'probe', VAULT, subject)), 'clear')
  })
})
