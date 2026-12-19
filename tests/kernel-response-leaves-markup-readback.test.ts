/**
 * C62-W0 unified response-leaf projection, markup addressed-read record custody and SSR readback parity (pure kernel,
 * `<5s`). Pins: (a) byte-identical soft-denial markup skeletons after the scanner extraction, (b) malformed markup and
 * node / depth ceilings fail closed, (c) addressed-read self-record anchoring on SSR profile pages (TP), (d) an id-free
 * dashboard showing the actor's email beside a record link stays unanchored (FP twin), (e) a CSRF-only boilerplate
 * readback without a custody-bearing leaf rejects (0 FP).
 */
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { readBflaStatesMatch } from '../src/server/kernel/oracles/intra-tenant-rbac-helpers.ts'
import {
  differentialSelfIdentity,
  principalSelfIdentity,
} from '../src/server/kernel/oracles/intra-tenant-rbac-principal.ts'
import {
  assessMarkupReadback,
  NO_MARKUP_READBACK_ATTESTATION,
} from '../src/server/kernel/oracles/intra-tenant-rbac-readback.ts'
import { responseTemplate } from '../src/server/kernel/oracles/intra-tenant-rbac-soft-denial.ts'
import { isHostCsrfScrubDigest } from '../src/server/kernel/support/host-csrf-placeholder.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  KERNEL_MARKUP_WALK_MAX_DEPTH,
  KERNEL_MARKUP_WALK_MAX_NODES,
  responseLeaves,
} from '../src/server/kernel/support/response-leaves.ts'

const ORIGIN = 'http://127.0.0.1'
const TENANT = 'org-a'
const DIGEST = 'ab'.repeat(32)
const csrf = (session: string): string =>
  `[redacted:csrf:${session}:authenticity_token#sha256-${DIGEST}]`

// ---- (a) pre-extraction reference: the exact markup skeleton algorithm soft-denial shipped before C62 ----
const refIsSpace = (c: number): boolean => c <= 32 || c === 160
const refIsDigit = (c: number): boolean => c >= 48 && c <= 57
const refIsNameChar = (c: number): boolean =>
  refIsDigit(c) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 58 || c === 33
function refTokens(text: string): string[] {
  const out: string[] = []
  let start = -1
  for (let i = 0; i <= text.length; i++) {
    const sp = i === text.length || refIsSpace(text.charCodeAt(i))
    if (!sp && start < 0) start = i
    else if (sp && start >= 0) {
      out.push(text.slice(start, i))
      start = -1
    }
  }
  return out
}
const refIdLike = (t: string): boolean =>
  t.length >= 16 || (t.length >= 3 && [...t].some(ch => refIsDigit(ch.charCodeAt(0))))
function refSkeleton(body: string): string | null {
  if (!body.trim()) return null
  const low = body.toLowerCase(),
    parts: string[] = []
  let i = 0,
    at = 0
  const text = (end: number): void => {
    const toks = refTokens(body.slice(i, end))
    if (toks.length > 0) parts.push(`t:${toks.map(t => (refIdLike(t) ? '#' : t)).join(' ')}`)
  }
  while (at < body.length) {
    const lt = body.indexOf('<', at)
    if (lt < 0) break
    if (low.startsWith('<!--', lt)) {
      text(lt)
      const end = body.indexOf('-->', lt + 4)
      i = at = end < 0 ? body.length : end + 3
      continue
    }
    const closing = body.charCodeAt(lt + 1) === 47
    let j = lt + (closing ? 2 : 1)
    while (j < body.length && refIsNameChar(body.charCodeAt(j))) j++
    const name = low.slice(lt + (closing ? 2 : 1), j)
    const gt = name ? body.indexOf('>', j) : -1
    if (gt < 0) {
      at = lt + 1
      continue
    }
    text(lt)
    parts.push(`<${closing ? '/' : ''}${name}>`)
    i = at = gt + 1
    if (!closing && (name === 'script' || name === 'style')) {
      const end = low.indexOf(`</${name}`, at)
      i = at = end < 0 ? body.length : end
    }
  }
  text(body.length)
  return parts.length === 0 ? null : `m:${parts.join('\n')}`
}

/** Deterministic LCG over a markup-hostile alphabet (no clocks / randomness in the kernel or its pins). */
function fuzzBodies(n: number, seed: number): string[] {
  const alphabet = [
    '<',
    '>',
    '/',
    '<!--',
    '-->',
    'div',
    'p',
    'a',
    'script',
    'STYLE',
    '=',
    '"',
    "'",
    ' ',
    '\n',
    'x',
    '42',
    'alice@x',
    '&#64;',
    '&amp;',
    'href',
    'input',
    'value',
    ' ',
    'abcdefghijklmnopq123',
  ]
  let s = seed >>> 0
  const next = (): number => (s = (Math.imul(s, 1664525) + 1013904223) >>> 0)
  return Array.from({ length: n }, () =>
    Array.from({ length: 1 + (next() % 60) }, () => alphabet[next() % alphabet.length]).join(''),
  )
}

test('@kernel c62 (a) soft-denial markup skeletons are byte-identical to the pre-extraction scanner', () => {
  const fixtures = [
    '<!doctype html><html><body><h1>Access denied</h1><p>Request 12345 refused</p></body></html>',
    '<div class="x">a <b>bold</b> <!-- note 999 --> tail</div><script>var a = "<p>"</script><p>after</p>',
    'plain text 1234 with a bare < and > sign',
    '<style>p{}</style><STYLE>q</STYLE><Input value="7"/><br>',
    '<a href="/tickets/55">Ticket 55</a><!-- unterminated comment',
  ]
  for (const body of [...fixtures, ...fuzzBodies(400, 0xc62)])
    assert.equal(
      responseTemplate(body, undefined),
      refSkeleton(body),
      `skeleton drift for ${JSON.stringify(body)}`,
    )
})

test('@kernel c62 (b) malformed markup never throws; node and depth ceilings fail closed (no partial tree)', () => {
  for (const body of fuzzBodies(400, 0x5eed)) {
    const r = responseLeaves({ body, json: undefined }, 'folded')
    assert.ok(['markup', 'undecodable'].includes(r.kind), `unexpected ${r.kind}`)
  }
  assert.equal(responseLeaves({ body: '   ', json: undefined }, 'folded').kind, 'undecodable')
  assert.equal(responseLeaves({ body: null, json: undefined }, 'folded').kind, 'undecodable')
  const deep = '<div>'.repeat(KERNEL_MARKUP_WALK_MAX_DEPTH + 2) + 'x'
  assert.equal(responseLeaves({ body: deep, json: undefined }, 'folded').kind, 'truncated')
  const shallow = '<div>'.repeat(KERNEL_MARKUP_WALK_MAX_DEPTH - 2) + 'x'
  assert.equal(responseLeaves({ body: shallow, json: undefined }, 'folded').kind, 'markup')
  const wide = '<i></i>'.repeat(KERNEL_MARKUP_WALK_MAX_NODES)
  assert.equal(responseLeaves({ body: wide, json: undefined }, 'folded').kind, 'truncated')
  assert.equal(
    responseTemplate(wide, undefined),
    null,
    'soft-denial skeleton past the node ceiling is undecodable',
  )
  // Void / self-closing elements never deepen the path stack.
  const voids =
    '<p>' + '<br><img src=a><input value="v"/>'.repeat(KERNEL_MARKUP_WALK_MAX_DEPTH) + '</p>'
  assert.equal(responseLeaves({ body: voids, json: undefined }, 'folded').kind, 'markup')
  // Character references and attribute / form-control values are leaves; tag names are never interpreted.
  const r = responseLeaves(
    {
      body: '<td>alice&#64;x</td><input name="e" value=\'Bob@X\'>',
      json: undefined,
    },
    'folded',
  )
  assert.equal(r.kind, 'markup')
  if (r.kind === 'markup')
    assert.deepEqual(new Set(r.leaves.values()), new Set(['alice@x', 'e', 'bob@x']))
  // JSON first; an absent JSON root is never an empty leaf map.
  assert.equal(responseLeaves({ body: '{}', json: { a: 1 } }, 'folded').kind, 'json')
})

test('@kernel c62 pathLeaves(undefined) bug: an undecodable peer fails closed instead of a vacuous differing peer', () => {
  const own = { id: 'u1', email: 'a@x', org: 'org-a' }
  const anchored = differentialSelfIdentity({
    own,
    peers: [],
    custody: ['a@x'],
    excluded: [TENANT],
  })
  assert.equal(anchored.kind, 'anchored')
  const sid = differentialSelfIdentity({
    own,
    peers: [undefined],
    custody: ['a@x'],
    excluded: [TENANT],
  })
  assert.deepEqual(sid, { kind: 'unanchored', reason: 'response_undecodable' })
  const noOwn = differentialSelfIdentity({
    own: undefined,
    peers: [],
    custody: ['a@x'],
    excluded: [],
  })
  assert.deepEqual(noOwn, { kind: 'unanchored', reason: 'response_undecodable' })
  // An empty-but-valid JSON peer carries no comparison either (R3-05 review nit).
  for (const empty of [{}, [], '', { a: null }])
    assert.deepEqual(
      differentialSelfIdentity({ own, peers: [empty], custody: ['a@x'], excluded: [TENANT] }),
      { kind: 'unanchored', reason: 'response_undecodable' },
    )
})

interface Read {
  readonly id: string
  readonly path: string
  readonly actor: 'alice' | 'bob'
  readonly body: string
}
function graph(reads: readonly Read[]): readonly FactExchange[] {
  return buildEvidenceFactGraph({
    exchanges: reads.map((r, i) => ({
      exchangeId: r.id,
      seq: i + 1,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: r.path,
      actorPersona: `${TENANT}:${r.actor}`,
      tenant: TENANT,
      requestHeaders: { cookie: `sid=${r.actor}-session` },
      status: 200,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: r.body,
    })),
  }).exchanges
}
const byId = (all: readonly FactExchange[], id: string): FactExchange =>
  all.find(f => f.exchangeId === id)!
/** SSR profile page: viewer chrome in the header, the addressed record's email in the body. */
const profile = (viewer: string, record: string): string =>
  `<html><body><header><span>${viewer}</span></header><main><h1>Profile</h1>` +
  `<table><tr><td>Email</td><td>${record}</td></tr></table></main></body></html>`

test('@kernel c62 (c) admapp-style addressed-read SSR profile binds the actor record id differentially (TP)', () => {
  const all = graph([
    { id: 'a42', path: '/profile/42', actor: 'alice', body: profile('alice@x', 'alice@x') },
    { id: 'a57', path: '/profile/57', actor: 'alice', body: profile('alice@x', 'bob@x') },
    { id: 'b57', path: '/profile/57', actor: 'bob', body: profile('bob@x', 'bob@x') },
    { id: 'b42', path: '/profile/42', actor: 'bob', body: profile('bob@x', 'alice@x') },
  ])
  const sid = principalSelfIdentity(byId(all, 'a42'), all, ['alice@x'], [TENANT])
  assert.equal(sid.kind, 'anchored', JSON.stringify(sid))
  if (sid.kind === 'anchored') {
    assert.equal(sid.mode, 'differential')
    assert.ok(sid.ids.has('42'), 'addressed record id binds as self')
    assert.ok(sid.anchors.has('alice@x'))
    assert.ok(!sid.ids.has('57'), 'the peer address never binds')
  }
  // Another viewer of /profile/42 seeing alice's email is never a witness on its own (it can be chrome echo).
  const cross = graph([
    { id: 'a42', path: '/profile/42', actor: 'alice', body: profile('alice@x', 'alice@x') },
    { id: 'b57', path: '/profile/57', actor: 'bob', body: profile('bob@x', 'bob@x') },
    { id: 'b42', path: '/profile/42', actor: 'bob', body: profile('bob@x', 'alice@x') },
  ])
  assert.deepEqual(principalSelfIdentity(byId(cross, 'a42'), cross, ['alice@x'], [TENANT]), {
    kind: 'unanchored',
    reason: 'markup_record_unaddressed',
  })
})

test('@kernel r305-c62-review cross-viewer chrome echo never binds a record id', () => {
  const pg = (v: string, c: string): string =>
    `<html><body><header><span>${v}</span></header><main><p>${c}</p></main></body></html>`
  const echoes: readonly Read[] = [
    {
      id: 'b55',
      path: '/tickets/55?preview_as=alice%40x',
      actor: 'bob',
      body: pg('alice@x', 'T55 by carol'),
    },
    {
      id: 'b55',
      path: '/tickets/55',
      actor: 'bob',
      body: '<html><body><header><span>alice@x</span></header><p>last viewed</p></body></html>',
    },
  ]
  for (const b55 of echoes) {
    const all = graph([
      { id: 'a55', path: '/tickets/55', actor: 'alice', body: pg('alice@x', 'T55 by carol') },
      { id: 'b56', path: '/tickets/56', actor: 'bob', body: pg('bob@x', 'T56') },
      b55,
    ])
    assert.equal(
      principalSelfIdentity(byId(all, 'a55'), all, ['alice@x'], [TENANT]).kind,
      'unanchored',
    )
  }
})

test('@kernel r305-c62-review own-read chrome drift (query, flash, banner, email change, multi-slot) never binds', () => {
  const pg = (v: string, c: string): string =>
    `<html><body><header><span>${v}</span></header><main><p>${c}</p></main></body></html>`
  const t = (n: number): string => `/tickets/${n}`
  const variants: ReadonlyArray<readonly Read[]> = [
    [
      {
        id: 'a56',
        path: `${t(56)}?preview_as=dave%40x`,
        actor: 'alice',
        body: pg('dave@x', 'T56'),
      },
    ],
    [{ id: 'a56', path: `${t(56)}?notice=saved`, actor: 'alice', body: pg('Ticket saved', 'T56') }],
    [
      { id: 'a56', path: t(56), actor: 'alice', body: pg('Ticket closed', 'T56') },
      { id: 'b56', path: t(56), actor: 'bob', body: pg('Ticket closed', 'T56') },
    ],
    [{ id: 'a56', path: t(56), actor: 'alice', body: pg('alice.new@x', 'T56') }],
  ]
  for (const extra of variants) {
    const all = graph([
      { id: 'a55', path: t(55), actor: 'alice', body: pg('alice@x', 'T55 by carol') },
      { id: 'b57', path: t(57), actor: 'bob', body: pg('bob@x', 'T57') },
      { id: 'b55', path: t(55), actor: 'bob', body: pg('bob@x', 'T55 by carol') },
      ...extra,
    ])
    assert.deepEqual(principalSelfIdentity(byId(all, 'a55'), all, ['alice@x'], [TENANT]), {
      kind: 'unanchored',
      reason: 'markup_record_unaddressed',
    })
  }
  const multi = graph([
    { id: 'a55', path: '/orgs/1/tickets/55?tab=info', actor: 'alice', body: pg('alice@x', 'T55') },
    { id: 'a56', path: '/orgs/1/tickets/56?tab=info', actor: 'alice', body: pg('dave@x', 'T56') },
    { id: 'b57', path: '/orgs/1/tickets/57?tab=info', actor: 'bob', body: pg('bob@x', 'T57') },
  ])
  assert.equal(
    principalSelfIdentity(byId(multi, 'a55'), multi, ['alice@x'], [TENANT]).kind,
    'unanchored',
  )
})

test('@kernel c62 (d) id-free dashboard and viewer-chrome-only pages never bind a record id (unanchored FP twins)', () => {
  const dash = (who: string, t: number): string =>
    `<html><body><span>${who}</span><a href="/tickets/${t}">Ticket ${t}</a></body></html>`
  const all = graph([
    { id: 'ad', path: '/dashboard', actor: 'alice', body: dash('alice@x', 55) },
    { id: 'bd', path: '/dashboard', actor: 'bob', body: dash('bob@x', 56) },
  ])
  assert.deepEqual(principalSelfIdentity(byId(all, 'ad'), all, ['alice@x'], [TENANT]), {
    kind: 'unanchored',
    reason: 'markup_record_unaddressed',
  })
  // Addressed reads whose only anchor is viewer chrome (same email on every address the actor reads): unbound.
  const ticket = (viewer: string, t: number): string =>
    `<html><body><header><span>${viewer}</span></header><main><h1>Ticket ${t}</h1></main></body></html>`
  const chrome = graph([
    { id: 'a55', path: '/tickets/55', actor: 'alice', body: ticket('alice@x', 55) },
    { id: 'a56', path: '/tickets/56', actor: 'alice', body: ticket('alice@x', 56) },
    { id: 'b57', path: '/tickets/57', actor: 'bob', body: ticket('bob@x', 57) },
  ])
  assert.deepEqual(principalSelfIdentity(byId(chrome, 'a55'), chrome, ['alice@x'], [TENANT]), {
    kind: 'unanchored',
    reason: 'markup_record_unaddressed',
  })
  // Markup is never custody-only: no distinct-principal read of the template.
  const solo = graph([
    { id: 'a42', path: '/profile/42', actor: 'alice', body: profile('alice@x', 'alice@x') },
  ])
  assert.deepEqual(principalSelfIdentity(byId(solo, 'a42'), solo, ['alice@x'], [TENANT]), {
    kind: 'unanchored',
    reason: 'markup_requires_peer',
  })
  // A peer page that also carries the actor's anchor is not principal-specific.
  const shared = graph([
    { id: 'a42', path: '/profile/42', actor: 'alice', body: profile('alice@x', 'alice@x') },
    { id: 'a57', path: '/profile/57', actor: 'alice', body: profile('alice@x', 'bob@x') },
    { id: 'b57', path: '/profile/57', actor: 'bob', body: profile('alice@x', 'bob@x') },
  ])
  assert.deepEqual(principalSelfIdentity(byId(shared, 'a42'), shared, ['alice@x'], [TENANT]), {
    kind: 'unanchored',
    reason: 'anchor_not_injective',
  })
})

// C62-W1-K3: readback sides are sealed host facts (the oracle reads responses only through the EvidenceView seal).
let sideSeq = 0
const side = (path: string, body: string): FactExchange => {
  sideSeq += 1
  return buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: `side-${sideSeq}`,
        seq: sideSeq,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        requestHeaders: {},
        status: 200,
        responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
        responseBody: body,
      },
    ],
  }).exchanges[0]!
}
const form = (viewer: string, token: string, extra: string): string =>
  `<html><body><span>${viewer}</span><form><input type="hidden" name="authenticity_token" value="${token}">` +
  `<label>Title</label><input name="title" value="">${extra}<button>Save</button></form></body></html>`

test('@kernel c62 (e) CSRF-only boilerplate readback without a custody-bearing leaf rejects (0 FP)', () => {
  const priv = side('/admin/settings', form('owner', csrf('s1'), ''))
  const probe = side('/admin/settings', form('owner', csrf('s2'), ''))
  const custody = {
    privilegedSelfIds: new Set<string>(),
    probeSelfIds: new Set<string>(),
    custody: new Set(['quarterly-report-7781']),
  }
  assert.deepEqual(assessMarkupReadback(priv, probe, custody), {
    ok: false,
    code: 'markup_readback_no_custody_leaf',
  })
  // The real read-BFLA call site has no attested custody: raw-equal HTML no longer matches.
  const f = (body: string) =>
    ({ ...side('/admin/settings', body), responseJson: undefined }) as unknown as FactExchange
  const page = form('owner', csrf('s1'), '<td>quarterly-report-7781</td>')
  assert.equal(readBflaStatesMatch(f(page), f(page)), false)
  assert.deepEqual(
    assessMarkupReadback(side('/a', page), side('/a', page), NO_MARKUP_READBACK_ATTESTATION),
    {
      ok: false,
      code: 'markup_readback_no_custody_leaf',
    },
  )
})

const NONE = { privilegedSelfIds: new Set<string>(), probeSelfIds: new Set<string>() }
test('@kernel c62 readback strips only host CSRF digests and attested self ids, never pair-derived volatility', () => {
  const rec = '<td>quarterly-report-7781</td>'
  const custody = new Set(['quarterly-report-7781'])
  const ok = assessMarkupReadback(
    side('/r/7781', form('owner@x', csrf('s1'), rec)),
    side('/r/7781', form('bob@x', csrf('s2'), rec)),
    { privilegedSelfIds: new Set(['owner@x']), probeSelfIds: new Set(['bob@x']), custody },
  )
  assert.deepEqual(ok, { ok: true })
  // Without attested self-ID sets, differing chrome is a mismatch (no pair-derived stripping).
  assert.deepEqual(
    assessMarkupReadback(
      side('/r/7781', form('owner@x', csrf('s1'), rec)),
      side('/r/7781', form('bob@x', csrf('s2'), rec)),
      { ...NONE, custody },
    ),
    { ok: false, code: 'markup_readback_leaf_mismatch' },
  )
  // A one-sided digest (probe carries a target-chosen value) is not stripped.
  assert.deepEqual(
    assessMarkupReadback(
      side('/r/7781', form('o', csrf('s1'), rec)),
      side('/r/7781', form('o', 'target-chosen', rec)),
      { ...NONE, custody },
    ),
    { ok: false, code: 'markup_readback_leaf_mismatch' },
  )
  // Differing timestamps are never volatile by pairing.
  assert.equal(
    assessMarkupReadback(
      side('/r/7781', form('o', csrf('s1'), `${rec}<time>2026-12-01</time>`)),
      side('/r/7781', form('o', csrf('s1'), `${rec}<time>2026-12-02</time>`)),
      { ...NONE, custody },
    ).ok,
    false,
  )
  // Different operations never compare.
  assert.deepEqual(
    assessMarkupReadback(side('/r/7781', rec), side('/r/9999', rec), { ...NONE, custody }),
    { ok: false, code: 'markup_readback_operation_unbound' },
  )
  assert.equal(isHostCsrfScrubDigest(csrf('s')), true)
  assert.equal(isHostCsrfScrubDigest(`[redacted:csrf:s:n#sha256-${'g'.repeat(64)}]`), false)
  assert.equal(isHostCsrfScrubDigest(`[redacted:csrf:s:n#sha256-${DIGEST.slice(2)}]`), false)
  assert.equal(isHostCsrfScrubDigest(`[redacted:secret:s:n#sha256-${DIGEST}]`), false)
})

test('@kernel r305-c62-review readback keeps script / comment content, case, and side-tied self ids', () => {
  const custody = new Set(['report 7781'])
  const h = '<h1>Report 7781</h1>'
  const cases: ReadonlyArray<readonly [string, string]> = [
    [
      `${h}<script>window.__D={"salary":120000}</script>`,
      `${h}<script>window.__D={"error":"forbidden"}</script>`,
    ],
    [`${h}<!-- secret 1 -->`, `${h}<!-- denied -->`],
    [`${h}<p>Token AbCd</p>`, `${h}<p>Token aBcD</p>`],
  ]
  for (const [a, b] of cases)
    assert.deepEqual(
      assessMarkupReadback(side('/r/7781', a), side('/r/7781', b), { ...NONE, custody }),
      {
        ok: false,
        code: 'markup_readback_leaf_mismatch',
      },
    )
  // Self ids strip only on their own side: swapped principals never cancel out.
  const swapped = assessMarkupReadback(
    side('/r/7781', `${h}<td>owner@x</td><td>bob@x</td>`),
    side('/r/7781', `${h}<td>bob@x</td><td>owner@x</td>`),
    { privilegedSelfIds: new Set(['owner@x', 'bob@x']), probeSelfIds: new Set<string>(), custody },
  )
  assert.deepEqual(swapped, { ok: false, code: 'markup_readback_leaf_mismatch' })
  const sideTied = assessMarkupReadback(
    side('/r/7781', `${h}<td>owner@x</td>`),
    side('/r/7781', `${h}<td>bob@x</td>`),
    { privilegedSelfIds: new Set(['bob@x']), probeSelfIds: new Set(['owner@x']), custody },
  )
  assert.deepEqual(sideTied, { ok: false, code: 'markup_readback_leaf_mismatch' })
  // Case-exact CSRF digests: an uppercase look-alike is never a host digest.
  assert.equal(isHostCsrfScrubDigest(`[redacted:csrf:s:n#sha256-${'AB'.repeat(32)}]`), false)
})

interface C32Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
test('@kernel c62 FP corpus pins: markup memberAlive custody-only / id-free dashboard reject; JSON clean twin confirms', () => {
  for (const id of [
    'c62-fp-rbac-idfree-html-dashboard-anchor',
    'c62-fp-rbac-markup-custody-only-alive',
    'r305-c62-review-crossviewer-chrome-preview',
    'r305-c62-review-ssr-shell-csrf-only-readbfla',
    'r305-c62w1-review-static-ssr-content-readbfla',
    'r305-c62w1h2-review-owner-contact-chrome-shell-readbfla',
  ]) {
    const doc = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as { c32Pins: readonly C32Pin[] }
    assert.ok(doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'))
    for (const pin of doc.c32Pins) {
      const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
      if (pin.side === 'tp') assert.equal(res.confirmed, true, `${id}/${pin.id}: ${res.reason}`)
      else {
        assert.equal(res.confirmed, false, `${id}/${pin.id}`)
        assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${id}/${pin.id}: ${res.reason}`)
      }
    }
  }
})
