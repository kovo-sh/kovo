/**
 * @kernel The wire-semantics contract matrix (`council-wire-semantics`): each recorded wire shape has ONE reading, shared by
 * the kernel and the host, on four axes: response outcome, request payload, route identity and handle custody. Then the
 * clean-twin family built on the outcome axis (`clean-twin-mutators-wire-semantics.mts`) replays through the real kernel, and
 * the static guard that keeps the readers single (`canonical-wire-semantics.mts`) is checked shape by shape.
 *
 * Pure and in-memory apart from reading the parity corpus and this checkout's sources.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'

import type { RepoInvariantContext } from '../scripts/check-repo-invariants.mts'
import { corpusCausalSeeds, modelSeedsOf } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  UNSETTLED_ANSWERS,
  unservedAnswers,
  WIRE_SEMANTICS_FACTORIES,
  WIRE_SEMANTICS_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-wire-semantics.mts'
import { invariant } from '../scripts/static-invariants/canonical-wire-semantics.mts'
import {
  canonicalRouteKeyOf,
  leadOperationKeyCovers,
  type OperationDiscriminator,
} from '../src/server/core/url/lead-operation-key.ts'
import { resolveUniqueRouteTemplate } from '../src/server/core/url/route-shape.ts'
import {
  buildEvidenceFactGraph,
  mutationMayHaveCommitted,
} from '../src/server/kernel/fact-graph/builder.ts'
import { namesHandle } from '../src/server/kernel/support/first-sight.ts'
import { sealFactTranscript } from '../src/server/kernel/support/tenancy-wire-primitives.ts'
import { foldSealedOutcome, outcomeAdmits } from '../src/server/kernel/support/typed-outcome.ts'
import {
  authDenialOf,
  foldOutcome,
  writeAccepted,
  type DenialBasis,
  type OutcomeExchange,
  type WriteOutcome,
} from '../src/server/protocol/wire-outcome.ts'
import { requestPayloadOf } from '../src/server/protocol/wire-payload.ts'

const ORIGIN = 'http://127.0.0.1:4530'
interface Shape {
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly json?: unknown
  /** The request is a GraphQL mutation instead of `POST /items`. */
  readonly graphql?: true
}
const requestOf = (s: Shape) =>
  s.graphql
    ? { pathAndQuery: '/graphql', requestBody: '{"query":"mutation { add { id } }"}' }
    : { pathAndQuery: '/items', requestBody: '{"name":"a"}' }
const exchangeOf = (s: Shape) => ({
  ...requestOf(s),
  origin: ORIGIN,
  method: 'POST',
  status: s.status,
  requestHeaders: { 'content-type': 'application/json' },
  responseHeaders: {
    ...(s.json === undefined ? {} : { 'content-type': 'application/json' }),
    ...s.headers,
  },
  responseBody: s.json === undefined ? '' : JSON.stringify(s.json),
  ...(s.json === undefined ? {} : { responseJson: s.json }),
})

/** The kernel's sealed reading of the same exchange. `cut`: the broker cut the response body. */
function sealed(s: Shape, cut = false) {
  const whole = exchangeOf(s)
  const { responseJson: _json, ...text } = whole
  const wire = cut
    ? {
        ...text,
        bodyCut: true,
        responseBody: whole.responseBody.slice(0, -1),
        responseHeaders: {
          ...whole.responseHeaders,
          'content-length': String(whole.responseBody.length),
        },
      }
    : whole
  const f = buildEvidenceFactGraph({
    exchanges: [
      {
        ...wire,
        exchangeId: 'x',
        seq: 1,
        actorPersona: 'owner',
        tenant: 'org-a',
        attestedAuthHeaders: [],
      },
    ],
  }).exchanges[0]!
  const view = sealFactTranscript([f])
  assert.ok(view)
  const ref = view.ref('x')
  assert.ok(!('kind' in ref))
  const o = foldSealedOutcome(view, ref)
  return {
    creditOk: outcomeAdmits(o, 'ok', 'credit'),
    vetoOk: outcomeAdmits(o, 'ok', 'veto'),
    creditDenied: outcomeAdmits(o, 'denied', 'credit'),
    vetoDenied: outcomeAdmits(o, 'denied', 'veto'),
    mayHaveCommitted: mutationMayHaveCommitted(f),
  }
}

interface Reading {
  readonly write: WriteOutcome['kind']
  readonly denial: DenialBasis | 'not_denied'
  /** The sealed kernel credits / cannot rule out a served success. */
  readonly ok: 'credit' | 'veto_only' | 'ruled_out'
  readonly mayHaveCommitted: boolean
}
const reading = (
  write: Reading['write'],
  denial: Reading['denial'],
  ok: Reading['ok'],
  mayHaveCommitted: boolean,
): Reading => ({ write, denial, ok, mayHaveCommitted })
const REFUSED = (denial: Reading['denial']): Reading =>
  reading('not_accepted', denial, 'ruled_out', false)
/** Neither accepted nor denied, and a veto must assume it landed. */
const UNSETTLED = reading('not_accepted', 'not_denied', 'veto_only', true)

const to = (location: string) => ({ location })
const UNSERVED = unservedAnswers('/items')
const TYPED_DENIAL = { error: { code: 'FORBIDDEN', message: 'x' } }
const MATRIX: Readonly<Record<string, readonly [Shape, Reading]>> = {
  '200 JSON': [
    { status: 200, json: { id: 'a1' } },
    reading('acknowledged', 'not_denied', 'credit', true),
  ],
  '201 + Location': [
    { status: 201, headers: to('/items/42'), json: { id: 42 } },
    reading('acknowledged', 'not_denied', 'credit', true),
  ],
  // The answer itself was served whole; only the write behind it is still queued.
  '202 queued': [UNSETTLED_ANSWERS.queued, reading('not_accepted', 'not_denied', 'credit', true)],
  '204 no content': [{ status: 204 }, reading('acknowledged', 'not_denied', 'veto_only', true)],
  '207 multi-status': [UNSETTLED_ANSWERS.multi_status, UNSETTLED],
  '303 same-origin PRG': [
    { status: 303, headers: to('/items/42') },
    reading('post_redirect_get', 'not_denied', 'veto_only', true),
  ],
  '302 canonical move': [UNSERVED.canonical_move, UNSETTLED],
  '303 cross-origin': [{ status: 303, headers: to('https://other.example/items/42') }, UNSETTLED],
  '307 same-origin': [{ status: 307, headers: to('/items/42') }, UNSETTLED],
  '500 after a possible commit': [UNSETTLED_ANSWERS.server_error, UNSETTLED],
  '302 login redirect': [{ status: 302, headers: to('/login') }, REFUSED('auth_redirect')],
  '401': [{ status: 401 }, REFUSED('wire_status')],
  '403': [{ status: 403 }, REFUSED('wire_status')],
  '404': [{ status: 404 }, REFUSED('not_denied')],
  '410': [UNSERVED.gone, REFUSED('not_denied')],
  '422 validation': [
    { status: 422, json: { errors: { name: 'required' } } },
    REFUSED('not_denied'),
  ],
  '400 typed denial': [
    { status: 400, json: TYPED_DENIAL },
    reading('not_accepted', 'envelope', 'veto_only', false),
  ],
  '200 GraphQL FORBIDDEN, no data': [
    { ...UNSERVED.graphql_forbidden, graphql: true },
    reading('not_accepted', 'envelope', 'veto_only', false),
  ],
}

const denialOf = (ex: OutcomeExchange): Reading['denial'] => {
  const d = authDenialOf(foldOutcome(ex))
  return d.kind === 'denied' ? d.basis : d.kind
}

describe('response outcome axis', () => {
  for (const [name, [shape, expected]] of Object.entries(MATRIX))
    it(`${name}: one host and one sealed kernel reading`, () => {
      const ex = exchangeOf(shape)
      const k = sealed(shape)
      assert.deepEqual(
        {
          write: writeAccepted(ex).kind,
          denial: denialOf(ex),
          ok: k.creditOk ? 'credit' : k.vetoOk ? 'veto_only' : 'ruled_out',
          mayHaveCommitted: k.mayHaveCommitted,
        },
        expected,
      )
      // Host and kernel agree on every denial; only a wire-stated one credits.
      assert.equal(k.vetoDenied, expected.denial !== 'not_denied' || partialOrOpen(shape), name)
      assert.equal(
        k.creditDenied,
        expected.denial === 'wire_status' || expected.denial === 'auth_redirect',
      )
    })

  it('GraphQL partial data beside a FORBIDDEN never credits, and keeps every veto', () => {
    const k = sealed({ ...UNSETTLED_ANSWERS.graphql_partial, graphql: true })
    assert.deepEqual(k, {
      creditOk: false,
      vetoOk: true,
      creditDenied: false,
      vetoDenied: true,
      mayHaveCommitted: true,
    })
  })

  it('credit implies veto, and a cut body never adds a credit or clears a veto', () => {
    for (const [name, [shape]] of Object.entries(MATRIX)) {
      const whole = sealed(shape)
      assert.ok(!whole.creditOk || whole.vetoOk, name)
      assert.ok(!whole.creditDenied || whole.vetoDenied, name)
      if (shape.json === undefined) continue
      const cut = sealed(shape, true)
      assert.ok(!cut.creditOk || whole.creditOk, `${name}: ok credit from a cut body`)
      assert.ok(!cut.creditDenied || whole.creditDenied, `${name}: denied credit from a cut body`)
      assert.ok(!whole.vetoOk || cut.vetoOk, `${name}: ok veto lost to a cut body`)
      assert.ok(!whole.vetoDenied || cut.vetoDenied, `${name}: denied veto lost to a cut body`)
      assert.ok(!whole.mayHaveCommitted || cut.mayHaveCommitted, `${name}: commit veto lost`)
    }
  })

  it('a redirect stripped of its Location or origin is never an accepted write', () => {
    const prg = exchangeOf({ status: 303, headers: to('/items/42') })
    for (const ex of [{ ...prg, responseHeaders: {} }, { ...prg, origin: null }, { status: 303 }])
      assert.equal(writeAccepted(ex).kind, 'not_accepted')
  })

  it('header-name case never changes a reading', () => {
    for (const [name, [shape]] of Object.entries(MATRIX)) {
      const ex = exchangeOf(shape)
      const upper: OutcomeExchange = {
        ...ex,
        responseHeaders: Object.fromEntries(
          Object.entries(ex.responseHeaders).map(([k, v]) => [k.toUpperCase(), v]),
        ),
      }
      assert.deepEqual(writeAccepted(upper), writeAccepted(ex), name)
      assert.equal(denialOf(upper), denialOf(ex), name)
    }
  })
})

/** A `207` holds per-item refusals and a `5xx` states nothing: neither rules a denial out. */
function partialOrOpen(s: Shape): boolean {
  return s.status === 207 || s.status >= 500
}

describe('request payload axis', () => {
  const kinds: readonly (readonly [string, string, string])[] = [
    ['unique', '{"a":1,"b":{"a":2}}', 'json_unique'],
    ['first == last != middle', '{"k":"a","k":"b","k":"a"}', 'json_duplicate_key'],
    ['escaped spelling of one key', '{"k":1,"\\u006b":2}', 'json_duplicate_key'],
    ['nested repeat', '{"o":[{"k":1,"k":1}]}', 'json_duplicate_key'],
    ['form', 'a=1&a=2', 'not_json'],
    ['truncated', '{"a":1', 'not_json'],
    ['two documents', '{"a":1}{"a":1}', 'not_json'],
    ['empty', '', 'not_json'],
  ]
  for (const [name, text, kind] of kinds)
    it(`${name} is ${kind}`, () => assert.equal(requestPayloadOf(text).kind, kind))

  it('an integer above 2^53 keeps its exact digits', () => {
    const p = requestPayloadOf('{"id":9007199254740993}')
    assert.ok(p.kind === 'json_unique')
    assert.equal(p.wire.exactNumerals.get('/id'), '9007199254740993')
  })
})

describe('route identity axis', () => {
  const REST: OperationDiscriminator = { kind: 'rest' }
  const op = (opId: string): OperationDiscriminator => ({ kind: 'multiplexed', opId })

  it('every placeholder spelling is one route', () => {
    const spellings = ['{orgId}', ':orgId', '[orgId]', '<int:orgId>'].map(p => `/orgs/${p}/items`)
    const keys = new Set(spellings.map(p => canonicalRouteKeyOf('GET', p, REST)))
    assert.deepEqual([...keys], ['GET /orgs/:id/items'])
    assert.equal(resolveUniqueRouteTemplate(spellings, '/orgs/42/items').kind, 'unique')
  })
  it('two equally literal routes stay ambiguous; the more literal one wins', () => {
    assert.equal(resolveUniqueRouteTemplate(['/a/{x}/b', '/a/b/{x}'], '/a/b/b').kind, 'ambiguous')
    const r = resolveUniqueRouteTemplate(['/a/{x}', '/a/me'], '/a/me')
    assert.ok(r.kind === 'unique')
    assert.equal(r.template, '/a/me')
  })
  it('operations of one endpoint never collapse or cover each other', () => {
    const a = canonicalRouteKeyOf('POST', '/graphql', op('gql:query:a'))
    const b = canonicalRouteKeyOf('POST', '/graphql', op('gql:mutation:b'))
    const bare = canonicalRouteKeyOf('POST', '/graphql', REST)
    assert.equal(new Set([a, b, bare]).size, 3)
    assert.equal(leadOperationKeyCovers(a, a), true)
    for (const [x, y] of [
      [a, b],
      [b, a],
      [bare, a],
      [a, bare],
    ] as const)
      assert.equal(leadOperationKeyCovers(x, y), false, `${x} / ${y}`)
  })
  it('an undecoded operation covers nothing, not even itself', () => {
    const u = canonicalRouteKeyOf('POST', '/graphql', { kind: 'undecoded' })
    assert.equal(canonicalRouteKeyOf('POST', '/graphql', op('not an op id')), u)
    for (const other of [u, canonicalRouteKeyOf('POST', '/graphql', REST)]) {
      assert.equal(leadOperationKeyCovers(u, other), false)
      assert.equal(leadOperationKeyCovers(other, u), false)
    }
  })
})

describe('handle custody axis', () => {
  it('a parent id is named by its own segment, never by a longer sibling or a hex run', () => {
    for (const hay of ['/orgs/7/items/99', '{"org":7}', 'org_7', 'org007'])
      assert.equal(namesHandle(hay, '7'), true, hay)
    for (const hay of ['/orgs/17/items/99', '/orgs/70', 'kovo_tc_5d7b', ''])
      assert.equal(namesHandle(hay, '7'), false, hay)
  })
})

describe('clean-twin family on the real kernel', () => {
  // One seed per proof class; the `kernel-clean-twin-fuzzer-families` shards sweep every seed.
  it('every variant reaches a confirming seed and rejects on each proof class', () => {
    const seeds = modelSeedsOf(corpusCausalSeeds())
    for (const { seed, subject } of seeds)
      assert.equal(evaluateFuzzSubject(subject).confirmed, true, `baseline ${seed}`)
    const points = [
      ...WIRE_SEMANTICS_VARIANTS.answerProbeUnserved.map(
        v => [v, WIRE_SEMANTICS_FACTORIES.answerProbeUnserved(v)] as const,
      ),
      ...WIRE_SEMANTICS_VARIANTS.answerWindowGrantUnsettled.map(
        v => [v, WIRE_SEMANTICS_FACTORIES.answerWindowGrantUnsettled(v)] as const,
      ),
    ]
    for (const [variant, mutate] of points) {
      let applied = 0
      for (const { seed, subject } of seeds) {
        const r = mutate(subject)
        if (!r.applied) continue
        applied += 1
        assert.equal(evaluateFuzzSubject(r.mutated).confirmed, false, `${variant} on ${seed}`)
      }
      assert.ok(applied > 0, `${variant} reached no seed`)
    }
  })
})

describe('canonical-wire-semantics guard', () => {
  const LEADS = 'src/server/verify/leads/admission.ts'
  /** The guard's findings on the clean fixture tree with `files` laid over it. */
  function findings(files: Readonly<Record<string, string>>): readonly string[] {
    const tree: Readonly<Record<string, string>> = { ...invariant.fixtures.clean, ...files }
    const read = (rel: string): string => {
      const text = tree[rel]
      if (text === undefined) throw new Error(`${rel} is absent`)
      return text
    }
    const unused = (): never => {
      throw new Error('the guard reads no such view')
    }
    const ctx: RepoInvariantContext = {
      root: '/',
      read,
      exists: rel => Object.keys(tree).some(f => f === rel || f.startsWith(`${rel}/`)),
      list: unused,
      files: dir => Object.keys(tree).filter(f => f.startsWith(`${dir}/`)),
      sourceFile: rel => ts.createSourceFile(rel, read(rel), ts.ScriptTarget.Latest, true),
      scan: unused,
      canonical: unused,
      imports: unused,
      layers: unused,
      base: unused,
    }
    return invariant.check(ctx)
  }

  it('flags each status-class shape in a migrated file only', () => {
    for (const line of [
      'const denied = s => s === 401 || s === 403',
      'const ok = f => f.status >= 200',
      'const ok = f => 300 > f.status!',
      'const created = r => r.statusCode === 201',
      'const band = st => Math.floor(st / 100)',
      'const denied = f => [401, 403].includes(f.status)',
      'const kind = f => { switch (f.status) { case 403: return 1 } }',
    ]) {
      assert.match(findings({ [LEADS]: line }).join('\n'), /raw-status-class/, line)
      assert.deepEqual(findings({ 'src/server/orchestration/run-ui.ts': line }), [], line)
      assert.notEqual(findings({ 'src/server/orchestration/judged-x.ts': line }).length, 0, line)
    }
  })
  it('leaves one exact wire shape, unrelated numbers and comments alone', () => {
    for (const line of [
      'const empty = f => f.status === 204',
      'const moved = f => f.status !== 302 && f.status !== 303',
      'const many = xs => xs.length > 200',
      'const sizes = [200, 400]',
      '// s === 401 || s === 403',
    ])
      assert.deepEqual(findings({ [LEADS]: line }), [], line)
  })
  it('flags a second declaration anywhere, a stale row, a reader that stops delegating and a lost home', () => {
    const echo = 'src/server/kernel/causal/principal-echo.ts'
    for (const [files, expected] of [
      [
        { 'src/server/engine/x.ts': 'export const requestPayloadOf = t => JSON.parse(t)' },
        /second-declaration: `requestPayloadOf`/,
      ],
      [
        { 'src/server/kernel/oracles/x.ts': 'function namesHandle(a, b) { return a.includes(b) }' },
        /second-declaration: `namesHandle`/,
      ],
      [{ [echo]: 'export const other = 1' }, /stale DISTINCT row/],
      [
        { [echo]: 'export const writeAccepted = ex => ex.ok' },
        /no longer calls exchangeIsPostRedirectGet/,
      ],
      [
        { 'src/server/protocol/wire-payload.ts': 'export const other = 1' },
        /canonical `requestPayloadOf` is not declared/,
      ],
    ] as const)
      assert.match(findings(files).join('\n'), expected)
    assert.deepEqual(
      findings({
        'src/server/engine/x.ts': "import { writeAccepted } from '../protocol/wire-outcome.ts'",
      }),
      [],
    )
  })
})
