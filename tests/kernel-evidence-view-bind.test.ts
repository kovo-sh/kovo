// @kernel
/**
 * EvidenceView `bind()` contract (C60 S3a): each dimension (origin, object, operation, principal, requestPlane, delta)
 * is judged on sealed wire facts only; foreign or spread-cloned handles throw; missing, uncorroborated and
 * self-citations are typed misses; a contradiction never outranks an unobserved fact; success mints a view-owned
 * invariant `BoundEvidence<D>`. Also pins the broken import cycle: the evidence-view tree never reaches
 * `support/evidence-binding.ts`, and the shared vocabulary module has no runtime imports.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

import { sealLiveEvidenceView, wrapClaim } from '../src/server/kernel/evidence-view/seal.ts'
import {
  EvidenceViewForeignRefError,
  type BoundEvidence,
  type EvidenceMiss,
  type EvidenceView,
  type SealInput,
  type SealInputRequest,
} from '../src/server/kernel/evidence-view/types.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
} from '../src/server/kernel/support/evidence-binding.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

const ORIGIN = 'https://app.example.test'

const request = (over: Partial<SealInputRequest> = {}): SealInputRequest => ({
  origin: ORIGIN,
  method: 'GET',
  headers: { authorization: 'Bearer bind-bob', accept: 'application/json' },
  attestedAuthHeaders: ['authorization'],
  body: null,
  ...over,
})

let clock = 0
const exchange = (
  exchangeId: string,
  target: string,
  req: SealInputRequest | null,
  body = '{"id":"item-1","title":"one"}',
): SealInput => {
  clock += 10
  const base = {
    exchangeId,
    epoch: { id: 'epoch-1' },
    seq: clock,
    sent: clock,
    done: clock + 1,
    target,
    status: 200,
    responseBody: {
      kind: 'raw_wire' as const,
      text: body,
      wireBytes: new TextEncoder().encode(body).length,
      declaredBytes: null,
      captureTruncated: false,
    },
  }
  return req === null ? base : { ...base, request: req }
}

function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const ref = view.ref(id)
  if ('kind' in ref) throw new Error(`no ref ${id}`)
  return ref
}

const NO_BASELINE = { baseline: null } as const

function missOf(result: BoundEvidence<unknown> | EvidenceMiss | object): EvidenceMiss {
  assert.ok('kind' in result && result.kind === 'miss', 'expected a typed EvidenceMiss')
  return result as EvidenceMiss
}

function bindPair(
  claimReq: SealInputRequest | null,
  citeReq: SealInputRequest | null,
  dimensions: Parameters<EvidenceView['bind']>[2],
  targets: readonly [string, string] = ['/api/items/item-1', '/api/items/item-1'],
) {
  const view = sealLiveEvidenceView([
    exchange('claim', targets[0], claimReq),
    exchange('cite', targets[1], citeReq),
  ])
  return {
    view,
    result: view.bind(refOf(view, 'claim'), refOf(view, 'cite'), dimensions, NO_BASELINE),
  }
}

const gql = (operationName: string, field: string): SealInputRequest =>
  request({
    method: 'POST',
    headers: {
      authorization: 'Bearer bind-bob',
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      operationName,
      query: `query ${operationName}($id: ID!) { ${field}(id: $id) { id } }`,
      variables: { id: 'item-1' },
    }),
  })

describe('EvidenceView.bind dimensions (@kernel)', () => {
  it('origin: normalized equal origins bind, another origin contradicts, an unparseable one is unobserved', () => {
    const same = bindPair(request(), request({ origin: 'HTTPS://APP.example.test:443' }), [
      'origin',
    ])
    assert.equal('kind' in same.result, false)
    assert.equal(same.view.owns(same.result as never), true)
    const other = bindPair(request(), request({ origin: 'https://other.example.test' }), ['origin'])
    assert.deepEqual(missOf(other.result), {
      kind: 'miss',
      dimension: 'origin',
      fact: { kind: 'contradicted', suffix: 'origin_unbound' },
    })
    const opaque = bindPair(request(), request({ origin: 'not an origin' }), ['origin'])
    assert.deepEqual(missOf(opaque.result).fact, {
      kind: 'unobserved',
      suffix: 'origin_unobserved',
    })
  })

  it('object: the same concrete request on the same origin binds; another id or origin never does', () => {
    assert.equal('kind' in bindPair(request(), request(), ['object']).result, false)
    const otherId = bindPair(
      request(),
      request(),
      ['object'],
      ['/api/items/item-1', '/api/items/item-2'],
    )
    assert.deepEqual(missOf(otherId.result).fact, {
      kind: 'unobserved',
      suffix: 'object_unobserved',
    })
    const otherOrigin = bindPair(request(), request({ origin: 'https://other.example.test' }), [
      'object',
    ])
    assert.deepEqual(missOf(otherOrigin.result), {
      kind: 'miss',
      dimension: 'object',
      fact: { kind: 'unobserved', suffix: 'object_unobserved' },
    })
  })

  it('operation: one decoded GraphQL operation binds; another operation on the shared endpoint contradicts', () => {
    const targets = ['/graphql', '/graphql'] as const
    assert.equal(
      'kind' in
        bindPair(gql('GetItem', 'item'), gql('GetItem', 'item'), ['operation'], targets).result,
      false,
    )
    const other = bindPair(gql('GetItem', 'item'), gql('GetOwner', 'owner'), ['operation'], targets)
    assert.deepEqual(missOf(other.result).fact, {
      kind: 'contradicted',
      suffix: 'operation_unbound',
    })
  })

  it('principal: one credential binds, another contradicts, an anonymous side is unobserved', () => {
    assert.equal('kind' in bindPair(request(), request(), ['principal']).result, false)
    const alice = request({
      headers: { authorization: 'Bearer bind-alice', accept: 'application/json' },
    })
    assert.deepEqual(missOf(bindPair(request(), alice, ['principal']).result).fact, {
      kind: 'contradicted',
      suffix: 'principal_unbound',
    })
    const anon = request({ headers: { accept: 'application/json' }, attestedAuthHeaders: [] })
    assert.deepEqual(missOf(bindPair(request(), anon, ['principal']).result).fact, {
      kind: 'unobserved',
      suffix: 'principal_unobserved',
    })
  })

  it('requestPlane: header parity modulo credentials; a one-sided shaping header contradicts', () => {
    const alice = request({
      headers: { authorization: 'Bearer bind-alice', accept: 'application/json' },
    })
    assert.equal('kind' in bindPair(request(), alice, ['requestPlane']).result, false)
    const shaped = request({
      headers: { authorization: 'Bearer bind-bob', accept: 'application/json', 'x-mode': 'admin' },
    })
    assert.deepEqual(missOf(bindPair(request(), shaped, ['requestPlane']).result).fact, {
      kind: 'contradicted',
      suffix: 'request_plane_unbound',
    })
  })

  it('delta: a same-resource readback after the claim that differs from a pre-claim baseline binds', () => {
    const write = request({ method: 'PATCH', body: '{"title":"two"}' })
    const seal = (readTarget: string, after: string, stamped = true) => {
      const xs = [
        exchange('base', readTarget, request(), '{"id":"item-1","title":"one"}'),
        exchange('claim', '/api/items/item-1', write),
        exchange('rb', readTarget, request(), after),
      ].map(x => (stamped ? x : { ...x, sent: null, done: null }))
      const view = sealLiveEvidenceView(xs)
      const bind = (baseline: AttestedExchangeRef | null) =>
        view.bind(refOf(view, 'claim'), refOf(view, 'rb'), ['delta'], { baseline })
      return { view, bind }
    }
    const changed = seal('/api/items/item-1', '{"title":"two","id":"item-1"}')
    assert.equal('kind' in changed.bind(refOf(changed.view, 'base')), false)
    const deltaMiss = { kind: 'unobserved', suffix: 'delta_unobserved' }
    assert.deepEqual(missOf(changed.bind(null)), {
      kind: 'miss',
      dimension: 'delta',
      fact: deltaMiss,
    })
    // Key order is canonicalized: the same object is no delta.
    const same = seal('/api/items/item-1', '{"title":"one","id":"item-1"}')
    assert.deepEqual(missOf(same.bind(refOf(same.view, 'base'))).fact, deltaMiss)
    // A baseline / readback pair on another resource than the claim's never binds its delta.
    const otherResource = seal('/api/items/item-2', '{"id":"item-2","title":"two"}')
    assert.deepEqual(missOf(otherResource.bind(refOf(otherResource.view, 'base'))).fact, deltaMiss)
    const unstamped = seal('/api/items/item-1', '{"id":"item-1","title":"two"}', false)
    assert.deepEqual(missOf(unstamped.bind(refOf(unstamped.view, 'base'))).fact, deltaMiss)
    // The baseline cited as its own readback is never a delta.
    assert.deepEqual(
      missOf(
        changed.view.bind(refOf(changed.view, 'claim'), refOf(changed.view, 'base'), ['delta'], {
          baseline: refOf(changed.view, 'base'),
        }),
      ).fact,
      deltaMiss,
    )
  })

  it('delta: the baseline must be the readback request on another clock (origin, principal, plane, read)', () => {
    const write = request({ method: 'PATCH', body: '{"title":"two"}' })
    const alice = request({
      headers: { authorization: 'Bearer bind-alice', accept: 'application/json' },
    })
    const bindWith = (baseReq: SealInputRequest, rbReq: SealInputRequest = request()) => {
      const view = sealLiveEvidenceView([
        exchange('base', '/api/items/item-1', baseReq, '{"id":"item-1","title":"one"}'),
        exchange('claim', '/api/items/item-1', write),
        exchange('rb', '/api/items/item-1', rbReq, '{"id":"item-1","title":"two"}'),
      ])
      return view.bind(refOf(view, 'claim'), refOf(view, 'rb'), ['delta'], {
        baseline: refOf(view, 'base'),
      })
    }
    const deltaMiss = { kind: 'unobserved', suffix: 'delta_unobserved' }
    assert.equal('kind' in bindWith(request()), false)
    // Another principal's view of the object differs without any write.
    assert.deepEqual(missOf(bindWith(alice)).fact, deltaMiss)
    // An anonymous baseline (a public projection) is no pre-claim state of the reader.
    const anon = request({ headers: { accept: 'application/json' }, attestedAuthHeaders: [] })
    assert.deepEqual(missOf(bindWith(anon)).fact, deltaMiss)
    // The same path on another origin is another deployment's object.
    assert.deepEqual(
      missOf(bindWith(request({ origin: 'https://other.example.test' }))).fact,
      deltaMiss,
    )
    // A one-sided shaping header changes the projection, not the state.
    const shaped = request({
      headers: { authorization: 'Bearer bind-bob', accept: 'application/json', 'x-fields': 'all' },
    })
    assert.deepEqual(missOf(bindWith(shaped)).fact, deltaMiss)
    // A repeated write is its own delta: the readback must be a read.
    const post = request({ method: 'POST', body: '{"step":1}' })
    assert.deepEqual(missOf(bindWith(post, post)).fact, deltaMiss)
  })

  it('a response-only exchange leaves every request dimension unobserved; unobserved outranks contradiction', () => {
    assert.deepEqual(missOf(bindPair(request(), null, ['principal']).result).fact, {
      kind: 'unobserved',
      suffix: 'principal_unobserved',
    })
    const alice = request({ origin: 'https://other.example.test' })
    for (const dims of [
      ['origin', 'operation'],
      ['operation', 'origin'],
    ] as const) {
      const r = bindPair(request(), { ...alice, body: null }, dims, [
        '/api/items/item-1',
        '/graphql',
      ])
      assert.equal(missOf(r.result).fact.kind, 'contradicted')
    }
    const anon = request({
      origin: 'https://other.example.test',
      headers: {},
      attestedAuthHeaders: [],
    })
    for (const dims of [
      ['origin', 'principal'],
      ['principal', 'origin'],
    ] as const) {
      assert.deepEqual(missOf(bindPair(request(), anon, dims).result), {
        kind: 'miss',
        dimension: 'principal',
        fact: { kind: 'unobserved', suffix: 'principal_unobserved' },
      })
    }
  })
})

describe('EvidenceView.bind handles and brands (@kernel)', () => {
  const view = sealLiveEvidenceView([
    exchange('claim', '/api/items/item-1', request()),
    exchange('cite', '/api/items/item-1', request()),
  ])
  const claim = refOf(view, 'claim'),
    cite = refOf(view, 'cite')

  it('foreign, spread-cloned and forged claim / citation / baseline handles throw', () => {
    const other = sealLiveEvidenceView([exchange('cite', '/api/items/item-1', request())])
    const foreign = refOf(other, 'cite')
    for (const [c, x, b] of [
      [{ ...claim }, cite, null],
      [claim, { ...cite }, null],
      [claim, foreign, null],
      [foreign, cite, null],
      [claim, cite, { ...cite }],
      [claim, Object.freeze({}) as AttestedExchangeRef, null],
    ] as const) {
      assert.throws(
        () =>
          view.bind(c as AttestedExchangeRef, x as AttestedExchangeRef, ['origin'], {
            baseline: b,
          }),
        EvidenceViewForeignRefError,
      )
    }
  })

  it('missing, uncorroborated and self citations are typed misses; no dimension is requirement_unobserved', () => {
    const missing = view.ref('never-sealed')
    assert.ok('kind' in missing)
    assert.deepEqual(view.bind(claim, missing, ['origin'], NO_BASELINE), {
      kind: 'miss',
      dimension: null,
      fact: { kind: 'unobserved', suffix: 'exchange_not_in_view' },
    })
    assert.deepEqual(missOf(view.bind(claim, wrapClaim('cite'), ['origin'], NO_BASELINE)).fact, {
      kind: 'unobserved',
      suffix: 'claim_uncorroborated',
    })
    assert.deepEqual(missOf(view.bind(claim, claim, ['origin'], NO_BASELINE)).fact, {
      kind: 'unobserved',
      suffix: 'citation_is_claim',
    })
    assert.deepEqual(missOf(view.bind(claim, cite, [], NO_BASELINE)).fact, {
      kind: 'unobserved',
      suffix: 'requirement_unobserved',
    })
  })

  it('mints a frozen, value-less, view-owned BoundEvidence<D> that no other view owns or reads', () => {
    const bound = view.bind(claim, cite, ['origin', 'object', 'principal'], NO_BASELINE)
    assert.equal('kind' in bound, false)
    assert.equal(Object.isFrozen(bound), true)
    assert.deepEqual(Object.keys(bound), [])
    assert.equal(view.owns(bound as never), true)
    assert.equal(sealLiveEvidenceView([]).owns(bound as never), false)
    assert.throws(() => view.read(bound as never), EvidenceViewForeignRefError)
    if (!('kind' in bound)) {
      const exact: BoundEvidence<'origin' | 'object' | 'principal'> = bound
      // @ts-expect-error BoundEvidence is invariant: three bound dimensions never narrow into one
      const narrowed: BoundEvidence<'origin'> = bound
      void [exact, narrowed]
    }
    // @ts-expect-error a raw exchange id string is no citation handle
    assert.throws(() => view.bind(claim, 'cite', ['origin'], NO_BASELINE))
    // @ts-expect-error only registered binding dimensions exist
    assert.throws(() => view.bind(claim, cite, ['tenant'], NO_BASELINE))
  })

  it('shares one reject-suffix vocabulary with bindEvidence', () => {
    const b = bindEvidence([
      { dimension: 'origin', claim: ORIGIN, citation: 'https://other.example.test' },
    ])
    assert.ok(!b.bound)
    const viaView = bindPair(request(), request({ origin: 'https://other.example.test' }), [
      'origin',
    ])
    assert.equal(missOf(viaView.result).fact.suffix, evidenceBindingRejectSuffix(b))
  })
})

describe('evidence-binding / evidence-view import cycle stays broken (@kernel)', () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const kernel = resolve(root, 'src', 'server', 'kernel')
  const runtimeImports = (file: string): string[] => {
    const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest)
    const out: string[] = []
    for (const st of sf.statements) {
      const spec =
        ts.isImportDeclaration(st) || ts.isExportDeclaration(st) ? st.moduleSpecifier : undefined
      if (!spec || !ts.isStringLiteral(spec) || !spec.text.startsWith('.')) continue
      if (ts.isImportDeclaration(st)) {
        const clause = st.importClause
        if (clause?.isTypeOnly) continue
        const named = clause?.namedBindings
        const allTypes =
          clause !== undefined &&
          clause.name === undefined &&
          named !== undefined &&
          ts.isNamedImports(named) &&
          named.elements.every(e => e.isTypeOnly)
        if (allTypes) continue
      } else if (ts.isExportDeclaration(st) && st.isTypeOnly) continue
      out.push(resolve(dirname(file), spec.text))
    }
    return out
  }
  const closure = (entry: string): Set<string> => {
    const seen = new Set<string>([entry])
    const queue = [entry]
    while (queue.length > 0) {
      for (const dep of runtimeImports(queue.pop()!)) {
        if (!seen.has(dep)) {
          seen.add(dep)
          queue.push(dep)
        }
      }
    }
    return seen
  }
  const bindingModule = resolve(kernel, 'support', 'evidence-binding.ts')
  const typesModule = resolve(kernel, 'support', 'evidence-binding-types.ts')

  it('no evidence-view module reaches evidence-binding.ts or composite-terminal.ts at runtime', () => {
    for (const leaf of ['seal.ts', 'types.ts', 'wire-completeness.ts']) {
      const reach = closure(resolve(kernel, 'evidence-view', leaf))
      assert.equal(reach.has(bindingModule), false, `${leaf} reaches evidence-binding.ts`)
      assert.equal(reach.has(resolve(root, 'src', 'server', 'composite-terminal.ts')), false)
    }
    assert.equal(closure(resolve(kernel, 'evidence-view', 'seal.ts')).has(typesModule), true)
  })

  // pmr-59b34e222d6f: the vocabulary seals the host's one custody ADT, so it may type-import that host port only.
  it('the shared vocabulary module has no runtime imports, and evidence-binding.ts depends on it', () => {
    const sf = ts.createSourceFile(
      typesModule,
      readFileSync(typesModule, 'utf8'),
      ts.ScriptTarget.Latest,
    )
    const imports = sf.statements.filter(
      s => ts.isImportDeclaration(s) || ts.isImportEqualsDeclaration(s),
    )
    assert.deepEqual(
      imports.map(s =>
        ts.isImportDeclaration(s) &&
        s.importClause?.isTypeOnly === true &&
        ts.isStringLiteral(s.moduleSpecifier)
          ? s.moduleSpecifier.text
          : 'runtime-import',
      ),
      ['../../core/ports/kernel-host-ports.ts'],
    )
    assert.deepEqual(runtimeImports(typesModule), [])
    assert.equal(runtimeImports(bindingModule).includes(typesModule), true)
  })
})
