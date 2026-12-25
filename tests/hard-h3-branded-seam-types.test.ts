/**
 * The four branded seam types and their single parsers. The `@ts-expect-error` lines are checked by `tsc`: if a brand
 * widens back to its raw type the directive goes unused and the typecheck fails. The runtime cases pin each parser.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  framingHeadersOf,
  NO_FRAMING_HEADERS,
  type FramingHeaderSet,
} from '../src/server/core/http/framing-headers.ts'
import {
  brandPhase1AbortSignal,
  brandPhase2AbortSignal,
  type Phase1AbortSignal,
  type Phase2AbortSignal,
} from '../src/server/core/lifecycle/phase-signals.ts'
import {
  parseRepoRelativePath,
  type RepoRelativePath,
} from '../src/server/core/path/repo-relative-path.ts'
import type { AdjudicatorExploreRequest } from '../src/server/core/ports/post-worker-adjudicator.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  parseSourceOperationKey,
  type CanonicalOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import type { LeadAnchor } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SourceAnchorPacket } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import type { V9EgressCtx } from '../src/server/engine/live-egress.ts'
import type { openReviewWall } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import type { ReplayHop } from '../src/server/verify/coding-prove/prove-rbac-witness-plumbing.ts'
import type { pinRepoIntake } from '../src/server/verify/policy-corroboration/intake-pin.ts'
import { operationKey, repoPath } from './helpers/branded-seams.ts'

/** Type-only (never called): each misuse is one compile error beside its positive control. */
export function phaseSignalContracts(
  raw: AbortSignal,
  phase1: Phase1AbortSignal,
  phase2: Phase2AbortSignal,
  egress: V9EgressCtx,
  seam: V9Option7ExecutionSeam,
  open: typeof openReviewWall,
  pin: typeof pinRepoIntake,
): void {
  const { runtime } = egress.host
  seam.v9AdjudicatorTransportOf(0, phase2)
  // @ts-expect-error a raw signal never opens the review's egress
  seam.v9AdjudicatorTransportOf(0, raw)
  // @ts-expect-error the scan's signal never opens the review's egress
  seam.v9AdjudicatorTransportOf(0, phase1)
  // @ts-expect-error nor does the signal of an egress that may be the scan's
  seam.v9AdjudicatorTransportOf(0, egress.host.signal)
  open({ signal: phase2, runtime }, 1)
  // @ts-expect-error the review wall never hangs off the scan's signal
  open({ signal: phase1, runtime }, 1)
  // @ts-expect-error a raw signal names no phase
  open({ signal: raw, runtime }, 1)
  void pin('/repo', '/pins', phase2)
  // @ts-expect-error the intake is pinned under the review's mandate
  void pin('/repo', '/pins', phase1)
  const pass: AdjudicatorExploreRequest['passSignal'] = phase2
  // @ts-expect-error a round's pass signal is never the scan's
  const scanPass: AdjudicatorExploreRequest['passSignal'] = phase1
  // @ts-expect-error and a review signal is never the scan's either
  const swapped: Phase1AbortSignal = phase2
  void [pass, scanPass, swapped]
}

export function parsedValueContracts(
  raw: string,
  key: CanonicalOperationKey,
  path: RepoRelativePath,
  framing: FramingHeaderSet,
  pairs: readonly (readonly [string, string])[],
): void {
  const lead: LeadAnchor['route'] = key
  // @ts-expect-error an unparsed string anchors no lead
  const rawLead: LeadAnchor['route'] = raw
  // @ts-expect-error operationPartsOf reads parsed keys only
  operationPartsOf(raw)
  const anchor: SourceAnchorPacket['path'] = path
  // @ts-expect-error an unparsed string anchors no source
  const rawAnchor: SourceAnchorPacket['path'] = raw
  const hop: ReplayHop['framingHeaders'] = framing
  // @ts-expect-error a raw string is no framing
  const rawHop: ReplayHop['framingHeaders'] = raw
  // @ts-expect-error unfiltered header pairs are no framing
  const rawPairs: ReplayHop['framingHeaders'] = pairs
  // @ts-expect-error one brand never stands in for another
  const crossed: RepoRelativePath = key
  void [lead, rawLead, anchor, rawAnchor, hop, rawHop, rawPairs, crossed]
}

describe('phase signals', () => {
  it('a constructor keeps the signal itself: same identity, same abort', () => {
    const controller = new AbortController()
    const phase1 = brandPhase1AbortSignal(controller.signal)
    const phase2 = brandPhase2AbortSignal(controller.signal)
    assert.equal(phase1, controller.signal)
    assert.equal(phase2, controller.signal)
    assert.equal(phase2.aborted, false)
    controller.abort(new Error('stop'))
    assert.equal(phase1.aborted, true)
    assert.equal(phase2.reason, controller.signal.reason)
  })
})

describe('parseCanonicalOperationKey', () => {
  it('keeps the dispatch query and the protocol op, and folds path ids', () => {
    const cases: readonly (readonly [string, string])[] = [
      ['post /index.php?action=approve', 'POST /index.php?action=approve'],
      ['POST /graphql#gql:query:GetOrder', 'POST /graphql#gql:query:GetOrder'],
      ['GET /orders/42', 'GET /orders/:id'],
      ['GET /orders/43/', 'GET /orders/:id'],
      ['GET /orders?sort=asc', 'GET /orders'],
      ['GET /docs#section', 'GET /docs'],
    ]
    for (const [raw, want] of cases) {
      const key = operationKey(raw)
      assert.equal(key, want)
      assert.equal(parseCanonicalOperationKey(key), key, 'a parsed key is a fixed point')
    }
  })
  it('refuses a text that is not METHOD /path', () => {
    for (const raw of ['', 'GET', '/orders', 'GET orders', 'GET /a b', 'GET https://h.test/a'])
      assert.equal(parseCanonicalOperationKey(raw), null, raw)
  })
  it('reads source placeholders as :name and splits a key into its parts', () => {
    assert.equal(parseSourceOperationKey('GET /orders/{orderId}'), 'GET /orders/:orderId')
    assert.deepEqual(operationPartsOf(operationKey('POST /index.php?action=approve')), {
      method: 'POST',
      template: '/index.php',
      dispatch: 'action=approve',
      opId: '',
    })
    assert.equal(operationPartsOf(operationKey('POST /g#gql:query:me')).opId, 'gql:query:me')
  })
})

describe('parseRepoRelativePath', () => {
  it('drops one mount prefix', () => {
    for (const raw of ['src/app.ts', './src/app.ts', '/repos/src/app.ts'])
      assert.equal(repoPath(raw), 'src/app.ts')
  })
  it('names a redundant spelling as respelled, never as ok', () => {
    for (const raw of ['/repos/./src/app.ts', '././src/app.ts', 'src//app.ts', 'src/./app.ts'])
      assert.deepEqual(parseRepoRelativePath(raw), { kind: 'respelled', path: 'src/app.ts' }, raw)
  })
  it('fails closed on escapes, malformed paths and secrets', () => {
    const cases: readonly (readonly [string, string])[] = [
      ['', 'INVALID_PATH'],
      ['/repos/', 'INVALID_PATH'],
      ['.', 'INVALID_PATH'],
      ['a\\b', 'INVALID_PATH'],
      ['src/a\0.ts', 'INVALID_PATH'],
      ['/repos/./', 'INVALID_PATH'],
      ['/repos/./.env', 'SECRET_PATH'],
      ['../etc/passwd', 'PATH_TRAVERSAL'],
      ['/repos/../etc/passwd', 'PATH_TRAVERSAL'],
      ['src/../../x', 'PATH_TRAVERSAL'],
      ['/etc/passwd', 'PATH_OUTSIDE_REPO'],
      ['/repos//etc/passwd', 'PATH_OUTSIDE_REPO'],
      ['.env', 'SECRET_PATH'],
      ['/repos/.git/config', 'SECRET_PATH'],
    ]
    for (const [raw, code] of cases) {
      const parsed = parseRepoRelativePath(raw)
      assert.equal(parsed.kind === 'rejected' && parsed.code, code, JSON.stringify(raw))
    }
  })
})

describe('framingHeadersOf', () => {
  const headers = {
    'X-Requested-With': 'fetch',
    Accept: 'application/json',
    Cookie: 'sid=1',
    Authorization: 'Bearer t',
    'x-request-id': 'r1',
    Date: 'now',
    traceparent: '00-1',
    'x-session-key': 'k',
  }
  it('keeps the framing sorted; no caller can let a credential or volatile name through', () => {
    assert.deepEqual(
      framingHeadersOf(headers, lower => lower === 'x-session-key'),
      [
        ['Accept', 'application/json'],
        ['X-Requested-With', 'fetch'],
      ],
    )
    assert.deepEqual(
      framingHeadersOf(headers, () => false).map(([name]) => name),
      ['Accept', 'X-Requested-With', 'x-session-key'],
    )
  })
  it('an absent header plane has no framing', () => {
    assert.deepEqual(
      framingHeadersOf(undefined, () => false),
      NO_FRAMING_HEADERS,
    )
    assert.equal(NO_FRAMING_HEADERS.length, 0)
  })
})
