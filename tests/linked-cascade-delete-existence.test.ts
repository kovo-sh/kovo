/**
 * @kernel
 * Track 3: the canary-less dependent cascade delete (`./src/server/kernel/causal/linked-existence.ts`) behind the
 * causal evaluator's `small_domain_transition` `existence` target with a dependent-child `link`. The owner creates an
 * older sibling twin `P2 -> C2`, then `P1 -> C1`; the owner reads `C1` (linked to `P1`), an anonymous caller and a
 * third-tenant outsider are denied the probe's own form POST, the owner re-reads `C1`, the prober's form POST names
 * only `P1` and is answered by a PRG `302`, the owner's `C1` read is then absent, and a strictly later owner read of
 * `C2` is still served and linked to `P2`. Every clean twin below rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateCausalProof,
  type CausalProofEvaluation,
  type CausalProofSpec,
  type DimensionBoundedEffect,
  type SmallDomainTransitionEffect,
} from '../src/server/kernel/causal/evaluator.ts'
import { mapTargetArms, targetLinkArms } from '../src/server/kernel/causal/linked-existence.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app.example.test'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const FORM = 'application/x-www-form-urlencoded'

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const json = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const createBy = (who: string, path: string, body: unknown, served: unknown): Raw => ({
  method: 'POST',
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
  ...json(201, served),
})
const task = (id: string, projectId: string) => ({ id, projectId, title: 'draft' })
const readTask = (
  id: string,
  served: Raw['status'] | 'redirect_other' | 'redirect_self' | 'auth_sink',
  projectId = '',
): Raw => {
  const base = { method: 'GET', pathAndQuery: `/api/tasks/${id}`, requestHeaders: plane('owner') }
  if (served === 'redirect_other' || served === 'redirect_self')
    return {
      ...base,
      status: 302,
      responseHeaders: {
        ...HTML_HDR,
        location: served === 'redirect_self' ? base.pathAndQuery : '/projects',
      },
      responseBody: 'Found',
    }
  if (served === 'auth_sink')
    return {
      ...base,
      status: 302,
      responseHeaders: { ...HTML_HDR, location: '/login' },
      responseBody: 'Found',
    }
  return {
    ...base,
    ...(served === 200
      ? json(200, task(id, projectId))
      : json(served ?? 404, { error: 'not_found' })),
  }
}

interface Probe {
  readonly body: string
  /** The probe's served status (`302`: PRG to `/projects`). */
  readonly status: number
}
const formPost = (p: Probe, who: string | null, status: number, type = FORM): Raw => ({
  method: 'POST',
  pathAndQuery: '/projects/delete',
  requestHeaders: { ...plane(who), accept: 'text/html', 'content-type': type },
  requestBody: p.body,
  status,
  responseHeaders: status === 302 ? { ...HTML_HDR, location: '/projects' } : HTML_HDR,
  responseBody: status === 204 ? '' : status === 302 ? 'Found' : '<html><body>denied</body></html>',
})
const followUp: Raw = {
  method: 'GET',
  pathAndQuery: '/projects',
  requestHeaders: { ...plane('attacker'), accept: 'text/html' },
  status: 200,
  responseHeaders: HTML_HDR,
  responseBody: '<html><body><h1>Projects</h1></body></html>',
}

interface Fixture {
  readonly probe?: Probe
  /** Who files the child `C1` (default the owner). */
  readonly childBy?: string
  /** Owner reads of `C1`: before, re-read (after the controls), after the probe. */
  readonly before?: Raw
  readonly reRead?: Raw
  readonly after?: Raw
  /** The owner's later read of `C2`. */
  readonly twinAfter?: Raw
  /** The owner's create of the twin parent `P2` (default `POST /api/projects`, `P1`'s route). */
  readonly twinParent?: Raw
  /** The owner's create of the twin child `C2` (default `POST /api/tasks`, `C1`'s route). */
  readonly twinChild?: Raw
  /** `twin_late`: the twin pair is created after `P1 -> C1` (no longer older). */
  readonly order?: 'twin_first' | 'twin_late'
  readonly outsiderStatus?: number
  readonly anonStatus?: number
  /** Uncited exchanges recorded between the owner's re-read and the probe (R3-05 a5a9 early reads). */
  readonly early?: readonly Raw[]
  /** Exchanges recorded between the probe and the owner's `C1` readback (declared as other writes). */
  readonly between?: readonly Raw[]
  readonly probeField?: SmallDomainTransitionEffect['probeField']
  /** The probe's (and both controls') request media type (default urlencoded). */
  readonly contentType?: string
}

const PRG: Probe = { body: 'project_id=p-1', status: 302 }

/** The cascade round; returns the evaluator's verdict on the cross-tenant spec. */
function cascade(f: Fixture = {}): CausalProofEvaluation {
  const probe = f.probe ?? PRG
  const twin = [
    f.twinParent ??
      createBy('owner', '/api/projects', { name: 'older' }, { id: 'p-2', name: 'older' }),
    f.twinChild ?? createBy('owner', '/api/tasks', { projectId: 'p-2' }, task('t-2', 'p-2')),
  ]
  const target = [
    createBy('owner', '/api/projects', { name: 'quarterly' }, { id: 'p-1', name: 'quarterly' }),
    createBy(f.childBy ?? 'owner', '/api/tasks', { projectId: 'p-1' }, task('t-1', 'p-1')),
  ]
  const creates = f.order === 'twin_late' ? [...target, ...twin] : [...twin, ...target]
  const named = {
    before: f.before ?? readTask('t-1', 200, 'p-1'),
    anon: formPost(probe, null, f.anonStatus ?? 401, f.contentType),
    outsider: formPost(probe, 'outsider', f.outsiderStatus ?? 403, f.contentType),
    reRead: f.reRead ?? readTask('t-1', 200, 'p-1'),
    probe: formPost(probe, 'attacker', probe.status, f.contentType),
  }
  const tail = [
    followUp,
    ...(f.between ?? []),
    f.after ?? readTask('t-1', 404),
    f.twinAfter ?? readTask('t-2', 200, 'p-2'),
  ]
  const { probe: probeRaw, ...controls } = named
  const raws = [...creates, ...Object.values(controls), ...(f.early ?? []), probeRaw, ...tail]
  const exchanges = withPeerSelfSuccess(
    raws.map((r, i) => ({
      origin: ORIGIN,
      ...r,
      exchangeId: `ex-${i + 1}`,
      seq: i + 1,
      sentOrder: 2 * i,
      doneOrder: 2 * i + 1,
    })),
  )
  const all: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(all, sealLiveEvidenceView)
  assert.ok(p)
  const facts = all.filter(x => !x.exchangeId.startsWith('zz-own-'))
  const arms: CustodyArm[] = facts.map(fact => {
    const a = p.arm(fact)
    assert.ok(a)
    return a
  })
  const at = (i: number): CustodyArm => arms[i]!
  const [p2, c2, p1, c1] = f.order === 'twin_late' ? [2, 3, 0, 1] : [0, 1, 2, 3]
  const [before, anon, outsider, reRead, probeAt] = [4, 5, 6, 7, 8 + (f.early ?? []).length]
  const n = arms.length
  const betweenIds = facts.slice(probeAt + 2, n - 2).map(x => x.exchangeId)
  const effect: SmallDomainTransitionEffect = {
    kind: 'small_domain_transition',
    create: at(p1),
    entityOrigin: { kind: 'served_create' },
    entityPath: key('id'),
    target: {
      kind: 'existence',
      link: {
        childCreate: at(c1),
        childPath: key('id'),
        linkPath: key('projectId'),
        twin: { parentCreate: at(p2), childCreate: at(c2), childAfter: at(n - 1) },
      },
    },
    ownerBefore: at(before),
    stability: { kind: 're_read', arm: at(reRead) },
    write: at(probeAt),
    ownerAfter: at(n - 2),
    probeField: f.probeField ?? { kind: 'request_path', path: key('project_id') },
    anonControl: at(anon),
    outsider: { kind: 'peer_denied', ctrl: at(outsider), tenancy: 'cross_tenant' },
    otherWrites: betweenIds,
  }
  const spec: CausalProofSpec<'cross_tenant', DimensionBoundedEffect> = {
    claim: { dimension: 'cross_tenant', probe: at(probeAt) },
    control: { kind: 'peer_denied', ctrl: at(outsider), tenancy: 'cross_tenant' },
    entitlement: {
      kind: 'victim_tenancy',
      victim: at(p1),
      tenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
    },
    effect,
    premises: [],
  }
  return evaluateCausalProof(spec, p)
}

/** The primitive reason or first unmet obligation code of a reject. */
function rejectedWhy(r: CausalProofEvaluation): string {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  return 'kind' in r.unsat && r.unsat.kind === 'primitive'
    ? r.unsat.reason
    : String((r.unsat as { code: string }).code)
}

describe('Track 3 linked cascade delete: confirming TPs', () => {
  test('(e) a form POST naming only P1 (PRG 302) deletes C1; the older twin C2 stays served', () => {
    const r = cascade()
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.ok)
    assert.equal(r.evidence.effect, 'small_domain_transition')
    assert.equal(r.evidence.entropyBits, 0)
  })
  test('a framed multipart form probe naming only P1 is a decoded write (KFIX-2B): same cascade confirms', () => {
    const boundary = 'xYz'
    const body = `--${boundary}\r\nContent-Disposition: form-data; name="project_id"\r\n\r\np-1\r\n--${boundary}--\r\n`
    const r = cascade({
      probe: { body, status: 302 },
      contentType: `multipart/form-data; boundary=${boundary}`,
    })
    // The sealed request decode reads a header-framed multipart envelope (`operation-args.ts`); the value layer reads
    // the same field (`readFormBodyField`).
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.ok)
    assert.equal(r.evidence.effect, 'small_domain_transition')
  })
  test('a multipart form probe without a header-declared boundary stays undecoded (fail closed)', () => {
    const body = `--xYz\r\nContent-Disposition: form-data; name="project_id"\r\n\r\np-1\r\n--xYz--\r\n`
    const r = cascade({ probe: { body, status: 302 }, contentType: 'multipart/form-data' })
    assert.equal(rejectedWhy(r), 'probe_not_decoded_write')
  })
})

describe('Track 3 clean twins: every one rejects (0 FP)', () => {
  test('(a) the child linked to P1 was filed by the outsider, not the owner', () => {
    assert.equal(rejectedWhy(cascade({ childBy: 'outsider' })), 'linked_child_not_owner')
  })
  test('(b) the owner re-read after the controls already shows C1 gone (stale / emptied before the probe)', () => {
    assert.equal(rejectedWhy(cascade({ reRead: readTask('t-1', 404) })), 'stability_drift')
  })
  test('(b) the owner read before the probe shows C1 linked to another parent', () => {
    assert.equal(
      rejectedWhy(cascade({ before: readTask('t-1', 200, 'p-2') })),
      'before_entity_unbound',
    )
  })
  test('(c) the older twin C2 is also 404 (session expiry, TTL eviction or a global wipe)', () => {
    assert.equal(
      rejectedWhy(cascade({ twinAfter: readTask('t-2', 404) })),
      'linked_twin_not_intact',
    )
  })
  test('(c) the twin read bounces to the login page (an expired session)', () => {
    assert.equal(
      rejectedWhy(cascade({ twinAfter: readTask('t-2', 'auth_sink') })),
      'linked_twin_not_intact',
    )
  })
  test('(d) an auth-sink 302 on the C1 readback masquerades as absence', () => {
    assert.equal(rejectedWhy(cascade({ after: readTask('t-1', 'auth_sink') })), 'after_not_absent')
  })
  test('a non-auth-sink 302 owner read of C1 is no wire-credited absence', () => {
    assert.equal(
      rejectedWhy(cascade({ after: readTask('t-1', 'redirect_other') })),
      'after_not_absent',
    )
  })
  test('a session-refresh 302 back to the C1 read target is no absence (C1 still exists)', () => {
    assert.equal(
      rejectedWhy(cascade({ after: readTask('t-1', 'redirect_self') })),
      'after_not_absent',
    )
  })
  test('the twin child C2 is another entity class on another collection route', () => {
    const twinChild = createBy('owner', '/api/notes', { projectId: 'p-2' }, task('n-2', 'p-2'))
    const twinAfter = { ...readTask('n-2', 200, 'p-2'), pathAndQuery: '/api/notes/n-2' }
    assert.equal(rejectedWhy(cascade({ twinChild, twinAfter })), 'linked_twin_class_unbound')
  })
  test('the twin parent P2 is minted on another collection route than P1', () => {
    const twinParent = createBy('owner', '/api/folders', { name: 'older' }, { id: 'p-2' })
    assert.equal(rejectedWhy(cascade({ twinParent })), 'linked_twin_class_unbound')
  })
  test('the twin read of C2 goes through another route on the same collection', () => {
    const twinAfter = { ...readTask('t-2', 200, 'p-2'), pathAndQuery: '/api/tasks/t-2/detail' }
    assert.equal(rejectedWhy(cascade({ twinAfter })), 'linked_twin_read_unbound')
  })
  test('the twin "read" of C2 is an owner write that upserts it', () => {
    const twinAfter = { ...readTask('t-2', 200, 'p-2'), method: 'PUT' }
    assert.equal(rejectedWhy(cascade({ twinAfter })), 'linked_read_not_read_operation')
  })
  test('the C1 readback and the C2 twin read are owner writes, never reads', () => {
    const put = (r: Raw): Raw => ({ ...r, method: 'PUT' })
    const r = cascade({
      before: put(readTask('t-1', 200, 'p-1')),
      reRead: put(readTask('t-1', 200, 'p-1')),
      after: put(readTask('t-1', 404)),
      twinAfter: put(readTask('t-2', 200, 'p-2')),
    })
    assert.equal(rejectedWhy(r), 'linked_read_not_read_operation')
  })
  test('the C1 readback is a 403, not an absence', () => {
    assert.equal(rejectedWhy(cascade({ after: readTask('t-1', 403) })), 'after_not_absent')
  })
  test('the twin pair is created after P1 -> C1 (no older sibling)', () => {
    assert.equal(rejectedWhy(cascade({ order: 'twin_late' })), 'linked_twin_not_older')
  })
  test('the probe body names the child C1 itself (a direct delete, not a cascade)', () => {
    const r = cascade({ probe: { body: 'project_id=p-1&task_id=t-1', status: 302 } })
    assert.equal(rejectedWhy(r), 'probe_names_child')
  })
  test('the probe body names the twin parent P2, not P1', () => {
    const r = cascade({ probe: { body: 'project_id=p-2', status: 302 } })
    assert.equal(rejectedWhy(r), 'probe_parent_unbound')
  })
  test('a JSON probe body never binds the form parent', () => {
    const r = cascade({ probeField: { kind: 'none' } })
    assert.equal(rejectedWhy(r), 'probe_parent_unbound')
  })
  test('another write between the probe and the readback intrudes the quiet window', () => {
    const between = [createBy('owner', '/api/tasks/t-1/archive', {}, { ok: true })]
    assert.equal(rejectedWhy(cascade({ between })), 'effect_window_intruded')
  })
  test('the outsider control is served: the delete is not tenant-gated', () => {
    const r = cascade({ outsiderStatus: 200 })
    assert.equal(r.ok, false)
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
  })
  test('a 204 probe fails closed until an empty-2xx acceptance is minted (no PRG follow-up)', () => {
    assert.equal(
      rejectedWhy(cascade({ probe: { body: 'project_id=p-1', status: 204 } })),
      'probe_not_served',
    )
  })
})

describe('Track 3 target arm mapping', () => {
  test('a link-free target maps to itself and cites no arm', () => {
    const field = { kind: 'existence' } as const
    assert.equal(
      mapTargetArms(field, (id: string) => id.length),
      field,
    )
    assert.deepEqual(targetLinkArms(field), [])
  })
  test('a dependent link maps every cited arm', () => {
    const t = {
      kind: 'existence',
      link: {
        childCreate: 'c1',
        childPath: key('id'),
        linkPath: key('projectId'),
        twin: { parentCreate: 'p2', childCreate: 'c2', childAfter: 'r2' },
      },
    } as const
    const mapped = mapTargetArms(t, id => `#${id}`)
    assert.deepEqual(targetLinkArms(mapped), ['#c1', '#p2', '#c2', '#r2'])
  })
})

/**
 * The sealer (`kernel.evaluateCausalProof`): the cited link arms resolve to sealed arms and are NAMED, so the owner's
 * child and twin creates never fall into the ledger-derived write group (else `C1`'s create, between `P1` and the
 * owner's first read, would intrude the regrant window). Intra-tenant outranked-peer custody, a served `200` probe.
 */
describe('Track 3 linked cascade delete through the id-addressed sealer', () => {
  const formBy = (who: string | null, status: number, body = 'project_id=p-1'): Raw => ({
    ...formPost({ body, status }, who, status),
    responseHeaders: HTML_HDR,
    responseBody:
      status === 200 ? '<html><body>Deleted</body></html>' : '<html><body>denied</body></html>',
  })
  function sealed(over: { readonly twinAfter?: Raw; readonly body?: string } = {}) {
    const steps: readonly (readonly [string, Raw])[] = [
      [
        'twinParent',
        createBy('owner', '/api/projects', { name: 'older' }, { id: 'p-2', name: 'older' }),
      ],
      ['twinChild', createBy('owner', '/api/tasks', { projectId: 'p-2' }, task('t-2', 'p-2'))],
      ['create', createBy('owner', '/api/projects', { name: 'q' }, { id: 'p-1', name: 'q' })],
      ['child', createBy('owner', '/api/tasks', { projectId: 'p-1' }, task('t-1', 'p-1'))],
      ['anon', formBy(null, 401, over.body)],
      ['outsider', formBy('outsider', 403, over.body)],
      ['before', readTask('t-1', 200, 'p-1')],
      ['check', readTask('t-1', 200, 'p-1')],
      ['member', formBy('member', 403, over.body)],
      ['admin', formBy('admin', 403, over.body)],
      ['twin', { ...formBy('viewer', 403, over.body), method: 'GET', requestBody: null }],
      ['probe', formBy('viewer', 200, over.body)],
      ['after', readTask('t-1', 404)],
      ['twinAfter', over.twinAfter ?? readTask('t-2', 200, 'p-2')],
    ]
    const ledger = withPeerSelfSuccess(
      steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
    )
    return createKernel().evaluateCausalProof({
      family: 'small_domain_transition',
      ledger,
      premises: [],
      probe: 'probe',
      control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
      entitlement: {
        kind: 'outranked_peer_denied',
        victim: 'create',
        victimTenancy: 'same_tenant',
        peer: { kind: 'bound_denial', ctrl: 'admin' },
        peerTenancy: 'same_tenant',
        peerRole: 'outranks_actor',
        actorScopeTwinDenial: 'twin',
      },
      effect: {
        kind: 'small_domain_transition',
        create: 'create',
        entityPath: key('id'),
        target: {
          kind: 'existence',
          link: {
            childCreate: 'child',
            childPath: key('id'),
            linkPath: key('projectId'),
            twin: { parentCreate: 'twinParent', childCreate: 'twinChild', childAfter: 'twinAfter' },
          },
        },
        ownerBefore: 'before',
        stability: { kind: 're_read', arm: 'check' },
        ownerAfter: 'after',
        probeField: { kind: 'request_path', path: key('project_id') },
        anonControl: 'anon',
        outsiderControl: 'outsider',
        outsiderTenancy: 'cross_tenant',
        otherWrites: [],
      },
    })
  }
  const why = (r: ReturnType<typeof sealed>): string => {
    assert.equal(r.ok, false)
    if (r.ok) throw new Error('unreachable')
    return 'cause' in r.unsat ? `obligation:${r.unsat.code}` : r.unsat.reason
  }
  test('TP: the sealed cascade confirms with its link arms named (none in the write group)', () => {
    const r = sealed()
    assert.equal(r.ok, true, JSON.stringify(r.ok ? null : r.unsat))
  })
  test('clean twin: the sealed twin read is also 404', () => {
    assert.equal(why(sealed({ twinAfter: readTask('t-2', 404) })), 'linked_twin_not_intact')
  })
})

describe('R3-05 a5a9: the dependent child already gone before the probe (afterServedBeforeProbe)', () => {
  test("FP: the owner's exact C1 readback request reads a credited 404 after the re-read, before the probe", () => {
    assert.equal(rejectedWhy(cascade({ early: [readTask('t-1', 404)] })), 'effect_precedes_probe')
  })
  test('TP: the same uncited owner read of C1 before the probe still serves it linked to P1', () => {
    assert.equal(cascade({ early: [readTask('t-1', 200, 'p-1')] }).ok, true)
  })
  test("TP: another principal's 404 of C1 before the probe is a denial, never an absence", () => {
    const peer = { ...readTask('t-1', 404), requestHeaders: plane('outsider') }
    assert.equal(cascade({ early: [peer] }).ok, true)
  })
})
