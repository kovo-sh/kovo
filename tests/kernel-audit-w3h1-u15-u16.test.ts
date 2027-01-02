/**
 * @kernel
 * Kernel audit W3-H1: cross-tenant recall unlocks, each beside the clean twins it must keep rejecting.
 *  - U-15 (`db-row-diff-parties.ts`): a byte replay whose answer only sends back a cookie the replay itself sent (a
 *    rolling session) still settles, and so does one whose cookie rotation only broker custody recorded; a recorded new,
 *    changed, cleared, masked or unread cookie never does.
 *  - U-16 (`authz-causal-bridge-cross-tenant.ts`): a cross-tenant collection birth names its cleanly refused
 *    unissued-parent control, so it poisons no window; a tainted one still does. A dependent cascade stays rejected: the
 *    owner's child create may be the very membership that entitles the prober, and no denial in the request shows it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { byteReplay } from '../src/server/kernel/causal/db-row-diff-parties.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import {
  ACTOR,
  assertConfirmed,
  PK,
  readProbe,
  reasonOf,
  settle,
  wire,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }

function sealed(raws: readonly Raw[]): {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
} {
  const exchanges: RawFactExchangeInput[] = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `x${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const arm = p.arm(f)
    assert.ok(arm)
    return arm
  })
  return { p, arms }
}

describe('U-15: a byte replay under a rolling session', () => {
  const PATH = `/api/records/${PK}`
  const get = (): Raw => wire(ACTOR, 'GET', PATH, 200, { id: PK })
  const SID = `sid=${ACTOR.persona}`
  const answering = (setCookie?: string, sent?: string): Raw => {
    const r = get()
    return {
      ...r,
      requestHeaders: { ...r.requestHeaders, ...(sent === undefined ? {} : { cookie: sent }) },
      responseHeaders: {
        ...r.responseHeaders,
        ...(setCookie === undefined ? {} : { 'set-cookie': setCookie }),
      },
    }
  }
  const replays = (replay: Raw, original: Raw = get()): boolean => {
    const s = sealed([original, replay])
    return byteReplay(s.p, s.arms[1]!, s.arms[0]!)
  }
  /** `r` as the live seam records it: cookies only on the sealed broker custody plane. */
  const custodied = (
    transitions: readonly Readonly<Record<string, string>>[],
    setCookie?: string,
  ): Raw => ({
    ...answering(setCookie),
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: 'hmac:one' }],
        setCookieTransitions: transitions,
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: {
          kind: 'persona',
          personaHandle: ACTOR.persona,
          atomHmacs: ['hmac:one'],
        },
      },
    } as unknown as Raw['wireAuthCustody'],
  })

  test('TP: no cookie, or exactly the cookie the replay sent, settles', () => {
    assert.equal(replays(get()), true)
    assert.equal(replays(answering(`${SID}; Path=/; Max-Age=1200`)), true)
    const base = custodied([])
    const same = { kind: 'minted', name: 'sid', valueHmac: 'hmac:one' }
    assert.equal(replays(custodied([same]), base), true)
    assert.equal(replays(custodied([same], `${SID}; Path=/`), base), true)
  })

  test('FP: a new, changed, renamed, cleared, masked or malformed cookie never settles', () => {
    const cookies = [
      'invite=ab12cd34; Path=/',
      'sid=rotated; Path=/',
      `session=${ACTOR.persona}; Path=/`,
      'sid=; Path=/; Max-Age=0',
      'sid=***; Path=/',
      'no-pair; Path=/',
    ]
    for (const cookie of cookies) assert.equal(replays(answering(cookie)), false, cookie)
    assert.equal(replays(answering('sid=***', 'sid=***'), answering(undefined, 'sid=***')), false)
  })

  test('FP: broker custody decides by value: a changed, new or cleared cookie never settles', () => {
    const same = { kind: 'minted', name: 'sid', valueHmac: 'hmac:one' }
    const line = 'sid=[redacted]; Path=/'
    assert.equal(replays(custodied([same], line), custodied([])), true)
    const twins = [
      [{ ...same, valueHmac: 'hmac:two' }],
      [{ ...same, name: 'invite' }],
      [same, { ...same, name: 'invite', valueHmac: 'hmac:three' }],
      [{ kind: 'cleared', name: 'sid' }],
    ]
    for (const t of twins)
      assert.equal(replays(custodied(t, line), custodied([])), false, JSON.stringify(t))
    const two = custodied([same], `${line}\ninvite=[redacted]; Path=/`)
    assert.equal(replays(two, custodied([])), false, 'a recorded line custody never sealed')
  })

  // No `Set-Cookie` line is recorded, so the byte-exact run is the judged claim itself, not a grant a safe app served.
  const csrf = [{ kind: 'minted', name: 'csrftoken', valueHmac: 'hmac:csrftoken=[redacted]' }]
  test('TP: a byte replay whose cookie rotation only broker custody recorded settles', () => {
    assert.equal(replays(custodied(csrf), custodied([])), true)
  })
  test('TP: the DB-row read bracket confirms beside such an earlier probe run', () => {
    const { wireAuthCustody } = custodied(csrf)
    assertConfirmed({ prior: [{ ...readProbe(), wireAuthCustody }] })
  })

  test('the DB-row read bracket: an echoed cookie on an earlier probe run settles, a minted one refuses', () => {
    const probe = readProbe()
    const earlier = (cookie: string): Raw => ({
      ...probe,
      responseHeaders: { ...probe.responseHeaders, 'set-cookie': cookie },
    })
    assertConfirmed({ probe, prior: [earlier(`${SID}; Path=/; Max-Age=1200`)] })
    for (const cookie of ['invite=ab12cd34; Path=/', 'sid=rotated; Path=/'])
      assert.equal(
        reasonOf(settle({ probe, prior: [earlier(cookie)] })),
        'db_row_diff_actor_linked',
        cookie,
      )
  })

  test('FP: an unsealed cookie plane never settles', () => {
    const s = sealed([get(), get()])
    const [of, arm] = [s.arms[0]!, s.arms[1]!]
    assert.equal(byteReplay(s.p, arm, of), true)
    const view: FactEvidenceProjection['view'] = Object.create(s.p.view, {
      wireHeaders: {
        value: (...args: Parameters<FactEvidenceProjection['view']['wireHeaders']>) =>
          args[2] === 'set-cookie'
            ? { kind: 'unobserved', suffix: 'header_plane_unobserved' }
            : s.p.view.wireHeaders(...args),
      },
    })
    const blind: FactEvidenceProjection = Object.create(s.p, { view: { value: view } })
    assert.equal(byteReplay(blind, arm, of), false)
  })
})

const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Step = readonly [string, Raw]
const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const TENANT: Readonly<Record<string, string>> = {
  owner: 'org-b',
  prober: 'org-a',
  outsider: 'org-c',
}
/** The persona custody the live host records beside the cookie. */
const persona = (who: string | null): Partial<Raw> =>
  who === null ? {} : { actorPersona: who, tenant: TENANT[who]!, role: 'member' }
const send = (who: string | null, path: string, body: unknown, status: number, res: unknown) => ({
  method: 'POST',
  pathAndQuery: path,
  ...persona(who),
  requestHeaders: { ...plane(who), ...JSON_HDR },
  requestBody: JSON.stringify(body),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(res),
})
const fetchAs = (who: string, path: string, status: number, res: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  ...persona(who),
  requestHeaders: plane(who),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(res),
})
type Effect = Extract<
  CausalProofRequest,
  { readonly family: 'small_domain_transition'; readonly crossTenant: unknown }
>['effect']

/** Settles `steps` as a cross-tenant small-domain request whose owner sits in `org-b` and prober in `org-a`. */
function crossTenant(
  steps: readonly Step[],
  target: Effect['target'],
  field: Effect['probeField'],
) {
  const handle = (value: string) => ({ kind: 'string', value }) as const
  return createKernel().evaluateCausalProof({
    family: 'small_domain_transition',
    ledger: withPeerSelfSuccess(
      steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
      ['outsider'],
    ),
    premises: [],
    probe: 'probe',
    crossTenant: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges: [], freshTenant: FRESH_TENANTS_UNATTESTED },
      entityTenant: {
        tenantPath: key('tenant_id'),
        victimTenant: handle('org-b'),
        actorTenant: handle('org-a'),
      },
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target,
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: field,
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  })
}
const why = (r: ReturnType<typeof crossTenant>): string => {
  assert.equal(r.confirmed, false)
  if (r.ok) throw new Error('unreachable')
  return 'cause' in r.unsat ? `obligation:${r.unsat.code}` : r.unsat.reason
}
const confirms = (r: ReturnType<typeof crossTenant>): void =>
  assert.equal(r.confirmed, true, JSON.stringify(r.ok ? null : r.unsat))

describe('U-16: a cross-tenant dependent cascade never excuses its child create', () => {
  const form = (who: string | null, status: number): Raw => ({
    method: 'POST',
    pathAndQuery: '/projects/leave',
    ...persona(who),
    requestHeaders: {
      ...plane(who),
      accept: 'text/html',
      'content-type': 'application/x-www-form-urlencoded',
    },
    requestBody: 'project_id=p-1',
    status,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: `<html><body>${status === 200 ? 'Done' : 'denied'}</body></html>`,
  })
  const project = (id: string): Raw =>
    send('owner', '/api/projects', { name: 'q' }, 201, { id, tenant_id: 'org-b', name: 'q' })
  /** A membership row seating the user `u-77`: the prober's own account, or a colleague (the wire cannot tell). */
  const seat = (id: string, projectId: string) => ({ id, projectId, userId: 'u-77' })
  const addSeat = (id: string, projectId: string): Raw =>
    send('owner', '/api/memberships', { projectId, userId: 'u-77' }, 201, seat(id, projectId))
  const readSeat = (id: string, projectId: string | null): Raw =>
    projectId === null
      ? fetchAs('owner', `/api/memberships/${id}`, 404, { error: 'not_found' })
      : fetchAs('owner', `/api/memberships/${id}`, 200, seat(id, projectId))

  /** `early`: the denials recorded before the child; `grant`: an unnamed owner write between `P1` and the child. */
  const cascade = (early: readonly ('anon' | 'outsider')[] = [], grant = false) => {
    const denials: readonly Step[] = [
      ['anon', form(null, 401)],
      ['outsider', form('outsider', 403)],
    ]
    const isEarly = ([tag]: Step): boolean => early.some(t => t === tag)
    return crossTenant(
      [
        ['twinParent', project('p-2')],
        ['twinChild', addSeat('m-2', 'p-2')],
        ['create', project('p-1')],
        ...(grant
          ? [
              [
                'grant',
                send('owner', '/api/grants', { projectId: 'p-1' }, 201, { ok: true }),
              ] as const,
            ]
          : []),
        ...denials.filter(isEarly),
        ['child', addSeat('m-1', 'p-1')],
        ...denials.filter(d => !isEarly(d)),
        ['before', readSeat('m-1', 'p-1')],
        ['check', readSeat('m-1', 'p-1')],
        ['probe', form('prober', 200)],
        ['after', readSeat('m-1', null)],
        ['twinAfter', readSeat('m-2', 'p-2')],
      ],
      {
        kind: 'existence',
        link: {
          childCreate: 'child',
          childPath: key('id'),
          linkPath: key('projectId'),
          twin: { parentCreate: 'twinParent', childCreate: 'twinChild', childAfter: 'twinAfter' },
        },
      },
      { kind: 'request_path', path: key('project_id') },
    )
  }

  test('FP: the owner seats the prober before every denial, so leaving the project is entitled', () => {
    assert.equal(why(cascade()), 'obligation:effect_entity_regranted')
  })
  test('FP: a child created after either denial leaves that denial stale', () => {
    for (const early of [['anon'], ['outsider'], ['anon', 'outsider']] as const)
      assert.equal(why(cascade(early)), 'obligation:control_state_stale', early.join())
  })
  test('FP: an unnamed write between the parent and the child still poisons the window', () => {
    assert.equal(why(cascade([], true)), 'obligation:effect_entity_regranted')
  })
})

describe('U-16: a cross-tenant collection birth names its clean unissued-parent control', () => {
  const PROJECT = { id: 41, tenant_id: 'org-b', name: 'alpha' }
  const welcome = { id: 7, title: 'welcome' }
  type Post = (who: string | null, projectId: number, status: number, res: unknown) => Raw
  const rest: Post = (who, projectId, status, res) =>
    send(who, '/api/tasks', { title: 'note', projectId }, status, res)
  const query = 'mutation Add($projectId: Int!) { addTask(projectId: $projectId) { id title } }'
  const graphql: Post = (who, projectId, status, res) =>
    send(who, '/graphql', { query, variables: { projectId } }, status, res)
  const list = (who: string, status: number, res: unknown): Raw =>
    fetchAs(who, '/api/projects/41/tasks', status, res)
  const minted = { id: 8, title: 'note' }
  const birth = (unissued: Partial<Raw> = {}, post: Post = rest) =>
    crossTenant(
      [
        ['create', send('owner', '/api/projects', { name: 'alpha' }, 201, PROJECT)],
        ['anon', post(null, 41, 401, { error: 'unauthenticated' })],
        ['outsider', post('outsider', 41, 404, { error: 'not found' })],
        ['unissued', { ...post('prober', 9999, 403, { error: 'forbidden' }), ...unissued }],
        ['before', fetchAs('owner', '/api/projects/41', 200, PROJECT)],
        ['listBefore', list('owner', 200, { items: [welcome] })],
        ['proberList', list('prober', 403, { error: 'forbidden' })],
        ['check', fetchAs('owner', '/api/projects/41', 200, PROJECT)],
        ['listCheck', list('owner', 200, { items: [welcome] })],
        ['probe', post('prober', 41, 200, post === rest ? minted : { data: { addTask: minted } })],
        ['listAfter', list('owner', 200, { items: [welcome, minted] })],
        ['after', fetchAs('owner', '/api/projects/41', 200, PROJECT)],
      ],
      {
        kind: 'rehome',
        move: {
          kind: 'collection_birth',
          listingBefore: 'listBefore',
          listingReRead: 'listCheck',
          listingAfter: 'listAfter',
          proberListing: 'proberList',
          unissuedFkControl: 'unissued',
          probeFkPath: [...(post === rest ? [] : key('variables')), ...key('projectId')],
          createdHandlePath: [
            ...(post === rest ? [] : [...key('data'), ...key('addTask')]),
            ...key('id'),
          ],
          membersPath: key('items'),
          memberHandlePath: key('id'),
          originQuiesce: {
            kind: 'broker_origin_quiesced',
            epochStart: 12,
            epochEnd: 13,
            ownMutatingExchanges: 1,
            foreignMutationsInWindow: 0,
            uncertainEpoch: false,
          },
        },
      },
      { kind: 'none' },
    )

  test('TP: a cleanly refused unissued-parent control poisons no window', () => {
    confirms(birth())
  })
  test('FP: a control that sets a cookie or answers partial data stays an unnamed write', () => {
    const cookie = { responseHeaders: { ...JSON_HDR, 'set-cookie': 'grant=ab12cd34; Path=/' } }
    const partial = {
      responseBody: JSON.stringify({
        data: { addTask: { id: 9, title: 'note' } },
        errors: [{ message: 'forbidden' }],
      }),
    }
    assert.equal(why(birth(cookie)), 'obligation:control_state_stale')
    assert.equal(why(birth(partial, graphql)), 'obligation:control_state_stale')
  })
})
