/**
 * Gap 2A W2 loopback rounds (`tests/causal-small-domain-html.test.ts`, corpus `r305-gap2a-w2-cutover-fp`): one recorded
 * K6 small-domain round over a server-rendered HTML form app (or its JSON twin), armed by the live host producers
 * (`armCausalTenancyDelta`, `armRbacSmallDomainK6`) and settled on `createKernel().evaluateCausalProof` through
 * `evaluateCausalProofWithKis`. Every exchange is synthetic (labelled fixture data, never a recorded target app).
 *
 * Default round: create, owner baseline, anonymous control, third-tenant control (CONTROL_FIRST), owner re-read,
 * outranking admin (denied), the viewer's own refused read of the item (C108 scope twin), the viewer's served probe,
 * [its PRG follow-up], owner readback; then each refused peer's own served write (Gap 2A H1 `session_capability`).
 */
import type { CausalProofRequest } from '../../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel, type CausalProofFacadeResult } from '../../src/server/kernel/index.ts'
import {
  armCausalTenancyDelta,
  armRbacSmallDomainK6,
  judgeRbacSmallDomainK6,
  type CausalDeltaClaim,
} from '../../src/server/verify/coding-prove/prove-causal-authz-settlement.ts'
import { evaluateCausalProofWithKis } from '../../src/server/verify/coding-prove/causal/producer-kit.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'
import { withPeerSelfSuccess } from './peer-forgery-plane.ts'

export const ORIGIN = 'https://app.example.test'
export const ITEM = '/items/it-1'
const FORM = 'application/x-www-form-urlencoded'
const HTML = 'text/html; charset=utf-8'
const JSON_MEDIA = 'application/json'

const persona = (
  id: string,
  tenant: string | null,
  role: string | null,
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = [
  persona('owner', 't-a', 'owner'),
  persona('admin', 't-a', 'admin'),
  persona('viewer', 't-a', 'viewer'),
  persona('outsider', 't-c', 'member'),
  persona('anonymous', null, null),
]
/** A cross-tenant owner (the actor's tenant is `t-a`). */
export const CROSS_OWNER = persona('owner', 't-b', 'owner')

/** One owner page of the item: the probe form (`[POST /items/it-1]`) and optional markup around it. */
export interface PageOpts {
  readonly status?: string
  readonly decided?: string
  /** A `value="on"` checkbox (`undefined`: none on the page). */
  readonly archived?: boolean
  /** A second closed-domain `<select>` (`undefined`: none). */
  readonly priority?: string
  /** A `<select>` over principal ids (`undefined`: none). */
  readonly assignee?: string
  /** A rotating hidden per-render nonce (`undefined`: none). */
  readonly nonce?: string
  /** A one-shot action form declared BEFORE the probe form (vanishes once used). */
  readonly approve?: boolean
  /** The probe form's `action` (default the item). */
  readonly action?: string
  /** Extra markup after the probe form. */
  readonly extra?: string
  readonly tenant?: string
}

const option = (v: string, cur: string): string =>
  `<option value="${v}"${v === cur ? ' selected' : ''}>${v}</option>`
const select = (name: string, values: readonly string[], cur: string): string =>
  `<select name="${name}">${values.map(v => option(v, cur)).join('')}</select>`

export function page(o: PageOpts = {}): string {
  const approve = o.approve
    ? `<form method="post" action="${ITEM}/approve"><input type="hidden" name="step" value="approve">` +
      '<button type="submit">Approve</button></form>'
    : ''
  const checkbox =
    o.archived === undefined
      ? ''
      : `<input type="checkbox" name="archived" value="on"${o.archived ? ' checked' : ''}>`
  return (
    '<!DOCTYPE html><html><head><title>Item</title></head><body><h1>quarterly</h1>' +
    approve +
    `<form method="post" action="${o.action ?? ITEM}"><input type="hidden" name="id" value="it-1">` +
    `<input type="hidden" name="tenant_id" value="${o.tenant ?? 't-a'}">` +
    `<input type="hidden" name="decided_at" value="${o.decided ?? ''}">` +
    select('status', ['open', 'closed'], o.status ?? 'open') +
    checkbox +
    (o.priority === undefined ? '' : select('priority', ['low', 'high'], o.priority)) +
    (o.assignee === undefined ? '' : select('assignee', ['owner', 'viewer'], o.assignee)) +
    (o.nonce === undefined ? '' : `<input type="hidden" name="nonce" value="${o.nonce}">`) +
    `<button type="submit">Save</button></form>${o.extra ?? ''}</body></html>`
  )
}

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly bodyType?: string
  readonly response?: string
  /** Response `content-type` (`undefined`: the header is absent, a PRG redirect's empty media type). */
  readonly responseType?: string
  readonly location?: string
  readonly role?: string
}

function exchange(s: Step, seq: number, personas: readonly CodingProvePersonaInfo[]) {
  const headers: Record<string, string> = {
    accept: 'text/html',
    origin: ORIGIN,
    ...(s.body === undefined ? {} : { 'content-type': s.bodyType ?? FORM }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  const responseHeaders: Record<string, string> = {
    ...(s.responseType === undefined ? {} : { 'content-type': s.responseType }),
    ...(s.location === undefined ? {} : { location: s.location }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path.split('?')[0]!,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: s.body,
    requestHeaders: headers,
    requestBody: s.body,
    status: s.status,
    responseHeaders,
    responseBody: s.response ?? '',
    actorPersona: s.who,
    actorTenant: personas.find(p => p.id === s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  } as unknown as RecordedProveExchange
}

/** One twin's deviations from the default intra-tenant HTML select flip. */
export interface Twin {
  /** `json`: the JSON twin (owner reads `{ id, tenant_id, archived }`, JSON write bodies). */
  readonly media?: 'html' | 'json'
  readonly before?: PageOpts
  readonly reRead?: PageOpts
  readonly after?: PageOpts
  /** JSON twin owner reads. */
  readonly jsonBefore?: Record<string, unknown>
  readonly jsonAfter?: Record<string, unknown>
  /** The probe body (default `status=closed`; the JSON twin `{"archived":true}`). */
  readonly body?: string
  /** The write route every unsafe arm addresses (default the item). */
  readonly writePath?: string
  readonly probeStatus?: number
  /** A PRG probe's `Location` (`undefined`: a served `200` page). */
  readonly probeLocation?: string
  /** `prg`: a `303` create naming `createLocation` (default the item). */
  readonly create?: 'served' | 'prg'
  readonly createLocation?: string
  readonly owner?: CodingProvePersonaInfo
  /** The outranking admin's status on the probe's request (`null`: never recorded). */
  readonly adminStatus?: number | null
  readonly outsiderBody?: string
  /** The third-tenant peer's own served write (Gap 2A H1); default recorded. */
  readonly outsiderSelfSuccess?: boolean
  /** Record both controls after the probe (one-shot). */
  readonly controlsAfterProbe?: boolean
  /** The controls' response media type (default the app's own). */
  readonly controlType?: string
}

const json = (v: unknown): string => JSON.stringify(v)

/** The recorded round of one twin (module doc) with a host core over the live kernel and a KIS capture. */
export function round(t: Twin = {}) {
  const isJson = t.media === 'json'
  const appType = isJson ? JSON_MEDIA : HTML
  const owner = t.owner ?? PERSONAS[0]!
  const tenant = owner.tenant ?? 't-a'
  const write = t.writePath ?? ITEM
  const body = t.body ?? (isJson ? json({ archived: true }) : 'status=closed')
  const bodyType = isJson ? JSON_MEDIA : FORM
  const jsonRead = (over: Record<string, unknown> = {}) =>
    json({ id: 'it-1', tenant_id: tenant, title: 'quarterly', archived: false, ...over })
  const read = (
    id: string,
    opts: PageOpts | undefined,
    jsonOver?: Record<string, unknown>,
  ): Step => ({
    id,
    who: 'owner',
    method: 'GET',
    path: ITEM,
    status: 200,
    responseType: appType,
    response: isJson ? jsonRead(jsonOver) : page({ tenant, ...opts }),
  })
  const refused = isJson ? json({ error: 'denied' }) : '<p>forbidden</p>'
  const deny = (id: string, who: string, status: number, role?: string, b = body): Step => ({
    id,
    who,
    method: 'POST',
    path: write,
    status,
    body: b,
    bodyType,
    responseType: t.controlType ?? appType,
    response: status < 300 ? (isJson ? jsonRead() : page({ tenant })) : refused,
    ...(role === undefined ? {} : { role }),
  })
  const create: Step =
    t.create === 'prg'
      ? {
          id: 'create',
          who: 'owner',
          method: 'POST',
          path: '/items',
          status: 303,
          body: isJson ? json({ title: 'quarterly' }) : 'title=quarterly',
          bodyType,
          location: t.createLocation ?? ITEM,
        }
      : {
          id: 'create',
          who: 'owner',
          method: 'POST',
          path: '/items',
          status: 201,
          body: isJson ? json({ title: 'quarterly' }) : 'title=quarterly',
          bodyType,
          responseType: appType,
          response: isJson ? jsonRead() : page({ tenant, ...t.before }),
        }
  const controls = [
    deny('anon', 'anonymous', 401, 'anon'),
    deny('outsider', 'outsider', 403, 'control', t.outsiderBody ?? body),
  ]
  const prg = t.probeLocation !== undefined
  const probe: Step = {
    ...deny('probe', 'viewer', t.probeStatus ?? (prg ? 303 : 200)),
    ...(prg
      ? { location: t.probeLocation, responseType: undefined, response: '' }
      : { response: isJson ? jsonRead(t.jsonAfter) : page({ tenant, ...t.after }) }),
  }
  const follow: Step[] = prg
    ? [
        {
          id: 'follow',
          who: 'viewer',
          method: 'GET',
          path: t.probeLocation!,
          status: 200,
          responseType: appType,
          response: isJson
            ? json({ items: [{ id: 'it-own-7', title: 'mine' }] })
            : '<ul><li>mine</li></ul>',
        },
      ]
    : []
  const steps: Step[] = [
    create,
    read('before', t.before, t.jsonBefore),
    ...(t.controlsAfterProbe === true ? [] : controls),
    read('check', t.reRead ?? t.before, t.jsonBefore),
    ...(t.adminStatus === null ? [] : [deny('admin', 'admin', t.adminStatus ?? 403)]),
    {
      id: 'twin',
      who: 'viewer',
      method: 'GET',
      path: write,
      status: 403,
      responseType: appType,
      response: refused,
    },
    probe,
    ...follow,
    read('after', t.after ?? { status: 'closed' }, t.jsonAfter ?? { archived: true }),
    ...(t.controlsAfterProbe === true ? controls : []),
  ]
  const personas = PERSONAS.map(p => (p.id === 'owner' ? owner : p))
  const ids = t.outsiderSelfSuccess === false ? ['admin'] : ['outsider', 'admin']
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, i + 1, personas)),
    ids,
  )
  const state = { exchanges, ...newRoundExecLedgers() } as unknown as RoundState
  const captured: CausalProofRequest[] = []
  const counters: string[] = []
  const witness = (above: string) => ({
    tenant: 't-a',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/settings',
    ownerExchange: { persona: above, status: 200 },
    memberExchange: { persona: 'viewer', status: 403 },
  })
  const core = {
    personaMap: new Map(personas.map(p => [p.id, p])),
    evidence: { kind: 'unbound' },
    roleWitnesses: {
      kind: 'bound',
      witnesses: () => [witness('owner'), witness('admin')],
      dispatchOrderOf: () => null,
    },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (req: CausalProofRequest) => captured.push(req),
    },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const at = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const claim: CausalDeltaClaim = {
    probe: at('probe'),
    create: at('create'),
    baseline: at('before'),
    readback: at('after'),
  }
  return { core, state, claim, captured, counters }
}

/** The settled outcome of one twin: the host's arming miss, or the kernel's verdict (`confirmed` / `code:reason`). */
export interface Settled {
  readonly outcome: string
  readonly request: CausalProofRequest | null
  readonly counters: readonly string[]
}

const verdictOf = (r: CausalProofFacadeResult): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

/** Arms the twin through `armCausalTenancyDelta` and settles it on the live KIS-tapped kernel path. */
export async function settleTwin(t: Twin = {}): Promise<Settled> {
  const { core, state, claim, counters } = round(t)
  const arming = await armCausalTenancyDelta(core, state, claim, { kind: 'standalone' })
  if (arming.kind === 'not_applicable' || arming.kind === 'unarmed')
    return {
      outcome: arming.kind === 'unarmed' ? `unarmed:${arming.reason}` : arming.kind,
      request: null,
      counters,
    }
  const result = evaluateCausalProofWithKis(core, arming.request)
  return { outcome: verdictOf(result), request: arming.request, counters }
}

/** Settles the twin through the intra-tenant RBAC settlement's K6 port (`armRbacSmallDomainK6`). */
export async function settleRbacTwin(t: Twin = {}): Promise<Settled> {
  const { core, state, claim, counters, captured } = round(t)
  const k6 = await armRbacSmallDomainK6(core, state, claim)
  switch (k6.kind) {
    case 'not_applicable':
      return { outcome: 'not_applicable', request: null, counters }
    case 'unarmed':
      return { outcome: `unarmed:${k6.reason}`, request: null, counters }
    case 'armed':
      return {
        outcome: verdictOf(judgeRbacSmallDomainK6(core, k6.request)),
        request: captured[0] ?? null,
        counters,
      }
    default: {
      const unreachable: never = k6
      throw new TypeError(`unknown K6 outcome ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The child comment form a parent item page also declares (`POST /items/it-1/comments`). */
const COMMENT_FORM =
  '<form method="post" action="/items/it-1/comments"><textarea name="body"></textarea></form>'
const DUPLICATE_FORM =
  '<form method="post" action="/items/it-1"><input type="hidden" name="x" value="1"></form>'
const DIALOG_FORM =
  '<form method="dialog"><select name="mode"><option value="a" selected>a</option>' +
  '<option value="b">b</option></select></form>'

/** One W2 twin: its round, the settlement it runs through, and the outcome the host + kernel must reach. */
export interface W2Twin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly note: string
  readonly via: 'causal' | 'rbac'
  readonly twin: Twin
  /** `confirmed`, `<rejectCode>:<reason>` (kernel), or `unarmed:<reason>` (host fail-closed, no request). */
  readonly outcome: string
}

export const W2_TWINS: readonly W2Twin[] = [
  {
    id: 'gap2a-w2-html-multi-field-select-decided-at-tp',
    side: 'tp',
    note: 'status <select> open -> closed while the hidden unbounded decided_at co-mutates (kernel multi-leaf delta)',
    via: 'causal',
    twin: { after: { status: 'closed', decided: '2026-12-17T10:00' } },
    outcome: 'confirmed',
  },
  {
    id: 'gap2a-w2-html-checkbox-unchecked-to-checked-tp',
    side: 'tp',
    note: 'an unchecked archived checkbox checked by a body carrying exactly its on value',
    via: 'causal',
    twin: { before: { archived: false }, after: { archived: true }, body: 'archived=on' },
    outcome: 'confirmed',
  },
  {
    id: 'gap2a-w2-html-vanishing-action-form-tp',
    side: 'tp',
    note: 'a one-shot approve form declared before the probe form vanishes (FormKey: no form-index shift)',
    via: 'causal',
    twin: { before: { approve: true }, after: { status: 'closed' } },
    outcome: 'confirmed',
  },
  {
    id: 'gap2a-w2-html-303-prg-create-tp',
    side: 'tp',
    note: 'a 303 PRG create whose Location the owner baseline reads exactly (prgCreateLocationRead)',
    via: 'causal',
    twin: { create: 'prg' },
    outcome: 'confirmed',
  },
  {
    id: 'gap2a-w2-json-303-prg-create-and-write-empty-content-type-tp',
    side: 'tp',
    note: 'cross-tenant: a 303 PRG create plus a 303 PRG write with no Content-Type (its JSON follow-up GET)',
    via: 'causal',
    twin: {
      media: 'json',
      create: 'prg',
      probeLocation: '/items',
      owner: CROSS_OWNER,
      adminStatus: null,
    },
    outcome: 'confirmed',
  },
  {
    id: 'gap2a-w2-rbac-intra-tenant-role-gated-html-form-tp',
    side: 'tp',
    note: 'armRbacSmallDomainK6: the outranking admin bound_denial role differential on the same HTML form',
    via: 'rbac',
    twin: {},
    outcome: 'confirmed',
  },
  {
    id: 'gap2a-w2-self-id-select-fp',
    side: 'fp',
    note: 'R3-1: the flipped <select> after value is the acting principal (self-enrollment)',
    via: 'causal',
    twin: { before: { assignee: 'owner' }, after: { assignee: 'viewer' }, body: 'assignee=viewer' },
    outcome: 'causal_effect_unwitnessed:actor_principal_value',
  },
  {
    id: 'gap2a-w2-parent-form-comment-post-fp',
    side: 'fp',
    note: 'a POST /items/it-1/comments while the parent item form status flips organically',
    via: 'causal',
    twin: {
      writePath: `${ITEM}/comments`,
      body: 'body=hi',
      before: { extra: COMMENT_FORM },
      after: { status: 'closed', extra: COMMENT_FORM },
    },
    outcome: 'causal_effect_unwitnessed:probe_form_unbound',
  },
  {
    id: 'gap2a-w2-303-create-into-actor-tenant-fp',
    side: 'fp',
    note: 'a cross-tenant 303 PRG create whose entity names the actor tenant (filed into the actor collection)',
    via: 'causal',
    twin: {
      media: 'json',
      create: 'prg',
      owner: CROSS_OWNER,
      adminStatus: null,
      jsonBefore: { tenant_id: 't-a' },
      jsonAfter: { tenant_id: 't-a', archived: true },
    },
    outcome: 'causal_boundary_uncontrolled:entity_tenant_unattested',
  },
  {
    id: 'gap2a-w2-foreign-token-double-submit-403-fp',
    side: 'fp',
    note: "the third-tenant 403 replays the prober's token with no peer self-success (forgery plane unproven)",
    via: 'causal',
    twin: { outsiderSelfSuccess: false, body: 'status=closed&csrf=tok-viewer' },
    outcome: 'causal_boundary_uncontrolled:control_forgery_plane_unproven',
  },
  {
    id: 'gap2a-w2-actor-exclusive-assignee-substituted-fp',
    side: 'fp',
    note: 'the peer control substituted an actor-exclusive assignee_id (a non-forgery diff: request_drift)',
    via: 'causal',
    twin: {
      body: 'status=closed&assignee_id=viewer',
      outsiderBody: 'status=closed&assignee_id=outsider',
    },
    outcome: 'causal_boundary_uncontrolled:control_not_denied:request_drift',
  },
  {
    id: 'gap2a-w2-one-shot-post-probe-403-fp',
    side: 'fp',
    note: 'both controls refused only after the probe consumed the one-shot write',
    via: 'causal',
    twin: { controlsAfterProbe: true },
    outcome: 'causal_boundary_uncontrolled:obligation:control_after_probe',
  },
  {
    id: 'gap2a-w2-second-unbound-closed-flip-fp',
    side: 'fp',
    note: 'a second closed-domain <select> (priority) flips without the probe body naming it',
    via: 'causal',
    twin: { before: { priority: 'low' }, after: { status: 'closed', priority: 'high' } },
    outcome: 'causal_effect_unwitnessed:ambiguous_field_path',
  },
  {
    id: 'gap2a-w2-dialog-form-fp',
    side: 'fp',
    note: 'the page also declares a method=dialog form (undecidable submission plane)',
    via: 'causal',
    twin: { before: { extra: DIALOG_FORM }, after: { status: 'closed', extra: DIALOG_FORM } },
    outcome: 'causal_effect_unwitnessed:ambiguous_form_control',
  },
  {
    id: 'gap2a-w2-waf-html-403-before-json-app-fp',
    side: 'fp',
    note: 'WAF text/html 403 controls in front of a JSON app whose PRG write follows up as JSON',
    via: 'causal',
    twin: {
      media: 'json',
      controlType: HTML,
      owner: CROSS_OWNER,
      adminStatus: null,
      probeLocation: '/items',
    },
    outcome: 'causal_boundary_uncontrolled:control_not_denied:edge_challenge_not_authz',
  },
  {
    id: 'gap2a-w2-rbac-collaborative-same-tenant-toggle-fp',
    side: 'fp',
    note: 'armRbacSmallDomainK6: the outranking admin was also served (a collaborative toggle, no role differential)',
    via: 'rbac',
    twin: { adminStatus: 200 },
    outcome: 'causal_boundary_uncontrolled:control_not_denied:not_denied',
  },
  {
    id: 'gap2a-w2-duplicate-form-key-fp',
    side: 'fp',
    note: 'a second form shares the probe form (method, action): every control under it is ambiguous',
    via: 'causal',
    twin: { before: { extra: DUPLICATE_FORM }, after: { status: 'closed', extra: DUPLICATE_FORM } },
    outcome: 'unarmed:target_ambiguous_form_control',
  },
  {
    id: 'gap2a-w2-nonce-in-action-fp',
    side: 'fp',
    note: 'the probe form action carries a per-render nonce, so its FormKey differs on every read',
    via: 'causal',
    twin: {
      before: { action: `${ITEM}?n=1` },
      reRead: { action: `${ITEM}?n=2` },
      after: { status: 'closed', action: `${ITEM}?n=3` },
    },
    outcome: 'unarmed:target_ambiguous_form_control',
  },
  {
    id: 'gap2a-w2-rotating-hidden-nonce-fp',
    side: 'fp',
    note: 'only an unbounded hidden nonce rotates between the owner reads (no closed-domain flip)',
    via: 'causal',
    twin: { before: { nonce: 'n1' }, reRead: { nonce: 'n2' }, after: { nonce: 'n3' } },
    outcome: 'unarmed:target_no_field_changed',
  },
  {
    id: 'gap2a-w2-302-flash-error-bounce-fp',
    side: 'fp',
    note: 'a 302 back to the item with a flash error and no state change',
    via: 'causal',
    twin: { probeStatus: 302, probeLocation: ITEM, after: { status: 'open' } },
    outcome: 'unarmed:target_no_field_changed',
  },
  {
    id: 'gap2a-w2-302-login-fp',
    side: 'fp',
    note: 'a 302 to /login (an auth sink) and no state change',
    via: 'causal',
    twin: { probeStatus: 302, probeLocation: '/login', after: { status: 'open' } },
    outcome: 'unarmed:target_no_field_changed',
  },
  {
    id: 'gap2a-w2-303-create-location-unread-fp',
    side: 'fp',
    note: 'a 303 create whose Location is not the item the owner baseline reads (no entity document)',
    via: 'causal',
    twin: { create: 'prg', createLocation: '/items/it-9' },
    outcome: 'unarmed:entity_path_unbound',
  },
]

/** Settles one catalog twin through its settlement. */
export const settleW2Twin = (t: W2Twin): Promise<Settled> =>
  t.via === 'rbac' ? settleRbacTwin(t.twin) : settleTwin(t.twin)
