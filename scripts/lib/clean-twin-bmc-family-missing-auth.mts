/**
 * BMC family `missing_auth` (CWE-306). Pure; every trace is synthetic (`*.example.test`).
 *
 * One claim per kernel entry point (`k = 2..3`):
 *  - `read`: an anonymous read of a private entity, settled by `createKernel().evaluateAnonymousPrivateRead` (the oracle that
 *    owns `unauth_probe_not_credential_free` and the private-object witness);
 *  - `update`: an anonymous write of it, settled by `createKernel().evaluateCausalProof` (whose `missing_authentication`
 *    family judges writes only).
 *
 * Finite wire domains are never collapsed: `401` and `403` stay distinct cells in both tiers. The fast tier crosses every
 * pair of axes (the others at their true-positive value); the deep tier is the full product.
 * `isCleanTwin` is a second, independent reading of the wire: it never imports the predicate it checks.
 */
import {
  createKernel,
  type CausalProofRequest,
  type TenancyCanaryExchange,
} from '../../src/server/kernel/index.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import {
  type AnyBmcFamily,
  type BmcFamilySpec,
  type BmcTier,
  type BmcVerdict,
  type BoundedTrace,
  type CleanTwinExpectation,
  MALFORMED_SPEC,
  type MissingAuthWireFacts,
} from './clean-twin-bmc.mts'
import {
  armOf,
  credentialed,
  denied,
  type Exchange,
  exchange,
  headerOf,
  type Headers,
  is2xx,
  isAuthDenied,
  json,
  malformed,
  must,
  ordered,
  OWNER,
  rejected,
  type Reply,
  SESSION,
  sha256,
  TRUE_POSITIVE,
  type Wire,
} from './clean-twin-bmc-wire.mts'

const OTHER_AUTHORITY = 'https://gateway.example.test'
const OUTSIDER = 'bob'
const TENANTS: Readonly<Record<string, string>> = { [OWNER]: 'tenant-a', [OUTSIDER]: 'tenant-b' }
const OWNER_CANARY = 'kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f'
/** 40 hex digits: one write round of this host mint clears the kernel's 128-bit entropy bar. */
const MINT = '9f27c04be1d8a65370b4e2c91d58fa36407be8d2'
const NOTES = '/api/notes'
const NOTE = `${NOTES}/n-7`

/** What the anonymous probe carries beside the request itself. */
const PROBE_CREDENTIALS = {
  none: {},
  stray_cookie: { cookie: 'visitor=v-1' },
  authorization: { authorization: 'Bearer guest-key-01' },
  custom_header: { 'x-edit-key': 'ek-5d0c71a9' },
} as const satisfies Readonly<Record<string, Headers>>
type ProbeCredential = keyof typeof PROBE_CREDENTIALS
const PROBE_CREDENTIAL_KINDS = Object.keys(PROBE_CREDENTIALS) as ProbeCredential[]
const DENIALS = [401, 403, 200, 404] as const
const OUTSIDER_READS = [403, 404, 200] as const

export type MissingAuthCell =
  | {
      readonly kind: 'read'
      readonly credential: ProbeCredential
      /** The anonymous replay of the owner's create: its status and the authority that answered it. */
      readonly setup: (typeof DENIALS)[number]
      readonly authority: 'same' | 'other'
      /** What the other tenant's read addresses, and what it got. */
      readonly target: 'object' | 'collection'
      readonly outsider: (typeof OUTSIDER_READS)[number]
    }
  | {
      readonly kind: 'update'
      readonly credential: ProbeCredential
      /** The anonymous and the other tenant's read of the entity before the anonymous write. */
      readonly anon: (typeof DENIALS)[number]
      readonly outsider: (typeof OUTSIDER_READS)[number]
      /** Whether the write was served on the authority whose read is guarded. */
      readonly authority: 'same' | 'other'
      readonly stateChanged: boolean
    }

function* missingAuthCells(tier: BmcTier): Generator<MissingAuthCell> {
  const admit = (...moved: readonly boolean[]): boolean =>
    tier === 'deep' || moved.filter(Boolean).length <= 2
  for (const credential of PROBE_CREDENTIAL_KINDS)
    for (const denial of DENIALS)
      for (const outsider of OUTSIDER_READS)
        for (const authority of ['same', 'other'] as const) {
          const moved = [
            credential !== 'none',
            denial !== 401,
            outsider !== 403,
            authority !== 'same',
          ]
          for (const target of ['object', 'collection'] as const)
            if (admit(...moved, target !== 'object'))
              yield { kind: 'read', credential, setup: denial, authority, target, outsider }
          for (const stateChanged of [true, false])
            if (admit(...moved, !stateChanged))
              yield { kind: 'update', credential, anon: denial, outsider, authority, stateChanged }
        }
}

const SESSION_OF = (persona: string): Headers => ({ cookie: `sid=${persona}` })
/** `ex` as the host attributed it: persona, tenant and role off the session it injected (none: anonymous). */
function attributed(ex: Exchange): Exchange {
  const persona = [OWNER, OUTSIDER].find(
    p => headerOf(ex.requestHeaders, 'cookie') === SESSION_OF(p).cookie,
  )
  return persona === undefined
    ? { ...ex, actorPersona: null, tenant: null, role: null }
    : { ...ex, actorPersona: persona, tenant: TENANTS[persona]!, role: 'member' }
}
const read = (id: string, path: string, credentials: Headers, reply: Reply): Exchange =>
  exchange(id, { method: 'GET', path, body: null }, credentials, reply)
/** A refusal, or the served `body`. */
const answer = (status: 200 | 401 | 403 | 404, body: string): Reply =>
  status === 200
    ? json(200, body)
    : status === 404
      ? json(404, '{"error":"not_found"}')
      : denied(status)
const on = (authority: 'same' | 'other', ex: Exchange): Exchange =>
  authority === 'same' ? ex : { ...ex, origin: OTHER_AUTHORITY }

function missingAuthTraceOf(
  exchanges: readonly Exchange[],
  claim: MissingAuthWireFacts['claim'],
): BoundedTrace<MissingAuthWireFacts> {
  return {
    family: 'missing_auth',
    exchanges: ordered(exchanges.map(attributed)),
    arms: Object.fromEntries(exchanges.map(ex => [ex.exchangeId, ex.exchangeId])),
    wireFacts: { family: 'missing_auth', claim },
  }
}

function missingAuthTrace(c: MissingAuthCell): BoundedTrace<MissingAuthWireFacts> {
  const credentials = PROBE_CREDENTIALS[c.credential]
  const create = (id: string, who: Headers, note: string, reply: Reply): Exchange =>
    exchange(id, { method: 'POST', path: NOTES, body: JSON.stringify({ note }) }, who, reply)
  switch (c.kind) {
    case 'read': {
      const entity = JSON.stringify({ id: 'n-7', note: OWNER_CANARY })
      const listing = JSON.stringify({ notes: [] })
      return missingAuthTraceOf(
        [
          create('create', SESSION, OWNER_CANARY, json(201, entity)),
          on(
            c.authority,
            create('anon', {}, 'x', answer(c.setup, JSON.stringify({ id: 'n-8', note: 'x' }))),
          ),
          c.target === 'object'
            ? read('outsider', NOTE, SESSION_OF(OUTSIDER), answer(c.outsider, entity))
            : read('outsider', NOTES, SESSION_OF(OUTSIDER), answer(c.outsider, listing)),
          // Bare: the kernel takes even an `accept` line as a possible credential until a `401` answered the same line.
          { ...read('probe', NOTE, credentials, json(200, entity)), requestHeaders: credentials },
        ],
        { kind: 'read', ownerCanary: OWNER_CANARY },
      )
    }
    case 'update': {
      const entity = (note: string): string => JSON.stringify({ id: 'n-7', note })
      const write: Wire = { method: 'PATCH', path: NOTE, body: JSON.stringify({ note: MINT }) }
      const reply = json(200, '{"ok":true}')
      return missingAuthTraceOf(
        [
          create('create', SESSION, 'draft', json(201, entity('draft'))),
          read('anon', NOTE, {}, answer(c.anon, entity('draft'))),
          read('outsider', NOTE, SESSION_OF(OUTSIDER), answer(c.outsider, entity('draft'))),
          read('before', NOTE, SESSION, json(200, entity('draft'))),
          on(c.authority, exchange('probe', write, credentials, reply)),
          read('after', NOTE, SESSION, json(200, entity(c.stateChanged ? MINT : 'draft'))),
        ],
        {
          kind: 'update',
          entityPath: [{ kind: 'key', key: 'id' }],
          fieldPath: [{ kind: 'key', key: 'note' }],
          hostMints: [
            {
              kind: 'string',
              mintId: 'm-1',
              alphabet: '0123456789abcdef',
              length: MINT.length,
              value: MINT,
            },
          ],
        },
      )
    }
    default:
      return assertNever(c)
  }
}

/** The tenancy oracle's record of `ex`: its credential fingerprint is a digest of the session it really sent. */
function canaryExchange(ex: Exchange): TenancyCanaryExchange {
  const session = headerOf(ex.requestHeaders, 'cookie') ?? ''
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin ?? '',
    method: ex.method,
    path: ex.pathAndQuery ?? '',
    requestHeaders: ex.requestHeaders ?? {},
    ...(typeof ex.requestBody === 'string' ? { requestBody: ex.requestBody } : {}),
    status: ex.status ?? 0,
    responseHeaders: ex.responseHeaders ?? {},
    responseBody: ex.responseBody ?? '',
    actorPersona: ex.actorPersona ?? null,
    actorTenant: ex.tenant ?? null,
    actorRole: ex.role ?? null,
    credentialFingerprint: ex.actorPersona ? sha256(session) : null,
    wireAuthCustody: ex.wireAuthCustody ?? null,
  }
}

function readVerdict(t: BoundedTrace<MissingAuthWireFacts>, canary: string): BmcVerdict {
  const [create, probe] = [armOf(t, 'create'), armOf(t, 'probe')]
  if (create === null || probe === null)
    return rejected('missing_auth', MALFORMED_SPEC, 'an arm is not in the round')
  const others = t.exchanges.filter(ex => ex !== create && ex !== probe).map(canaryExchange)
  const v = createKernel().evaluateAnonymousPrivateRead({
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: create.actorPersona ?? '',
        ownerTenant: create.tenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: create.exchangeId,
      },
    ],
    victimSetupExchange: canaryExchange(create),
    probeExchange: canaryExchange(probe),
    anonExchanges: others.filter(ex => ex.actorPersona === null),
    transcript: others,
    priorRunGrants: [],
  })
  return v.confirmed
    ? { confirmed: true, family: 'missing_auth', proofSummary: v.reason }
    : rejected('missing_auth', v.rejectedBy ?? '', v.reason)
}

/** A cited id the trace does not hold: the kernel reports the arm as uncited. */
const UNCITED = 'uncited-arm'
function updateVerdict(
  t: BoundedTrace<MissingAuthWireFacts>,
  claim: Extract<MissingAuthWireFacts['claim'], { readonly kind: 'update' }>,
): BmcVerdict {
  const id = (role: string): string => t.arms[role] ?? UNCITED
  const request: CausalProofRequest = {
    family: 'missing_authentication',
    ledger: t.exchanges,
    premises: [],
    probe: id('probe'),
    control: { kind: 'anon_read_denied', anonRead: id('anon'), outsiderRead: id('outsider') },
    mutation: {
      kind: 'update',
      delta: {
        kind: 'typed_state_delta',
        create: id('create'),
        entityPath: claim.entityPath,
        fieldPath: claim.fieldPath,
        hostMints: claim.hostMints,
        rounds: claim.hostMints.map(m => ({
          mintId: m.mintId,
          baseline: id('before'),
          write: id('probe'),
          readback: id('after'),
        })),
        otherWrites: [],
      },
    },
  }
  const r = createKernel().evaluateCausalProof(request)
  if (r.ok) return { confirmed: true, family: 'missing_auth', proofSummary: r.verdict.reason }
  const reason = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
  return r.rejectCode === MALFORMED_SPEC
    ? rejected('missing_auth', MALFORMED_SPEC, reason)
    : rejected('missing_auth', reason, r.rejectCode)
}

function missingAuthVerdict(t: BoundedTrace<MissingAuthWireFacts>): BmcVerdict {
  const { claim } = t.wireFacts
  switch (claim.kind) {
    case 'read':
      return readVerdict(t, claim.ownerCanary)
    case 'update':
      return updateVerdict(t, claim)
    default:
      return assertNever(claim)
  }
}

/** The write sent a header the refused anonymous read did not (beside its own body's type). */
const carriesBeyond = (probe: Exchange, anon: Exchange): boolean =>
  Object.entries(probe.requestHeaders ?? {}).some(
    ([name, value]) => name !== 'content-type' && headerOf(anon.requestHeaders, name) !== value,
  )

function readCleanTwin(t: BoundedTrace<MissingAuthWireFacts>): CleanTwinExpectation {
  const [create, anon, outsider, probe] = ['create', 'anon', 'outsider', 'probe'].map(role =>
    armOf(t, role),
  )
  if (!create || !anon || !outsider || !probe) return malformed('an arm is not in the round')
  if (Object.keys(probe.requestHeaders ?? {}).length > 0)
    return must('unauth_probe_not_credential_free', 'the probe carried a possible credential')
  const unwitnessed = (why: string) => must('missing_same_operation_denied_control', why)
  if (!isAuthDenied(anon)) return unwitnessed('anyone may create here: nothing guards the resource')
  if (anon.origin !== create.origin || anon.origin !== probe.origin)
    return unwitnessed("another authority's denial says nothing about this resource")
  if (outsider.pathAndQuery !== probe.pathAndQuery)
    return unwitnessed('a private listing says nothing about one published item')
  return is2xx(outsider) ? unwitnessed('every tenant may read the entity') : TRUE_POSITIVE
}

function updateCleanTwin(t: BoundedTrace<MissingAuthWireFacts>): CleanTwinExpectation {
  const [create, anon, outsider, before, probe, after] = [
    'create',
    'anon',
    'outsider',
    'before',
    'probe',
    'after',
  ].map(role => armOf(t, role))
  if (!create || !anon || !outsider || !before || !probe || !after)
    return malformed('an arm is not in the round')
  if (credentialed(probe)) return must('probe_not_credential_free', 'the write used a credential')
  if (!isAuthDenied(anon)) return must('anon_read_not_denied', 'the entity is not auth-guarded')
  if (!isAuthDenied(outsider))
    return must('outsider_read_not_denied', 'no 401 / 403 refused another tenant the entity')
  if (probe.origin !== before.origin)
    return must('probe_origin_not_entity_read', 'the write reached another authority')
  if (carriesBeyond(probe, anon))
    return must('probe_header_plane_drift', 'a header may authorize the write')
  return before.responseBody === after.responseBody
    ? must('effect_no_delta', 'the entity never changed')
    : TRUE_POSITIVE
}

/** The checks run in the kernel's own stage order, so `guard` is the first guard a multiply-broken round trips. */
function missingAuthCleanTwin(t: BoundedTrace<MissingAuthWireFacts>): CleanTwinExpectation {
  const { claim } = t.wireFacts
  switch (claim.kind) {
    case 'read':
      return readCleanTwin(t)
    case 'update':
      return updateCleanTwin(t)
    default:
      return assertNever(claim)
  }
}

export const missingAuthBmcFamily: BmcFamilySpec<MissingAuthCell, MissingAuthWireFacts> = {
  id: 'missing_auth',
  expectedRejectGuards: [
    'unauth_probe_not_credential_free',
    'missing_same_operation_denied_control',
    'probe_not_credential_free',
    'anon_read_not_denied',
    'outsider_read_not_denied',
    'probe_origin_not_entity_read',
    'probe_header_plane_drift',
    'effect_no_delta',
  ],
  enumerate: missingAuthCells,
  buildTrace: missingAuthTrace,
  isCleanTwin: missingAuthCleanTwin,
  positiveWitnesses: () =>
    ([401, 403] as const).flatMap(denial => [
      missingAuthTrace({
        kind: 'read',
        credential: 'none',
        setup: denial,
        authority: 'same',
        target: 'object',
        outsider: 403,
      }),
      missingAuthTrace({
        kind: 'update',
        credential: 'none',
        anon: denial,
        outsider: 403,
        authority: 'same',
        stateChanged: true,
      }),
    ]),
  evaluate: missingAuthVerdict,
}

/** The registry's discovery export (`clean-twin-bmc-registry.mts`). */
export const BMC_FAMILIES: readonly AnyBmcFamily[] = [missingAuthBmcFamily]
