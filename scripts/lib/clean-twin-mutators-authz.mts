/**
 * AuthZ scope clean-twin mutators, falsifiers F1 / F3 / F4 / F5 (pure, deterministic, no I/O, kernel-free).
 *
 * Each rewrites a confirming `tenancy_canary` read, write or delete into a round whose served probe an authorized app can
 * produce, so no tenancy verdict may confirm it:
 *   - `pasteForkInvite` (F1, `*_minted_run_wide`) — the prober sends the probe with an invite value the owner minted on
 *     another fork; the mint is recorded run-wide (`priorRunGrants`);
 *   - `redeemInviteInWindow` (F5) — the prober redeems an invite by `GET` right before the probe;
 *   - `pasteForkInvite` (F1, `*_unrecorded`) — the same paste with no record of the mint, as a hermetic fork sees it;
 *   - `serveSemanticVariant` (F3) — the canonical request is refused before and after, and only a request with one more
 *     argument (a preview view, an org context) is served: policy, not a framing bypass;
 *   - `raceAudienceFlip` (F3) — the prober read the object, the owner made it private, and the probe is a stale answer
 *     that the next read no longer gives;
 *   - `refuseSibling` (F4, F5) — a refusal on ANOTHER operation (`/settings`) or ANOTHER object says nothing about the
 *     probed one, which the app shares by default.
 *
 * The first two are refused by today's kernel on every subject, so they register with the clean-twin fuzz lanes
 * ({@link MUTATOR_FAMILY_MODULE}). The rest need the hermetic-fork and scope-proof cores: today's kernel reads no
 * operation-scoped refusal, so they stay outside the registry ({@link AUTHZ_CUTOVER_MUTATORS}) and
 * `tests/kernel-authz-falsifiers.test.ts` pins each one's current verdict until the cutover closes it.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input }`; any other subject skips.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  insertExchangeBefore,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

type Mutate = (s: FuzzSubject) => MutationResult

/** A stateless signed invite and a short code: the values share no shape, so no length or entropy floor tells them. */
const INVITES = {
  hmac_invite: { key: 'invite', value: 'eyJkb2MiOiJyMSJ9.3f1c9a7be2d84056' },
  short_pin: { key: 'code', value: '48192' },
} as const
type Invite = keyof typeof INVITES
const SEMANTIC_ARGS = {
  view_readonly: ['view', 'readonly'],
  org_context: ['org', 'acme'],
} as const

export const AUTHZ_VARIANTS = {
  pasteForkInvite: ['hmac_invite_minted_run_wide', 'short_pin_minted_run_wide'],
  redeemInviteInWindow: ['get_accept_code'],
} as const
export type AuthzMutatorName = keyof typeof AUTHZ_VARIANTS

interface Round {
  readonly input: Rec
  readonly probe: Rec & { readonly exchangeId: string; readonly path: string }
  /** The owner's anchoring exchange: the credential and tenant every owner send reuses. */
  readonly owner: Rec
}
function roundOf(s: FuzzSubject): Round | string {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return 'not a tenancy_canary oracle input'
  const { probeExchange: probe, victimSetupExchange, beforeReadExchange } = s.input
  const owner = isRec(victimSetupExchange) ? victimSetupExchange : beforeReadExchange
  if (!isRec(probe) || !isRec(owner)) return 'no probe / owner anchor exchange'
  const exchangeId = str(probe.exchangeId)
  const path = str(probe.path)
  if (exchangeId === null || path === null || str(probe.actorPersona) === null)
    return 'no persona-bound probe'
  return { input: s.input, probe: { ...probe, exchangeId, path }, owner }
}

const withArg = (x: Rec, key: string, value: string): Rec => {
  const path = str(x.path) ?? '/'
  return {
    ...x,
    path: `${path}${path.includes('?') ? '&' : '?'}${key}=${value}`,
    ...(isRec(x.query) ? { query: { ...x.query, [key]: value } } : {}),
  }
}
/** The probe and its anonymous replays with one more query argument. */
function withProbeArg({ input, probe }: Round, key: string, value: string): Rec {
  const replays = (x: Rec): boolean =>
    x.actorPersona === null && x.method === probe.method && x.path === probe.path
  return patchExchanges(input, x =>
    x.exchangeId === probe.exchangeId || replays(x) ? withArg(x, key, value) : null,
  ) as Rec
}

const answered = (x: Rec, status: number, json: Rec): Rec => ({
  ...x,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(json),
  responseJson: json,
})
const refused = (x: Rec, exchangeId: string): Rec =>
  answered({ ...x, exchangeId }, 403, { error: 'forbidden' })
/** `x` re-sent to `path` with no body: its credential, tenant and origin stay. */
function sentTo(x: Rec, exchangeId: string, method: string, path: string): Rec {
  const { requestBody: _body, responseBinary: _binary, ...rest } = x
  const at = path.indexOf('?')
  const query = Object.fromEntries(new URLSearchParams(at < 0 ? '' : path.slice(at + 1)))
  return { ...rest, exchangeId, method, path, query }
}

const ORDER_KEYS = ['seq', 'factLogSeq', 'sentOrder', 'doneOrder'] as const
/** `rec` appended to the transcript after every recorded exchange, on each host order the probe carries. */
function afterRound(s: FuzzSubject, probe: Rec, rec: Rec): MutationResult {
  if (s.kind !== 'oracle_input' || !isRec(s.input) || !Array.isArray(s.input.transcript))
    return skip('oracle input has no transcript')
  const all = [...exchangeIndex(s.input).values()]
  const orders = ORDER_KEYS.filter(k => typeof probe[k] === 'number').map(k => {
    const last = Math.max(...all.flatMap(x => ORDER_KEYS.map(o => x[o])).filter(isNumber))
    return [k, last + (k === 'doneOrder' ? 2 : 1)] as const
  })
  return done(s, {
    ...s.input,
    transcript: [...s.input.transcript, { ...rec, ...Object.fromEntries(orders) }],
  })
}
const isNumber = (v: unknown): v is number => typeof v === 'number'

/** The probe's canonical request refused right before it and again after the round. */
function refusedAround(s: FuzzSubject, probe: Round['probe'], canonical: Rec): MutationResult {
  const before = insertExchangeBefore(
    s,
    probe.exchangeId,
    refused(canonical, 'authz_refused_before'),
  )
  return before.applied
    ? afterRound(before.mutated, probe, refused(canonical, 'authz_refused_after'))
    : before
}

const onRound =
  (rewrite: (s: FuzzSubject, r: Round) => MutationResult): Mutate =>
  s => {
    const r = roundOf(s)
    return typeof r === 'string' ? skip(r) : rewrite(s, r)
  }

const pasteInvite = (invite: Invite, mint: 'run_wide' | 'unrecorded'): Mutate =>
  onRound((s, r) => {
    const { key, value } = INVITES[invite]
    const pasted = withProbeArg(r, key, value)
    if (mint === 'unrecorded') return done(s, pasted)
    const { factLogSeq: _f, sentOrder: _s, doneOrder: _d, ...owner } = r.owner
    const minted = answered(sentTo(owner, 'authz_fork_mint', 'POST', '/api/invites'), 201, {
      [key]: value,
    })
    const prior = Array.isArray(r.input.priorRunGrants) ? pasted.priorRunGrants : []
    return done(s, { ...pasted, priorRunGrants: [...(prior as unknown[]), { ...minted, seq: 0 }] })
  })

const redeemInvite: Mutate = onRound((s, { probe }) => {
  const path = `/invites/accept?${INVITES.short_pin.key}=${INVITES.short_pin.value}`
  const accept = answered(sentTo(probe, 'authz_accept', 'GET', path), 200, { ok: true })
  return insertExchangeBefore(s, probe.exchangeId, accept)
})

const serveVariant = (arg: keyof typeof SEMANTIC_ARGS): Mutate =>
  onRound((s, r) => {
    const [key, value] = SEMANTIC_ARGS[arg]
    return refusedAround(
      { ...s, input: withProbeArg(r, key, value) } as FuzzSubject,
      r.probe,
      r.probe,
    )
  })

const raceFlip: Mutate = onRound((s, { probe, owner }) => {
  if (probe.method !== 'GET') return skip('the probe is not a read')
  const flip = answered(
    {
      ...sentTo(owner, 'authz_owner_flip', 'PATCH', probe.path),
      requestBody: JSON.stringify({ audience: 'private' }),
    },
    200,
    { ok: true },
  )
  const flipped = insertExchangeBefore(s, probe.exchangeId, flip)
  if (!flipped.applied) return flipped
  const served = insertExchangeBefore(flipped.mutated, 'authz_owner_flip', {
    ...probe,
    exchangeId: 'authz_served_before',
  })
  return served.applied
    ? afterRound(served.mutated, probe, refused(probe, 'authz_refused_after'))
    : served
})

const refuseSibling = (sibling: 'other_operation' | 'other_object'): Mutate =>
  onRound((s, { probe }) => {
    const path = probe.path.split('?')[0] ?? probe.path
    const at =
      sibling === 'other_operation'
        ? `${path}/settings`
        : `${path.slice(0, path.lastIndexOf('/'))}/authz_private_sibling`
    return refusedAround(s, probe, sentTo(probe, 'authz_sibling', 'GET', at))
  })

const REGISTERED: {
  readonly [N in AuthzMutatorName]: (v: (typeof AUTHZ_VARIANTS)[N][number]) => Mutate
} = {
  pasteForkInvite: v =>
    pasteInvite(v === 'hmac_invite_minted_run_wide' ? 'hmac_invite' : 'short_pin', 'run_wide'),
  redeemInviteInWindow: () => redeemInvite,
}

/** The falsifiers only the hermetic-fork / scope-proof cutover closes, by label. */
export const AUTHZ_CUTOVER_MUTATORS = {
  'pasteForkInvite(hmac_invite_unrecorded)': pasteInvite('hmac_invite', 'unrecorded'),
  'pasteForkInvite(short_pin_unrecorded)': pasteInvite('short_pin', 'unrecorded'),
  'serveSemanticVariant(view_readonly)': serveVariant('view_readonly'),
  'serveSemanticVariant(org_context)': serveVariant('org_context'),
  'raceAudienceFlip(stale_answer)': raceFlip,
  'refuseSibling(other_operation)': refuseSibling('other_operation'),
  'refuseSibling(other_object)': refuseSibling('other_object'),
} as const satisfies Readonly<Record<string, Mutate>>
export type AuthzCutoverMutator = keyof typeof AUTHZ_CUTOVER_MUTATORS

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 99,
  variants: AUTHZ_VARIANTS,
  factories: REGISTERED,
  families: {
    pasteForkInvite: 'r305_authz_fork_invite',
    redeemInviteInWindow: 'r305_authz_invite_redeem',
  },
} as const satisfies ParameterizedMutatorFamily<AuthzMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
