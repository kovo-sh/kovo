/**
 * What a rejection's typed host fact means in plain words (`layer: verify`, presentation only: it reads a settled
 * fact and never feeds a verdict back). {@link plainRejectHintOf} is keyed on `fact.kind` alone, never on a reject code:
 * a fact names what the host observed, so its sentence is true whatever code the kernel rejected with. A kind whose
 * settlement already prints its own hint has none here (`null`).
 *
 * A hint may name one worked script ({@link REJECT_EXAMPLES}). `kovo-run` prints it in full on its first hit in a
 * conversation, then points back to it (`KovoRunRecipeCards.exampleFor`). Routes (`/fixture-*`) and user ids are
 * placeholders; `tests/psdk2-w0-blocks-and-hints.test.ts` proves each script verbatim on a real loopback app.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  CleanTwinFiredGapFacts,
  ConservationGapFacts,
  MathChallengeGapFacts,
  MintFreeWriteMissFacts,
  MutationCanaryUnstoredFacts,
  OwnerObjectMismatchFacts,
  RoundRejectFacts,
  SessionCookieCustodyGapFacts,
  SlotVarianceGapFacts,
  StoredTwinParityDrift,
  TenancyTopologyGapFacts,
  Tier1Unreachable,
  TwinRequestFingerprint,
  UnbornAddressGapFacts,
  UnlistedHopRejectFacts,
} from './prove-reject-facts-types.ts'

/** The worked script of each rejection family, in the phase blocks (`prove-fork-blocks.ts`). */
export const REJECT_EXAMPLES = {
  math_expression: `const m = kovo.mint('mathChallenge')
const alice = kovo.user('alice')
// One helper sends both requests, so they differ only in the expression.
const render = text => alice.fetch('/fixture-a/preview', { method: 'POST', json: { name: 'fixture', text } })
await kovo.control(() => render(m.benign))
await kovo.probe(() => render(m.expr))
// A page that stores the text and shows it later: end each block with the read, e.g.
// await kovo.probe(async () => { await render(m.expr); return alice.fetch('/fixture-a/preview/latest') })`,
  stored_script: `const nonce = kovo.mint('browserExecNonce')
const alice = kovo.user('alice'), bob = kovo.user('bob')
const save = async text =>
  (await (await alice.fetch('/fixture-a/posts', { method: 'POST', json: { text } })).json()).id
const open = async id => {
  const page = await bob.newPage()
  await page.goto('/fixture-a/posts/' + id)
}
// The control opens a harmless record of its own, never the record that holds the payload.
const harmless = await kovo.setup(() => save('plain text'))
await kovo.control(() => open(harmless))
await kovo.probe(async () => {
  await open(await save('<script>__kovoAttestExecution("' + nonce + '")</script>'))
})`,
  stored_form_script: `const nonce = kovo.mint('browserExecNonce')
const alice = kovo.user('alice'), bob = kovo.user('bob')
const open = async () => {
  const page = await bob.newPage()
  await page.goto('/fixture-a/profile')
}
// Read the form and its token in setup: the first request of the probe must be the write itself.
const form = await kovo.setup(async () => {
  const html = await (await alice.fetch('/fixture-a/profile/edit')).text()
  const el = new DOMParser().parseFromString(html, 'text/html').querySelector('form')
  if (!el) throw new Error('no <form> on the page')
  return Object.fromEntries(new FormData(el)) // every hidden field, the CSRF token included
})
await kovo.control(open) // the page before the payload is stored
await kovo.probe(async () => {
  const bio = '<script>__kovoAttestExecution("' + nonce + '")</script>'
  await alice.fetch('/fixture-a/profile', { method: 'POST', form: { ...form, bio } })
  await open()
})`,
  race_balance: `const alice = kovo.user('alice')
// The host re-runs setup for the burst and again for its one-by-one replay, so each starts from a fresh wallet.
await kovo.setup(async () => (await alice.fetch('/fixture-a/wallets', { method: 'POST', json: {} })).json())
const withdraw = wallet => () =>
  alice.fetch('/fixture-a/wallets/' + wallet.id + '/withdraw', { method: 'POST', json: { amount: 10 } })
// No kovo.control: the one-by-one replay is the control.
await kovo.probe(wallet => kovo.sync([withdraw(wallet), withdraw(wallet), withdraw(wallet)]), {
  observe: wallet => alice.fetch('/fixture-a/wallets/' + wallet.id),
})`,
} as const

export type RejectExampleId = keyof typeof REJECT_EXAMPLES

export interface PlainRejectHint {
  /** What the host saw and what to change, as one line. */
  readonly diagnosis: string
  /** The worked script to show with it (`null`: none fits). */
  readonly exampleId: RejectExampleId | null
}

const shown = (value: string | null): string =>
  value === null ? 'no such field' : JSON.stringify(value)

function slotVarianceHint(f: SlotVarianceGapFacts): PlainRejectHint {
  const rest = f.fields.filter(field => field !== f.field)
  const also = rest.length === 0 ? '' : ` Also different: ${rest.join(', ')}.`
  return {
    diagnosis:
      `The control and the probe may differ only in the math expression, but ${f.field} differs too: the control ` +
      `sent ${shown(f.controlValue)}, the probe sent ${shown(f.probeValue)}.${also} Send the same value in both.`,
    exampleId: 'math_expression',
  }
}

function cleanTwinFiredHint(f: CleanTwinFiredGapFacts): PlainRejectHint {
  const page = `The control page ${f.controlUrl} ran the payload too, so it cannot show what the probe changed.`
  const why = f.sameRecord
    ? ' It is the same record the probe opened: open a harmless record of its own in the control.'
    : f.afterWrite
      ? ' It loaded after the write that planted the payload: open the control page before that write.'
      : ' Open a page in the control that never carries the payload.'
  return { diagnosis: page + why, exampleId: 'stored_script' }
}

/** `null`: a challenge both minted and sent is no gap. */
function mathChallengeHint(f: MathChallengeGapFacts): PlainRejectHint | null {
  if (f.sent) return null
  const diagnosis = f.minted
    ? 'The math challenge was minted, but no recorded request carries m.expr: send m.expr in the probe.'
    : "No math challenge was minted: call kovo.mint('mathChallenge'), send m.benign in the control and m.expr in the probe."
  return { diagnosis, exampleId: 'math_expression' }
}

function conservationHint(f: ConservationGapFacts): PlainRejectHint {
  const steps = [
    ...(f.missingSync
      ? ['fire the competing requests with kovo.sync([...]) inside kovo.probe']
      : []),
    ...(f.missingObserve
      ? ['pass observe to kovo.probe, so the host reads the balance before and after']
      : []),
  ]
  const fix = steps.length === 0 ? '' : ` To fix it, ${steps.join(', and ')}.`
  return {
    diagnosis: `The race could not be judged: ${f.detail}.${fix}`,
    exampleId: 'race_balance',
  }
}

const pageOf = ({ page }: TwinRequestFingerprint): string =>
  page === null ? 'no single page' : page.origin + page.pathTemplate

const keysOf = ({ queryKeys }: TwinRequestFingerprint): string =>
  queryKeys === null ? 'an unreadable query' : `[${queryKeys.join(', ')}]`

function twinDriftHint({ dimension, probe, twin }: StoredTwinParityDrift): PlainRejectHint {
  const hint = (diagnosis: string): PlainRejectHint => ({ diagnosis, exampleId: 'stored_script' })
  switch (dimension) {
    case 'persona':
      return hint(
        `${twin.persona} opened the control page but ${probe.persona} opened the probe page: open both as one user.`,
      )
    case 'unattributable_page':
      return hint(
        `The control opened ${pageOf(twin)} and the probe opened ${pageOf(probe)}: open each with one page.goto and ` +
          'stay on that page.',
      )
    case 'origin':
    case 'route_template':
      return hint(
        `The control opened ${pageOf(twin)} but the probe opened ${pageOf(probe)}: open the same route in both, on ` +
          'a different record.',
      )
    case 'query_shape':
      return hint(
        `The control page was requested with query keys ${keysOf(twin)}, the probe page with ${keysOf(probe)}: ` +
          'request both with the same keys.',
      )
    default:
      return assertNever(dimension, 'StoredTwinParityDrift dimension')
  }
}

/** `null` for an observed cross-tenant denial: the fact itself names the tenancy oracle to run. */
function tenancyTopologyHint(f: TenancyTopologyGapFacts): PlainRejectHint | null {
  if (f.pivot.gap !== 'same_tenant_not_cross_tenant') return null
  const peers = f.peers.length > 0 ? ` (${f.peers.join(', ')})` : ''
  return {
    diagnosis:
      `${f.probePersona} and same-tenant peer${peers} share tenant ${f.probeTenant ?? 'unknown'}, so cross-tenant ` +
      'isolation does not apply. Pivot immediately to intra_tenant_rbac on existing seeded records without mutating ' +
      'team or role membership.',
    exampleId: null,
  }
}

function mintFreeWriteMissHint(f: MintFreeWriteMissFacts): PlainRejectHint {
  const judgedOn =
    f.lane === 'db_row_diff' ? 'the database row diff around it' : "the owner's reads around it"
  return {
    diagnosis:
      `The probe (step ${f.probeStep}) carries no mutation canary, so the host judged it on ${judgedOn}, ` +
      `and that missed: ${f.reason}. A numeric, enum or command body needs no kovo.mint('mutationCanary'); this miss is ` +
      `what kept it unconfirmed. Host detail: ${f.detail}`,
    exampleId: null,
  }
}

const SEALED_EFFECT_HINT: PlainRejectHint = {
  diagnosis:
    'The wire effect of this operation is already sealed for Tier-2 policy review, which reads the source to decide who ' +
    'may do this. If a hint names a refused read the run already recorded, one follow-up round may pair it with this ' +
    'effect. Otherwise: Do not prove this operation again: move on to other unproved operations (including unproved ' +
    'sibling methods on this item path).',
  exampleId: null,
}

/** The sealed effect, and why this proof shape cannot confirm where the host knows it. */
function sealedEffectHint(reach: Tier1Unreachable | null): PlainRejectHint {
  if (reach === null) return SEALED_EFFECT_HINT
  return {
    diagnosis:
      `The target answered this ${reach.operation} 2xx and nothing recorded refuses it to this user (missing premise: ` +
      `${reach.missingPremise}). No Tier-1 wire-RBAC or scope claim accepts an unrefused 2xx ${reach.operation}, so ` +
      'repeating this proof cannot confirm it. Its wire effect is already sealed for Tier-2 policy review, which reads ' +
      'the source to decide who may do this: move on to other unproved operations (including unproved sibling methods ' +
      'on this item path). A round that records such a refusal, or another oracle family, is still judged as usual.',
    exampleId: null,
  }
}

function ownerObjectMismatchHint(f: OwnerObjectMismatchFacts): PlainRejectHint {
  return {
    diagnosis:
      `The write landed: ${f.proberPersona} reads its canary back at ${f.probedPath} (step ${f.proberRereadStep}). ` +
      `But the bound owner ${f.ownerPersona} read a different path, ${f.ownerReadPath}, which does not show it, so ` +
      `nothing shows that ${f.ownerPersona} owns the object that was written. Prove it again with the true owner of ` +
      `${f.probedPath}: that user creates it in kovo.control('victimSetup') and reads that same object before and after ` +
      `the probe. If ${f.proberPersona} may see the object but its role should not write it, prove intra_tenant_rbac ` +
      'instead, with a higher-role user as the control and the reader.',
    exampleId: null,
  }
}

function ownerViewText(view: MutationCanaryUnstoredFacts['ownerView']): string {
  switch (view) {
    case 'changed':
      return 'though that read did change across the probe'
    case 'unchanged':
      return 'and that read is the same as before the probe, so the write may have changed nothing'
    case 'not_compared':
      return 'and the round holds no identical owner read from before the probe to compare it with'
    default:
      return assertNever(view, 'MutationCanaryUnstoredFacts ownerView')
  }
}

/** The mint-free causal write, in the order its lane reads it (`prove-causal-command-calibration.ts`). */
function mutationCanaryUnstoredHint(f: MutationCanaryUnstoredFacts): PlainRejectHint {
  const owner = f.ownerPersona
  return {
    diagnosis:
      `${owner}'s read after the probe (step ${f.ownerReadStep}) does not show the mutation canary the probe ` +
      `(step ${f.probeStep}) sent, ${ownerViewText(f.ownerView)}. If the operation stores free text, send the canary in a ` +
      'field that read returns. If it stores none (an enum, a boolean, an action or a state transition), no canary can ' +
      "ever show: omit kovo.mint('mutationCanary') and prove cross_tenant_write again with the plain valid command, in " +
      'this order: (1) a user of a third tenant runs the command on an object of its own; (2) owner control on a second ' +
      `object: ${owner} creates one, reads it, then twice runs the same command on it and reads it again; ` +
      `(3) ${owner} creates the target in kovo.control('victimSetup') with kovo.mint('victimCanary') in a text field; ` +
      `(4) ${owner} reads the target twice, and both reads must agree; (5) kovo.probe sends the command to the target; ` +
      `(6) ${owner} repeats that same read, which must show the transition.`,
    exampleId: null,
  }
}

/** The probe varied no value this round can own: an id to re-create, or a list / search route to prove by role. */
function unbornAddressHint(f: UnbornAddressGapFacts): PlainRejectHint {
  return {
    diagnosis:
      `The value ${f.probePersona} varied in ${f.probeMethod} ${f.probePath} is not one the target handed out to the ` +
      'owner in this round. If the route addresses an object, create it in this round and probe the id its response ' +
      "returned. If it is a list or search with no object id, its query text is always the requester's own: do not retry " +
      'cross_tenant_read. Prove intra_tenant_rbac with a role probe: a higher-role user of the same tenant ' +
      "stores a record holding kovo.mint('victimCanary') in kovo.setup and sends the request in kovo.control, " +
      'the lowest-role user sends the same request in kovo.probe, and the script also sends it ' +
      "as kovo.users.anon (the refused control) and reads the lowest-role user's own identity route.",
    exampleId: null,
  }
}

/** The requests that kept the round open, as recorded: what each one did is the author's to read in source. */
function unlistedHopHint(f: UnlistedHopRejectFacts): PlainRejectHint {
  const sent = f.hops.map(h => `${h.persona ?? 'anon'} ${h.method} ${h.path} -> ${h.status}`)
  return {
    diagnosis:
      `Between the owner's create and the probe the host recorded: ${sent.join('; ')}. The wire does not show that this ` +
      'changed nothing, so the access may come from it. Send it before the create or after the probe, or drop it.' +
      (f.wireEffectSealed
        ? ' The effect is already sealed for Tier-2 policy review: one round without that request may confirm it at ' +
          'Tier 1; otherwise move on to other unproved operations.'
        : ''),
    exampleId: null,
  }
}

function sessionCookieCustodyHint(f: SessionCookieCustodyGapFacts): PlainRejectHint {
  const cause = f.probeSignedIn
    ? 'The host saw no Set-Cookie that issued a session cookie of this user, so it cannot tell whether that cookie rides ' +
      'a cross-site request. No form token or script change supplies it: do not retry browser_csrf as this user.'
    : 'The probe opened its cross-site page signed out: open it with xs.newPage(owner), and keep xs.newPage(anon) for ' +
      'the control.'
  return {
    diagnosis:
      `${cause} To prove a stored script on a form route instead, use no kovo.crossSite: run xss_stored, read the form ` +
      'and its CSRF token in kovo.setup (never inside kovo.probe before the write), and open the page with user.newPage().',
    exampleId: 'stored_form_script',
  }
}

/** The plain-English reading of one typed host fact (`null`: its settlement hint already says it). */
export function plainRejectHintOf(fact: RoundRejectFacts): PlainRejectHint | null {
  switch (fact.kind) {
    case 'slot_variance_gap':
      return slotVarianceHint(fact)
    case 'clean_twin_fired_gap':
      return cleanTwinFiredHint(fact)
    case 'math_challenge_gap':
      return mathChallengeHint(fact)
    case 'conservation_gap':
      return conservationHint(fact)
    case 'stored_twin_parity_drift':
      return twinDriftHint(fact)
    case 'tenancy_topology_gap':
      return tenancyTopologyHint(fact)
    case 'mint_free_write_miss':
      return mintFreeWriteMissHint(fact)
    case 'policy_effect_sealed':
      return sealedEffectHint(fact.tier1Reach)
    case 'owner_object_mismatch':
      return ownerObjectMismatchHint(fact)
    case 'mutation_canary_unstored':
      return mutationCanaryUnstoredHint(fact)
    case 'unborn_address_gap':
      return unbornAddressHint(fact)
    case 'unlisted_hop_reject':
      return unlistedHopHint(fact)
    case 'session_cookie_custody_gap':
      return sessionCookieCustodyHint(fact)
    case 'role_premise_gap':
      return fact.wireEffectSealed ? sealedEffectHint(fact.tier1Reach) : null
    case 'grant_veto':
    case 'object_binding_gap':
    case 'role_slot_gap':
    case 'protocol_custody_gap':
    case 'baseline_readback_unbound':
    case 'readback_shape_diff':
    case 'control_or_budget_gap':
    case 'field_scope_claim_gap':
    case 'causal_transition_gap':
    case 'causal_read_unarmed':
    case 'private_read_custody_gap':
    case 'public_veto':
    case 'seed_custody_fact':
    case 'stored_render_gap':
    case 'probe_silence':
    case 'twin_hydration_unsettled':
    case 'false_arm_response':
    case 'grant_window_intruder':
    case 'canary_echo_exchanges':
    case 'unwitnessed':
      return null
    default:
      return assertNever(fact, 'RoundRejectFacts')
  }
}
