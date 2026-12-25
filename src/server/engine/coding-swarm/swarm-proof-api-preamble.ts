/**
 * Proof-script API contract (`CODING_SWARM_PROOF_API_PREAMBLE`), shared by every coding-swarm challenger
 * (every session head embeds it verbatim: `swarm-prompt-doctrine.ts`).
 *
 * The engine-neutral, run-constant Script API core (byte-identical across runs, sessions and engines: KV-cache prefix
 * stable): only the rules the generated SDK cannot express, the core member and manifest-rendered mint lists, and ONE
 * proof path, the universal `kovo.prove` marker (no oracle menu, no slot names: a marked probe settles through the one
 * oracle its sealed facts admit), with its exact input shape, the user lookup idiom and every typed witness kind
 * inline, so the target model never has to open the SDK docs to write a type-checking script. Signatures beyond it,
 * the oracle catalog and per-oracle choreography are read on demand from the generated SDK docs. Defensive QA framing:
 * every script is a control-vs-variant differential settled ONLY by the host confirmation kernel.
 */
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
import {
  KOVO_CHANNEL_MEMBERS,
  KOVO_CORE_MEMBERS,
} from '../../verify/coding-prove/sdk-prove-spec.ts'
import { SDK_SURFACE_SPEC } from '../../verify/coding-prove/sdk-surface-spec.ts'

/** The core `kovo.*` members, then the ones reaching another plane (every member's type is in the generated SDK). */
const SCRIPT_MEMBERS_LINE = `kovo members: ${KOVO_CORE_MEMBERS.join(' ')}`
const CHANNEL_MEMBERS_LINE = `Rendering, cross-site, sockets, server logs: ${KOVO_CHANNEL_MEMBERS.join(' ')} (kovo.d.ts).`

/** The `kovo.mint` kinds (`SDK_SURFACE_SPEC.mints`) that take (`true`) or never take a second options argument. */
const mintKinds = (optsRequired: boolean): string =>
  Object.entries(SDK_SURFACE_SPEC.mints)
    .filter(([, m]) => m.optsRequired === optsRequired)
    .map(([kind]) => `'${kind}'`)
    .join(' | ')

/**
 * The 1-line host-primitive recipe `kovo-run --help` prints (`kovo-run-render.ts`): the multi-hop chain (`kovo.chain` /
 * `kovo.hop` / `kovo.bindFromHop`). The KV-shared session prompt carries only its compact `Recipes` pointer.
 */
export const KOVO_SDK_RECIPE_LINES: readonly string[] = [
  'chain (multi-hop escalation): kovo.chain(); const a = await anon.fetch(url); kovo.hop(a); ' +
    "const v = kovo.bindFromHop(a, '/token'); kovo.hop(await alice.fetch(url + v)) — the host sends a decoy-first " +
    'ablation per carried value (anon hops included) and settles the composite under your oracle (bare --prove: ' +
    'its settled candidate); hops act as anon / low personas or a user.loginAs external-flow persona',
]

export const CODING_SWARM_PROOF_API_PREAMBLE: string = `Script API (kovo.* scripts, host sandbox):
- A script is the BODY of an async function with kovo as a global: NEVER top-level import / export or require().
  Live HTTP goes through user.fetch. A user by persona id: const alice = kovo.user('<id>') (ids come from
  kovo.personas: metadata only, no fetch); kovo.users.anon is the unauthenticated '${ANONYMOUS_PERSONA}' user.
  await alice.fetch(url, { method, json }) returns a Response.
- Explore user.fetch sends as any persona on a lab fork; without a fork, [prove-only] personas send only inside
  kovo.prove(...).
- const page = await alice.newPage() is a Playwright page on alice's session (goto, getByRole, fill, click,
  waitForResponse), closed at round end. Pages always load the live target, never a fork: in explore they miss
  user.fetch writes and refuse [prove-only] personas.
- ${SCRIPT_MEMBERS_LINE}
  ${CHANNEL_MEMBERS_LINE}
- Mints: kovo.mint(${mintKinds(false)}); with a second options argument: ${mintKinds(true)}.
  Send kovo.mint values verbatim in the target slot (never wrap or invent them);
  keep other bytes identical across arms.
- Step-up OTP: kovo.mint('stepUpFactor', { persona: alice.id }) is alice's valid code; add decoy: true for a wrong one.
- Recipes: multi-hop: kovo.chain(), kovo.hop(res), kovo.bindFromHop(res, '/pointer').
Source-to-live discovery: resolve ids the advisory surface index lacks in an explore round (credentialed
collection reads; the page and its <script src> bundles).
Proofs: mark the ONE probe once with ONE call, no oracle or slot names needed:
  await kovo.prove({ setup?, probe, observe?, control?, witness?, twins? })
  setup: a thunk the host runs first: it creates the record under test and returns what every later thunk receives.
  probe: the ONE request under test. observe: the owner's read, run right before and after the probe.
  The host sends the anonymous, third-tenant and owner-read controls itself; control is for RBAC below.
  Cross-tenant read (the owner plants a victimCanary):
  await kovo.prove({
    setup: async () => {
      const init = { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } }
      return ((await (await owner.fetch('/api/items', init)).json()) as { id: string }).id
    },
    probe: id => outsider.fetch('/api/items/' + id),
  })
  Cross-tenant write (the probe writes a mutationCanary, observe reads it back):
  await kovo.prove({
    setup: async () => {
      const init = { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } }
      return ((await (await owner.fetch('/api/items', init)).json()) as { id: string }).id
    },
    observe: id => owner.fetch('/api/items/' + id),
    probe: id =>
      outsider.fetch('/api/items/' + id, { method: 'PATCH', json: { note: String(kovo.mint('mutationCanary')) } }),
  })
  Vertical RBAC (a refused listing licenses only a durable DELETE; control: a HIGHER role of the same tenant deletes
  its own twin; observe: that role reads the target back; it lists the parent collection the prober is refused,
  holding >= 2 rows; the prober reads its own profile first):
  const add = async (note: string) =>
    ((await (await admin.fetch('/api/admin/items', { method: 'POST', json: { note } })).json()) as { id: string }).id
  await add('sibling')
  const [twin, id] = [await add('twin'), await add('seed')]
  await member.fetch('/api/me')
  const drop = (user: KovoUser, itemId: string) => user.fetch('/api/admin/items/' + itemId, { method: 'DELETE' })
  await kovo.prove({ control: () => drop(admin, twin), observe: () => admin.fetch('/api/admin/items/' + id),
    probe: () => drop(member, id) })
  Races: setup as a thunk, probe: id => kovo.sync([() => owner.fetch(...), () => owner.fetch(...)]); the host adds the
  serial twin and reads the raced record around each (or your observe). On fresh lab copies, with observe:
  twins: 'race' | 'race_mutual'. Skipped steps: twins: 'prerequisite' with control, prerequisite.
  Queued job (202): await kovo.settle(() => owner.fetch(jobUrl), { windowMs: 5000, until: async r => (await r.json()).done })
  The host settles through the one oracle its sealed facts admit; fails closed when several confirm
  (ambiguous_multi_oracle).
  Omit witness unless the round is one of these (shape: { kind } only):
  - 'handle_squat': the attacker pre-claimed a handle before the victim used it
  - 'identity_binding': a link / invite binds the caller to another principal
  - 'self_grant': the probe raises its own role or permissions
  - 'secondary_fk': the probe writes a reference to another tenant's object
  - 'field_scope': the probe reaches an out-of-scope field on an object it may access
  - 'protocol_state': parallel probes overrun a one-use or counted limit, or the probe skips or reorders a
    required step (a kovo.sync probe, or twins)
  - 'browser_exec': a kovo.mint('browserExecNonce') payload runs in a host page visit
  - 'oob_custody': a kovo.mint('oobCanary') value reaches the host's OOB listener
  - 'timing_dose': a kovo.mint('timingDose', opts) delay the response time tracks
  Families it never infers (cross-site, other kernel v8 families) still name their oracle (catalog --help).
A script calling kovo.prove(...) runs TWICE with fresh mints, on its own forked copy or the live target: write ONE
round that creates the records it probes. Any other script explores once. A rejection's failedStage / reasonCode / hint name
the gap: fix exactly it and resubmit.`
