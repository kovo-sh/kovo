/**
 * Proof-script API contract (`CODING_SWARM_PROOF_API_PREAMBLE`), shared by every coding-swarm challenger
 * (every session head embeds it verbatim: `swarm-prompt-doctrine.ts`).
 *
 * The engine-neutral, run-constant Script API core (byte-identical across runs, sessions and engines: KV-cache prefix
 * stable): only the rules the generated SDK cannot express, the manifest-rendered member and mint lists, and ONE
 * proof path, the universal `kovo.prove` marker (no oracle menu, no slot names: a marked probe settles through the one
 * oracle its sealed facts admit), with its exact input shape, the user lookup idiom and every typed witness kind
 * inline, so the target model never has to open the SDK docs to write a type-checking script. Signatures beyond it,
 * the oracle catalog and per-oracle choreography are read on demand from the generated SDK docs. Defensive QA framing:
 * every script is a control-vs-variant differential settled ONLY by the host confirmation kernel.
 */
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
import { PROVE_SLOT_ORACLES } from '../../verify/coding-prove/prove-slot-and-baseline-solver.ts'
import { SDK_SURFACE_SPEC } from '../../verify/coding-prove/sdk-surface-spec.ts'

/** Every `kovo.*` sandbox member (`SDK_SURFACE_SPEC`, pinned to the runtime by the kovo.d.ts contract test). */
const SCRIPT_MEMBERS_LINE = `kovo members: ${Object.keys(SDK_SURFACE_SPEC.members).join(' ')}`

/** The `kovo.mint` kinds (`SDK_SURFACE_SPEC.mints`) that take (`true`) or never take a second options argument. */
const mintKinds = (optsRequired: boolean): string =>
  Object.entries(SDK_SURFACE_SPEC.mints)
    .filter(([, m]) => m.optsRequired === optsRequired)
    .map(([kind]) => `'${kind}'`)
    .join(' | ')

/**
 * The 1-line host-primitive recipes `kovo-run --help` prints (`kovo-run-render.ts`): baseline repair
 * (`kovo.solveBaseline`), the one-slot minted differential (`kovo.proveSlot`) and the multi-hop chain (`kovo.chain` /
 * `kovo.hop` / `kovo.bindFromHop`). The KV-shared session prompt carries only their compact `Recipes` pointer.
 */
export const KOVO_SDK_RECIPE_LINES: readonly string[] = [
  'solveBaseline (400/422 repair): const b = await kovo.solveBaseline(persona, url, { method, json }); ' +
    "b.kind === 'solved' ? b.request (a 2xx/3xx baseline) : b.lastStatus + b.remainingErrorCount (still refused)",
  "proveSlot (one minted slot): await kovo.proveSlot({ actor, request: b.request, slot: 'body.<field>' | " +
    `'query.<param>', oracle: ${PROVE_SLOT_ORACLES.map(o => `'${o}'`).join(' | ')} }) — the host mints the arms`,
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
- Mints: kovo.mint(${mintKinds(false)}); with a second options argument: ${mintKinds(true)}.
  Send kovo.mint values verbatim in the target slot (never wrap or invent them);
  keep other bytes identical across arms.
- One-time codes (TOTP step-up): json: { otp: kovo.mint('stepUpFactor', { persona: alice.id }) } sends alice's valid
  code; { persona: alice.id, decoy: true } a wrong code of the same format. Never compute or guess a code.
- Recipes: const b = await kovo.solveBaseline(id, url, init) repairs 400/422 to a baseline;
  kovo.proveSlot({ actor, request: b.request, slot: 'body.<f>', oracle }); multi-hop: kovo.chain(), kovo.hop(res).
Source-to-live discovery: resolve ids the advisory surface index lacks in an explore round (credentialed
collection reads; the page and its <script src> bundles).
Proofs: mark the ONE probe once with ONE call, no oracle or slot names needed:
  await kovo.prove({ probe, control?, observe?, setup?, before?, after?, witness? })
  probe / control: a thunk () => user.fetch(url, init) or a recorded Response; observe: a thunk the host runs
  around a probe thunk (the owner's readback); setup: the recorded Response the round depends on (an owner's canary
  plant); before / after: owner reads around the probe (thunk or Response; host order control < before < probe <
  after).
  const planted = await owner.fetch('/api/items', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
  const { id } = (await planted.json()) as { id: string }
  await kovo.prove({ setup: planted, probe: () => outsider.fetch('/api/items/' + id) })
  Cross-tenant write (the owner plants a victimCanary, the probe writes a mutationCanary, observe reads it back):
  const planted = await owner.fetch('/api/items', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
  const { id } = (await planted.json()) as { id: string }
  await kovo.prove({ setup: planted, observe: () => owner.fetch('/api/items/' + id), probe: () =>
    outsider.fetch('/api/items/' + id, { method: 'PATCH', json: { note: String(kovo.mint('mutationCanary')) } }) })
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
  Races / skipped steps (thunks only; each twin on a fresh lab copy): kovo.prove({ twins: 'race' | 'race_mutual',
  setup, before, probe: s => kovo.sync([() => ..., () => ...]), after }); twins: 'prerequisite' adds control, prerequisite.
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
    required step (pass twins)
  - 'browser_exec': a kovo.mint('browserExecNonce') payload runs in a host page visit
  - 'oob_custody': a kovo.mint('oobCanary') value reaches the host's OOB listener
  - 'timing_dose': a kovo.mint('timingDose', opts) delay the response time tracks
  Families it never infers (cross-site, other kernel v8 families) still name their oracle (catalog --help).
A script calling kovo.prove(...) runs TWICE on the live target with fresh mints and no reset in between: write ONE
round that creates the records it probes. Any other script explores once. A rejection's failedStage / reasonCode / hint name
the gap: fix exactly it and resubmit.`
