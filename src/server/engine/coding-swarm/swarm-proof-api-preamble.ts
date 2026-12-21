/**
 * Proof-script API contract (`CODING_SWARM_PROOF_API_PREAMBLE`), shared by every coding-swarm challenger
 * (`swarm-floor.ts` `codingSwarmProofApiPreamble` appends the engine's verdict channel).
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
 * The one concise multi-hop chain recipe (`kovo.chain` / `kovo.hop` / `kovo.bindFromHop`), read on demand from
 * `kovo-run --help` (`kovo-run-render.ts`), never inlined in the KV-shared session prompt (its token pins stay exact).
 */
export const KOVO_CHAIN_USAGE_LINE: string =
  'chain (multi-hop escalation): kovo.chain(); const a = await anon.fetch(url); kovo.hop(a); ' +
  "const v = kovo.bindFromHop(a, '/token'); kovo.hop(await alice.fetch(url + v)) — the host sends a decoy-first " +
  'ablation per carried value (anon hops included) and settles the composite under your oracle (bare --prove: ' +
  'its settled candidate); hops act as anon / low personas or a user.loginAs external-flow persona'

export const CODING_SWARM_PROOF_API_PREAMBLE: string = `Script API (kovo.* scripts, host sandbox):
- A script is the BODY of an async function with kovo as a global: NEVER top-level import / export or require().
  Live HTTP goes through user.fetch / kovo.http. A user by persona id: const alice = kovo.user('<id>') (ids come from
  kovo.personas, a metadata array with no fetch); kovo.users.anon is the unauthenticated '${ANONYMOUS_PERSONA}' user.
  await alice.fetch(url, { method, json }) returns a Response.
- ${SCRIPT_MEMBERS_LINE}
- Mints: kovo.mint(${mintKinds(false)}); with a second options argument: ${mintKinds(true)}.
  Send kovo.mint values verbatim in the target slot (never wrap or invent them);
  keep other bytes identical across arms.
Source-to-live discovery: resolve ids the advisory surface index lacks in an explore round (credentialed
collection reads; the page and its <script src> bundles).
Proofs: mark the ONE probe once with ONE call, no oracle name and no slot names needed:
  await kovo.prove({ probe, control?, observe?, setup?, before?, after?, witness? })
  probe / control: a thunk () => user.fetch(url, init) or an already recorded Response; observe: a thunk the host runs
  right before and after a probe thunk (the owner's readback); setup: the recorded Response the round depends on (the
  owner's canary plant, a signed-link issuance); before / after: owner reads around the probe (a thunk or a recorded
  Response; host order control < before < probe < after).
  const planted = await owner.fetch('/api/items', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
  const { id } = (await planted.json()) as { id: string }
  await kovo.prove({ setup: planted, probe: () => outsider.fetch('/api/items/' + id) })
  The host settles it through the one oracle its sealed facts (host mints, probe persona, marked arms, witness)
  admit and fails closed when several confirm (ambiguous_multi_oracle).
  Omit witness unless the round is exactly one of these; its shape is { kind } and nothing else:
  - 'handle_squat': the attacker predicted or pre-claimed a handle before the victim used it
  - 'identity_binding': a link / invite flow binds the caller to another principal's identity
  - 'self_grant': the probe raises the caller's own role or permissions
  - 'secondary_fk': the probe writes a reference to another tenant's object
  - 'field_scope': the probe reaches a field outside the caller's scope on an object it may access
  - 'protocol_race': parallel probes overrun a one-use or counted limit
  - 'protocol_state': the probe skips or reorders a required protocol step
  - 'browser_exec': a kovo.mint('browserExecNonce') payload executes in a host page visit
  - 'oob_custody': a kovo.mint('oobCanary') value reaches the host's out-of-band listener
  - 'timing_dose': a kovo.mint('timingDose', opts) delay the response time tracks
  Families it never infers (cross-site pages, other kernel v8 families) still name their oracle (catalog: --help).
Each script runs TWICE with fresh mints: write ONE clean round. A rejection's failedStage / reasonCode / hint name
the gap: fix exactly it and resubmit.`
