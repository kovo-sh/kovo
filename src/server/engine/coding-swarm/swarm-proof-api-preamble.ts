/**
 * Proof-script API contract (`CODING_SWARM_PROOF_API_PREAMBLE`), shared by every coding-swarm challenger
 * (every session head embeds it verbatim: `swarm-prompt-doctrine.ts`).
 *
 * The engine-neutral, run-constant Script API core (byte-identical across runs, sessions and engines: KV-cache prefix
 * stable): only the rules the generated SDK cannot express, the core member and manifest-rendered mint lists, and the
 * phase blocks `kovo.setup` / `kovo.control` / `kovo.probe` (no oracle menu, no slot names: a marked probe settles through
 * the one oracle its sealed facts admit), whose probe may be the last hop of a `kovo.chain()`, with their exact
 * signature, one class-neutral syntax shape (never a per-class recipe: those bias the hunt toward their class), the user
 * lookup idiom and every typed witness kind inline, so the target model never has to open the SDK docs to write a
 * type-checking script. Signatures beyond it, the oracle catalog and per-oracle choreography are read on demand from the
 * generated SDK docs. Defensive QA framing: every script is a control-vs-variant differential settled ONLY by the host confirmation kernel.
 */
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
import {
  KOVO_CHANNEL_MEMBERS,
  KOVO_CORE_MEMBERS,
} from '../../verify/coding-prove/sdk-prove-spec.ts'
import type { KovoPage } from '../../verify/coding-prove/prove-playwright-page.ts'
import { SDK_SURFACE_SPEC } from '../../verify/coding-prove/sdk-surface-spec.ts'

/** The core `kovo.*` members, then the ones reaching another plane (every member's type is in the generated SDK). */
const SCRIPT_MEMBERS_LINE = `kovo members: ${KOVO_CORE_MEMBERS.join(' ')}`
const CHANNEL_MEMBERS_LINE = `Rendering, cross-site, sockets, server logs: ${KOVO_CHANNEL_MEMBERS.join(' ')} (kovo.d.ts);
  crossSite.submitForm(user, { action, fields }), crossSite.ws(user, { url }).`

/** The page methods the prompt names, each a live `KovoPage` method; the second list takes a selector first. */
const PAGE_METHODS = [
  'goto',
  'getByRole',
  'waitForResponse',
] as const satisfies readonly (keyof KovoPage)[]
const PAGE_SELECTOR_METHODS = [
  'fill',
  'click',
  'textContent',
  'innerText',
  'getAttribute',
  'waitForSelector',
] as const satisfies readonly (keyof KovoPage)[]

/** The `kovo.mint` kinds (`SDK_SURFACE_SPEC.mints`) that take (`true`) or never take a second options argument. */
const mintKinds = (optsRequired: boolean): string =>
  Object.entries(SDK_SURFACE_SPEC.mints)
    .filter(([, m]) => m.optsRequired === optsRequired)
    .map(([kind]) => `'${kind}'`)
    .join(' | ')

/**
 * The 1-line host-primitive recipe `kovo-run --help` prints (`kovo-run-render.ts`): the multi-hop chain (`kovo.chain` /
 * `kovo.hop` / `kovo.bindFromHop`). The KV-shared session prompt carries the same composition (`Recipes`).
 */
export const KOVO_SDK_RECIPE_LINES: readonly string[] = [
  'chain (multi-hop): kovo.chain(); const a = await anon.fetch(url); kovo.hop(a); ' +
    "const v = kovo.bindFromHop(a, '/token'); await kovo.probe(async () => { const r = await alice.fetch(next + v); " +
    'kovo.hop(r); return r }) — the host sends a decoy-first ablation per carried value (anon hops included) and ' +
    'settles the composite under your oracle; a bare run needs the last hop in kovo.probe, which names its candidates; ' +
    'hops act as anon / low personas or a user.loginAs external-flow persona',
]

export const CODING_SWARM_PROOF_API_PREAMBLE: string = `Script API (kovo.* scripts, host sandbox):
- A script is the BODY of an async function with kovo as a global: NEVER top-level import / export or require().
  Live HTTP goes through user.fetch. By id: const alice = kovo.user('<id>') (ids: kovo.personas);
  kovo.users.anon is the unauthenticated '${ANONYMOUS_PERSONA}' user.
  await alice.fetch(url, { method, json }) returns a Response; standard console.log(...) prints.
- Explore user.fetch sends as any persona on a lab fork; without a fork, [prove-only] personas send only inside
  a proof script (one that calls kovo.probe).
- const page = await alice.newPage() is a Playwright page on alice's session (${PAGE_METHODS.join(', ')};
  by selector: ${PAGE_SELECTOR_METHODS.join(', ')}; waits take { timeout } in ms).
  Pages load the same copy of the target user.fetch does.
- ${SCRIPT_MEMBERS_LINE}
  ${CHANNEL_MEMBERS_LINE}
- Mints: kovo.mint(${mintKinds(false)}); with a second options argument: ${mintKinds(true)}.
  Send kovo.mint values verbatim in the target slot (never wrap or invent them);
  keep other bytes identical across arms.
- Recipes: when the probe must carry a token or id another response handed out, chain both (else the blocks below alone):
  kovo.chain(); const a = await kovo.users.anon.fetch(url); kovo.hop(a); const v = kovo.bindFromHop(a, '/token')
  await kovo.probe(async () => { const r = await alice.fetch(next + v); kovo.hop(r); return r })
  The host first sends that probe with a decoy v: its refusal is the control.
Source-to-live discovery: resolve ids the advisory surface index lacks in an explore round (credentialed
collection reads; the page and its <script src> bundles).
Proofs: mark the ONE probe once, in awaited blocks that run in this order, no oracle or slot names:
  await kovo.setup(fn)   await kovo.control(fn)   await kovo.probe(fn, { observe?, witness?, params? })
  setup: creates and returns the record under test; every kovo.probe thunk receives it.
  control: the probe's permitted or benign counterpart: one request, or one newPage() visit.
  probe: the ONE request under test, or the write planting a payload plus the newPage() visit that renders it.
  Its CSRF token GET may come first. Returns { probe, control, before, after }, a Response or null each.
  observe: the owner's read right before and after the probe.
  The host sends the anonymous, third-tenant and owner-read controls itself. Shape:
  await kovo.setup(async () =>
    (await (await alice.fetch('/api/items', { method: 'POST', json: {} })).json()) as { id: string })
  await kovo.probe(made => alice.fetch('/api/items/' + made.id))
  Races: omit kovo.control when the probe calls kovo.sync, the host replays the arms serially as the control:
  await kovo.probe(made => kovo.sync([() => owner.fetch(...), () => owner.fetch(...)]), { observe: made => owner.fetch(...) })
  setup reruns for it: read made from the thunk argument, no outer const.
  Queued job (202): await kovo.settle(() => owner.fetch(jobUrl), { until: async r => (await r.json()).done })
  The host settles every oracle its sealed facts admit; contradicting ones reject premise_conflict.
  Omit witness unless the round is one of ({ kind } only):
  - 'handle_squat': the attacker claimed a handle first: control attackerClaim | commit
  - 'identity_binding': a link / invite binds the signed-in caller to another
  - 'self_grant': the probe raises its own role: params restrictedWritePath, selfIdentityPath
  - 'secondary_fk': the probe names another tenant's object: params fkLeafPath
  - 'field_scope': the probe reaches a forbidden field of an object it may access
  - 'protocol_state': probes overrun a one-use or counted limit, or skip or reorder a required step
  - 'browser_exec': a payload's __kovoAttestExecution(nonce) runs in a host visit; nonce: kovo.mint('browserExecNonce')
  - 'oob_custody': kovo.mint('oobCanary') reaches the OOB listener
  - 'timing_dose': a kovo.mint('timingDose', opts) delay
  Families it never infers (kernel v8 families) still name their oracle (catalog --help).
A script calling kovo.probe(...) runs TWICE with fresh mints, on its own forked copy or the live target: write ONE
round that creates the records it probes. Any other script explores once. Fix the gap a rejection's
failedStage / reasonCode / hint names.`
