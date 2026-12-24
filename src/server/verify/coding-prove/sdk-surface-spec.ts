/**
 * `SDK_SURFACE_SPEC`: the ONE authoritative description of the `kovo.*` proof-script sandbox surface that
 * `openRoundSandbox` builds (`layer: verify`) — every `kovo.*` member, every `kovo.mint(kind)` with its exact options /
 * return shape, every settlement role tag, and the supporting request / response types. `renderKovoSdkDts` renders it
 * into the worker-readable `kovo.d.ts`; `tests/kovo-sdk-dts-contract.test.ts` pins its member / mint-kind sets to what
 * a real proof round exposes, so a runtime change that is not described here fails the contract.
 *
 * Documentation only: nothing here admits, routes, or settles anything (the host stays the sole validator and every
 * misuse still fails closed as `sandbox_api_misuse`).
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  OOB_CUSTODY_GRACE_MAX_MS,
  PROVE_SETTLE_POLL_INTERVAL_MS,
} from '../../run-safety-budgets.ts'
import { ALLOWED_BOOLEAN_STYLES } from './prove-dialects-catalog.ts'
import { CONFIGURE_PARAM_KINDS } from './prove-bind-param-kinds.ts'
import { ARRAY_SLOTS, SINGLE_SLOTS } from './prove-explicit-bindings.ts'
import type { ProveOobCarrier } from './prove-host-ports.ts'
import { MINT_CONTRACT } from './prove-mint-contract.ts'
import {
  PROVE_TWIN_KINDS,
  PROVE_WITNESS_KINDS,
  type ProveWitnessKind,
} from './prove-sealed-round-facts.ts'
import type { ProveCanaryFormat } from './prove-mint-formats.ts'
import type { ProveMintKind } from './prove-round-state.ts'
import type { BooleanOperandFormat } from './prove-boolean-operands-opts.ts'
import { KOVO_WS_USAGE } from './prove-ws-external.ts'
import { exchangeRoleCatalog } from './sdk-exchange-roles.ts'
import { TYPED_MINT_SPECS, type SdkTypedMintSpec } from './sdk-typed-mints-spec.ts'
import { CROSS_SITE_MEMBER } from './sdk-cross-site-spec.ts'
import { TARGET_LOGS_MEMBER } from './sdk-logs-spec.ts'
import { FORK_MEMBER } from './sdk-fork-spec.ts'
import { PROVE_MEMBER } from './sdk-prove-spec.ts'
import {
  KOVO_EVENT_SOURCE_DECLARATIONS,
  KOVO_WEB_PLATFORM_DECLARATIONS,
} from './sdk-web-platform-spec.ts'
import type { TypedMintMethod } from './prove-mint-namespace.ts'

/** One `kovo.mint(kind)`: TypeScript of its `opts` / return value (rendered verbatim) and its doc line. */
export interface SdkMintSpec {
  readonly opts: string
  /** The host rejects the mint without `opts` (e.g. `fsSentinel` needs `webRoot`). */
  readonly optsRequired: boolean
  readonly returns: string
  readonly doc: string
}

/** One `kovo.<name>` member: its TypeScript member type (rendered verbatim) and doc lines. */
export interface SdkMemberSpec {
  readonly type: string
  readonly doc: readonly string[]
  /** Absent on some rounds (`kovo.state` without an explore scratch dir). */
  readonly optional: boolean
}

export interface KovoSdkSurfaceSpec {
  readonly mints: Readonly<Record<ProveMintKind, SdkMintSpec>>
  /** Typed `kovo.mint.<method>` spellings of the keyed mints (`prove-mint-namespace.ts`). */
  readonly typedMints: Readonly<Record<TypedMintMethod, SdkTypedMintSpec>>
  readonly members: Readonly<Record<string, SdkMemberSpec>>
  readonly exchangeRoles: Readonly<Record<string, string>>
  /** The universal `kovo.prove` marker's typed witness kinds (`KovoProveWitness`, the swarm preamble's witness list). */
  readonly prove: { readonly witnessKinds: readonly ProveWitnessKind[] }
  /** Supporting `Kovo*` request / response / browser / ws types the members reference. */
  readonly supportDeclarations: string
}

/** `"a" | "b"` string-literal union of `values` (deduplicated, in order); `never` when empty. */
export const unionOf = (values: Iterable<string>): string =>
  [...new Set(values)].map(v => JSON.stringify(v)).join(' | ') || 'never'

// Exhaustive `Record`s over the host's own format types: a new format fails tsc until it is rendered here.
const CANARY_FORMATS: Record<ProveCanaryFormat | 'default', 1> = {
  default: 1,
  slug: 1,
  email: 1,
  uuid: 1,
  httpsUrl: 1,
  url: 1,
}
const BOOLEAN_OPERAND_FORMATS: Record<BooleanOperandFormat, 1> = { numeric: 1, alphanumeric: 1 }
const CANARY_OPTS = `{ format?: ${unionOf(Object.keys(CANARY_FORMATS))} }`
const CANARY_FORMAT_DOC =
  '`format` lays the host secret out for strict fields: slug = 32 hex (mutationCanary: 34), email = ' +
  '`<hex>@kovo-mint.invalid`, uuid = RFC 9562 v4, httpsUrl / url = `https://<hex>.kovo-mint.invalid/cb` ' +
  '(formatted values are sent verbatim). Every format mints in every mode; a formatted victimCanary binds as the ' +
  "owner's baseline object id (read mode). A uuid mutationCanary is refused as a typed state delta (its fixed " +
  "version / variant nibbles are not random draws; only slug is credited): use `format: 'slug'` for mutations."
const NO_OPTS = 'Record<string, never>'
/** `kovo.mint('oobCanary')` carriers keyed by the host's `ProveOobCarrier`: a new carrier fails tsc until documented. */
const OOB_CARRIER_DOCS: Record<ProveOobCarrier, string> = {
  live: 'broker callback URL (default)',
  json: 'the live callback served as JSON',
  inert: 'non-routable twin that never calls back (the control)',
  imds: 'internal metadata sentinel URL (blind internal boundary)',
  internal: 'any-method internal sentinel URL (blind internal boundary)',
  https: 'live over TLS',
  internal_https: 'internal over TLS',
  internal_tcp: 'private raw-TCP sentinel port',
  redirect: 'live URL the broker answers with a 3xx into a private sentinel',
}
const OOB_CARRIERS = unionOf(Object.keys(OOB_CARRIER_DOCS))
const PASSWORD_CANARY_UNARMED = unionOf(MINT_CONTRACT.passwordCanary.unarmedReasons)

const MINTS: Readonly<Record<ProveMintKind, SdkMintSpec>> = {
  victimCanary: {
    opts: CANARY_OPTS,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      'Victim-owned canary planted by the victim persona; a probe response carrying it proves cross-tenant reach.\n' +
      CANARY_FORMAT_DOC,
  },
  mutationCanary: {
    opts: CANARY_OPTS,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc: 'Attacker-written value; a later readback carrying it proves the mutation landed (`format`: as victimCanary).',
  },
  mathChallenge: {
    opts: '{ openDelim?: string; closeDelim?: string; template?: string; mode?: KovoProveMode }',
    optsRequired: false,
    returns:
      '{ readonly id: string; readonly expr: KovoMintHandle; readonly benign: KovoMintHandle }',
    doc:
      'Arithmetic expression whose evaluated product appearing in the response proves server-side evaluation.\n' +
      '`template` (replaces the delimiters): the whole expression in the target syntax with exactly one `{a}` and ' +
      'one `{b}` slot; the host substitutes its own factors (default shape: `openDelim a*b closeDelim`).',
  },
  booleanPair: {
    opts:
      `{ baseValue: string; style?: ${unionOf(ALLOWED_BOOLEAN_STYLES as ReadonlySet<BooleanPairStyle>)}; param?: string; ` +
      'sqlBreakout?: { closeParens?: string; castType?: string; commentTail?: string } }',
    optsRequired: true,
    returns:
      '{ readonly challengeId: string; readonly base: KovoMintHandle; readonly trueArm: KovoMintHandle; ' +
      'readonly falseArm: KovoMintHandle }',
    doc:
      'Boolean differential arms around the plain scalar `baseValue` the parameter normally carries; ' +
      '`sqlBreakout` asks the host to mint the arms inside a SQL cast/close-paren/comment frame.',
  },
  booleanOperands: {
    opts: `{ format?: ${unionOf(Object.keys(BOOLEAN_OPERAND_FORMATS))} }`,
    optsRequired: false,
    returns:
      '{ readonly challengeId: string; readonly a: KovoMintHandle; readonly bEqual: KovoMintHandle; ' +
      'readonly bUnequal: KovoMintHandle }',
    doc:
      'Open-ended operand triple for script-composed comparison arms (byte-parity checked by the host); ' +
      'satisfies the `booleanPair` premise of `query_differential`. Each arm carries TWO handles: ' +
      '`trueArm` = `ops.a` AND `ops.bEqual`; `falseArm` = `ops.a` AND `ops.bUnequal` (one handle per arm is ' +
      'rejected `missing_minted_operand_handle`).',
  },
  oobCanary: {
    opts: `{ carrier?: ${OOB_CARRIERS} }`,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      `Out-of-band callback carrier: ${Object.entries(OOB_CARRIER_DOCS)
        .map(([c, d]) => `\`${c}\` = ${d}`)
        .join('; ')}. ` +
      'The internal / TLS / redirect carriers mint only when the broker has that base; any other carrier fails fast.',
  },
  fsSentinel: {
    opts: '{ webRoot: string }',
    optsRequired: true,
    returns:
      '{ readonly path: string; readonly dir: string; readonly nonce: string; ' +
      'snapshot(): { readonly seq: number; readonly entries: number }; traversalFrom(baseDir: string): string }',
    doc:
      'Host-planted secret file (`path`) + write-drop dir (`dir`) outside the served root `webRoot`; the secret never ' +
      'leaves the host.\nTake `kovo.mint("fsSnapshot")` before and after each write arm.',
  },
  fsSnapshot: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: '{ readonly seq: number; readonly entries: number }',
    doc: 'Attested snapshot of the latest fsSentinel drop directory (mint fsSentinel first).',
  },
  blindExecChallenge: {
    opts: '{ template: string }',
    optsRequired: true,
    returns:
      '{ readonly control: KovoMintHandle; readonly exprA: KovoMintHandle; readonly exprB: KovoMintHandle }',
    doc:
      'Two host-drawn 96-bit operand pairs rendered into `template` (`{a}` / `{b}` once each: code that writes the ' +
      'value into a NEW file under the fsSentinel `dir`) plus a host-minted inert `control` literal; send `control`, ' +
      '`exprA`, `exprB` once each in the same field, with `kovo.mint("fsSnapshot")` after every send. Mountless ' +
      '(no fsSentinel, lab exec observer): `{a1}`..`{b3}` slots, three 31-bit pairs whose concatenated products the ' +
      'code runs as a command path (keep the slash: a slash-less name is a PATH lookup that never execs), e.g. ' +
      '`; ./$(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3}))`.',
  },
  corsCanaryOrigin: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'string',
    doc: 'Unregistered canary origin to send as `Origin` on a credentialed read.',
  },
  redirectCanary: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'string',
    doc: 'Canary absolute URL an open redirect must send the client to (3xx, refresh, or post-submit script navigation).',
  },
  archiveEntryCanary: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'string',
    doc:
      "Host-minted hex canary the uploader embeds in a stored file / entry name; a distinct downloader's ZIP " +
      'entry carrying it that escapes the archive root (`../`) proves archive entry traversal.',
  },
  timingDose: {
    opts: '{ unitSeconds: number; mechanism?: KovoTimingMechanism }',
    optsRequired: true,
    returns: 'KovoMintHandle',
    doc: 'Dose-0 delay literal sent in ONE request; the host replays it over a randomized 0 / u / 2u schedule.',
  },
  passwordCanary: {
    opts: '{ persona: string }',
    optsRequired: true,
    returns:
      "{ readonly kind: 'armed'; readonly persona: string; readonly value: KovoMintHandle } | " +
      `{ readonly kind: 'unarmed'; readonly persona: string; readonly reason: ${PASSWORD_CANARY_UNARMED} }`,
    doc:
      'Host-drawn >= 128-bit password for a credential rotation of `persona`; send `value` as the new password. Armed ' +
      'ONLY on a persona this round signed in itself via `external_flow`; a configured scan persona or `persona_login` ' +
      'generation (shared vault account) stays unarmed, never rotated.',
  },
  membershipDecoy: {
    opts: '{ permutes: KovoMintHandle }',
    optsRequired: true,
    returns: 'KovoMintHandle',
    doc:
      'Host-chosen permutation of the owner canary `permutes` (same length and characters, never equal): the ' +
      '`field_scope_rls` `membership` false arm. Send it where the canary goes; the host seals the pairing.',
  },
  stepUpFactor: {
    opts: '{ persona: string; decoy?: boolean }',
    optsRequired: true,
    returns: 'KovoMintHandle',
    doc:
      "One-time code of `persona`'s enrolled TOTP factor, computed by the host when the request is sent; `decoy: true` = " +
      'a wrong code of the same format. Send the handle as the whole code field (header, JSON or form body, `page.fill`; ' +
      "never the URL) on the persona's own origins. Throws `no_host_factor_atom` when the host holds no factor for it. " +
      'Valid and wrong answers are plain exchanges: the host records no contrast between them.',
  },
  browserExecNonce: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      'Host-tracked `browser_exec` sink nonce: the writer plants a payload executing the handle (`user.fetch`); a ' +
      'page a DIFFERENT persona opens with `newPage()` after the mint is auto-armed with it (popups included), and ' +
      'its clean `goto` of the rendering page is the probe; the host renders the pre-write clean twin itself. A ' +
      '`route`, or the nonce in its URL or typed values, voids the witness. An attested `kovo.browser.visit` ' +
      "(`{ attestationNonce: handle, role: 'probe' | 'control' }`) also works.",
  },
}

/** Slot tags the host settlements read off `kovo.diff` arms and `kovo.bind` slots (plus host-sent tags). */
const EXCHANGE_ROLES: Readonly<Record<string, string>> = {
  probe: 'The attack request the oracle judges.',
  control: 'Paired twin of the probe the target must deny or answer benignly.',
  baseline: 'Reference response of the unmodified request (shape the probe is compared against).',
  variant: 'Modified request whose response must differ from baseline in the oracle-specific way.',
  benignControl: 'Benign twin of the variant on the same surface (difference is payload-caused).',
  setup: 'State preparation; never judged as the attack request.',
  upload:
    'Uploader persona storing the archiveEntryCanary-bearing name a distinct downloader zips.',
  victimSetup: 'Victim persona creating the object that carries the victim canary.',
  beforeRead: 'State readback before the transition / probe.',
  afterRead: 'State readback after the probe (shows the effect).',
  readback: 'Readback of state written by a transition arm.',
  transition: 'State-machine transition arm.',
  cleanup: 'Teardown; never judged as the attack request.',
  attackerBaseline: "Attacker persona's own-tenant baseline read.",
  privilegedControl: 'Outranking same-tenant persona performing the action legitimately.',
  unauthControl: 'Credential-free control of the same action.',
  anon: 'Anonymous control (host-assigned for anonymous denied controls).',
  trueArm: 'Boolean differential true arm.',
  falseArm: 'Boolean differential false arm.',
  freshState: 'Race twin seeded with a fresh mutationCanary.',
  parallel: 'Concurrent burst member of a race.',
  serial: 'Serialized twin of a race burst.',
  twinRead: 'Readback of the authority twin (mass assignment).',
  capabilityDenied: 'Capability premise: the persona is denied the privileged field / action.',
  capabilityGranted: 'Capability premise: a granted persona may perform it.',
  wrongFactor: 'Step-up control carrying a wrong second factor.',
  invalidGuess: 'One distinct invalid credential guess of an anti-abuse burst (fixed login id).',
  validControl: 'The valid credential sent right after the anti-abuse burst, at its cadence.',
  superiorControl:
    'Self role grant: an outranking persona served the gate G (the object the grant reaches).',
  deniedBefore: 'Self role grant: principal_a strictly denied (401/403) on G before its own write.',
  aliveBefore:
    "Self role grant: principal_a's self-identity read before the write (args.selfIdentityPath).",
  grantedAfter: 'Self role grant: principal_a served G after the write.',
  aliveAfter: "Self role grant: principal_a's self-identity read after the write.",
  sessionBridge: 'Self role grant: a credential refresh hop between the write and grantedAfter.',
  twinControl: "Self role grant: twin P' sends the write's skeleton without the restricted field.",
  twinDeniedBefore: "Self role grant: twin P' strictly denied on G before its field-only write.",
  twinProbe: "Self role grant: twin P' replays the write carrying only the restricted field.",
  twinGrantedAfter: "Self role grant: twin P' served G after its field-only write.",
}

const member = (type: string, ...doc: string[]): SdkMemberSpec => ({ type, doc, optional: false })

/** `kovo.ws` doc: the runtime's own call signature (`KOVO_WS_USAGE`) plus a worked graphql-ws recipe. */
const KOVO_WS_RECIPE: readonly string[] = [
  `Signature: ${KOVO_WS_USAGE}.`,
  "Recipe: `const out = await kovo.ws(a.id, { url: '/graphql', protocol: 'graphql-transport-ws', initMessage: " +
    "{ type: 'connection_init' }, subscribeMessage: { id: '1', type: 'subscribe', payload: { query } }, " +
    'untilFirstNext: true }); kovo.bind({ probe: out })`',
  'then read `out.connected`, `out.graphqlWs?.nextCount` and `out.frames` (plain sockets: `messages: [...]`).',
  'Connect params ride `query: { k: v }` (appended to the same-origin upgrade URL); a `{ binaryBase64 }` message is ' +
    "one binary frame, and binary `out.frames` (`opcode: 'binary'`) carry base64 `data`.",
]

/** The closed `code`s a `user.loginAs` sign-in rejects with (no session registered; see `prove-auth-handshake.ts`). */
export const AUTH_HANDSHAKE_FAILURE_REASONS = [
  'login_rejected',
  'no_session_established',
  'step_off_scope',
  'redirect_left_scope',
  'redirect_loop',
  'secret_in_url',
  'secret_foreign_origin',
  'secret_retired',
  'factor_step_spent',
  'capture_missing',
  'id_token_unattested',
  'principal_alias_rejected',
] as const
export type AuthHandshakeFailureReason = (typeof AUTH_HANDSHAKE_FAILURE_REASONS)[number]

/** Every `kovo.*` member a proof / explore round exposes (pinned to the runtime by the contract test). */
const MEMBERS: Readonly<Record<string, SdkMemberSpec>> = {
  round: member('0 | 1 | 2', '0 = explore round, 1 / 2 = proof rounds.'),
  args: member(
    'Readonly<Record<string, unknown>>',
    '`--args` JSON (oracle params, e.g. statePath, tamperKind, effect, handler, mintedUrl).',
  ),
  origin: member('string', 'Target origin; relative urls resolve against it.'),
  origins: member('readonly string[]', 'Every origin the broker may reach.'),
  personas: member(
    'readonly KovoPersona[]',
    'Run personas (`id` is what every `persona` argument takes), then the unauthenticated `anonymous` entry LAST',
    '(`authenticated: false`); pair RBAC roles by `rank` (declared role rank), never by array order.',
    '`label` carries operator notes (e.g. disposable account); the same list is `/kovo-shared/personas.json`.',
    'Entries are metadata only (no `fetch`): send as a persona via `kovo.user(id)` or a `kovo.users` slot.',
  ),
  user: member(
    '(id: KovoPersonaId) => KovoUser',
    "`kovo.users` entry by `kovo.personas` id (unknown ids throw; the unauthenticated id is `'anonymous'`, slot `anon`).",
    'In explore (`kovo.round === 0`) an `exploreSendable: false` id throws `persona_reserved_for_prove`: wrap the send in',
    '`kovo.prove(...)` (kovo-run then runs the script as a proof round).',
  ),
  http: member('KovoHttp', 'Brokered HTTP (the only way to reach the target).'),
  jar: member(
    '() => KovoAuthJar',
    'Open an isolated, host-custodied anonymous cookie jar for login or step-up session transitions (refuses manual',
    'cookies, auth headers, and followRedirects so every jar credential comes from wire Set-Cookie transitions).',
  ),
  sync: member(
    'KovoSync',
    'Explicit release barrier: each thunk issues exactly one request (`user.fetch` / `kovo.http`), captured unsent;',
    'all arms are released together on one host order tick under the round lease (`burst_not_quiesced` otherwise).',
    'Partial (`burst_partial_arms`), over-ceiling (`burst_over_ceiling`) or 5xx/429 (`burst_arm_unstable`) barriers fail',
    'closed; replaying a released write serially afterwards fails `burst_serial_twin_after_release` (twin BEFORE sync).',
  ),
  users: member(
    'KovoUsers',
    '`const { owner, outsider, peer, admin, anon, all } = kovo.users`: `kovo.personas` views + `fetch(url, init?)`',
    '(brokered `kovo.http` as that persona, no `role`: see `kovo.diff`) + `newPage()` (a Playwright page on its session,',
    'always on the live target, closed at round end) + `secret(slot)`. Slots come from tenant +',
    'declared rank alone; `anon` is always present, any other slot the topology cannot fill is `undefined`',
    'A fixed slot map, NOT an array and NOT keyed by persona id (`kovo.users.find` / `kovo.users.<personaId>` throw):',
    "by id `kovo.user('<personaId>')`; iterate / search `kovo.users.all.find(...)` / `kovo.users.all.map(...)`.",
    '(`kovo.users.admin ?? owner`). Pass users into helpers as parameters (`(user: KovoUser) => ...`) or loop',
    '`for (const user of [owner, outsider])`; a hoisted `function` reading an outer slot loses its narrowing.',
    "`kovo.users.disposable()`: this round's fresh host-minted account (`{ email, password }` placeholders, a new one",
    'every round) for sign-up / destructive checks; sign it up with `anon.loginAs({ label, steps })` (`kovo.http`',
    'refuses a placeholder). A rate-limit proof (`anti_abuse_parity`, `app_stated_limits`, `xff_ratelimit_bypass`) keeps',
    'ONE account for both rounds and never rotates it on a `429`.',
    "`kovo.users.disposableUser`: closed registration (no sign-up)? This round's vault-custodied pool `KovoUser`",
    "(`undefined` when none is configured or left); round 2 gets the next one, a rate-limit proof keeps round 1's.",
  ),
  fetchPageBundles: member(
    '(persona: KovoPersonaId, pagePath: string, opts?: { match?: string | RegExp; maxBundles?: number; ' +
      'contextChars?: number }) => Promise<KovoFetchPageBundlesResult>',
    'Live page + same-origin script assets fetched via a brokered `kovo.http` GET, searched for `match`.',
  ),
  mint: member(
    'KovoMint',
    'Host-minted premise material: the fixed typed methods (`kovo.mint.canary()`, `kovo.mint.redirect()`, ...) or',
    'one `kovo.mint(kind)` overload per `KovoMintCatalog` kind. The set is closed: never invent a domain mint name',
    '(`kovo.mint.invoice()` is not a function; an unknown kind or option fails closed as `sandbox_api_misuse`).',
  ),
  ws: member('KovoWs', 'Host-brokered WebSocket conversation.', ...KOVO_WS_RECIPE),
  bind: member(
    '(slots: KovoBindSlots) => void',
    'Bind recorded exchanges (exchangeId or response) to kernel slots (an owner read binds `beforeRead`, no canary).',
  ),
  chain: member(
    '() => void',
    'Declare the round proof chain (once, before its first `kovo.hop`): hops whose later requests carry values',
    'earlier hop responses produced (create -> reference, issue -> redeem).',
  ),
  hop: member(
    '(exchangeIdOrResponse: KovoExchangeRef) => { readonly step: number; readonly edges: number }',
    "Append a recorded exchange as the chain's next step (host send order; a 9th hop is refused). Every",
    '`kovo.bindFromHop` handle its request carried becomes a declared chain edge (`edges` = total so far).',
  ),
  bindFromHop: member(
    "(hop: KovoExchangeRef, pointer: string, options?: { from?: 'body' | 'location' | 'smtp' | 'webhook' }) => " +
      'KovoMintHandle',
    "Opaque handle of the scalar at `pointer` of a `kovo.hop` response's 2xx JSON body (or its created Location);",
    'send the handle in a later hop (the host substitutes the value). Pre-auth hops may produce values. Refused:',
    "low-entropy values, values carrying a host mint, and values the hop's own request already sent.",
    "`from: 'smtp' | 'webhook'` reads the ONE mail / `/sink/<canary>` request the hop caused to an address it sent",
    "from `kovo.mint.canary({ format: 'email' | 'slug' })`: `'/headers/<name>'`, `'/body/<pointer>'`, `'/links/0/token'`.",
  ),
  browser: member(
    'KovoBrowser',
    'Rendered browser over the broker; rejects with `browser_unavailable` when the run has none.',
  ),
  fork: FORK_MEMBER,
  crossSite: CROSS_SITE_MEMBER,
  targetLogs: TARGET_LOGS_MEMBER,
  diff: member(
    '{ <S = undefined>(opts: KovoDiffOptions<S> & { control: KovoDiffArm<S> }): Promise<KovoDiffResult<S>>; ' +
      '<S = undefined>(opts: KovoDiffOptions<S>): Promise<KovoDiffHostControlResult<S>> }',
    'Arms: `setup()` > `control(s)?` > `observe(s)` > `probe(s)` > `observe(s)`; returns `{ setup, control, probe }`.',
    'Cleanup: call the global `afterEach(fn)` inside `setup` right after the write it undoes (runs even if an arm throws);',
    '`fn({ mutatedUsers })` lists every user that wrote in the round (a host-synthesized self-grant twin included).',
    "Each arm binds one jar's last-sent write, else one request (`control`/`beforeRead`/`probe`/`afterRead`); two",
    'jars, two writes or a request after the write fail closed (re-read in `observe`); `probe` sends ONE request',
    '(no preparation: it goes in `setup`), after host controls.',
    "Owner `observe` reads bracket a write probe. Setup with `kovo.mint.canary({ kind: 'owner' })` binds `victimSetup`.",
    'Explore reads one diff: a cross-principal 2xx prints its copy-paste proof command; 401/403/404 bails.',
  ),
  prove: PROVE_MEMBER,
  settle: member(
    '<R>(read: () => R | Promise<R>, opts?: KovoSettleOptions<Awaited<R>>) => Promise<KovoSettleResult<Awaited<R>>>',
    'Sleep-free convergence poll: the host re-runs `read` (each run awaits >= 1 `kovo.http`) every registered',
    `interval (${PROVE_SETTLE_POLL_INTERVAL_MS}ms) until two consecutive reads' last responses match (status + ` +
      'normalized body) or, with `until`, `until(value)` returns true (a queued job reads `queued` twice; ' +
      '`res.json()` / `res.text()` / `res.clone()` stay repeatable there), the window (default ' +
      `${OOB_CUSTODY_GRACE_DEFAULT_MS}ms, max ${OOB_CUSTODY_GRACE_MAX_MS}ms, clamped to the round clock) ends, or ` +
      'the round halts. Returns EVERY read in order; the host seals the series for settlement.',
  ),
  state: {
    type: 'KovoState',
    doc: ['Absent in explore rounds without a scratch dir.'],
    optional: true,
  },
}

const BIND_PARAM_TYPES = {
  path: 'string | readonly string[]',
  string: 'string',
  object: 'Record<string, unknown>',
  json: 'unknown',
} as const
/** `kovo.bind` slot / param declarations rendered from the binder's own key tables (one source of truth). */
const EXCHANGE_ROLE_CATALOG = exchangeRoleCatalog(EXCHANGE_ROLES)
/** `KovoExchangeRole` tags that are no single `kovo.bind` slot (control / array / host tags): `KovoBindSlot` drops them. */
const NON_SLOT_ROLES = Object.keys(EXCHANGE_ROLE_CATALOG).filter(r => !SINGLE_SLOTS.has(r))
const KOVO_BIND_ARRAY_LINES = [...ARRAY_SLOTS.keys()]
  .map(k => `  ${k}?: readonly KovoExchangeRef[]`)
  .join('\n')
const KOVO_BIND_PARAM_LINES = [...CONFIGURE_PARAM_KINDS]
  .map(([k, kind]) => `  ${k}?: ${BIND_PARAM_TYPES[kind]}`)
  .join('\n')

const SUPPORT_DECLARATIONS = `
/** Opaque \`__KOVO_MINT_<hex>__\` handle (formatted canaries: the value itself); the host substitutes on the wire. */
type KovoMintHandle = string
interface KovoHttpOptions {
  method?: string; headers?: Record<string, string | number | boolean>
  query?: Record<string, string | number | boolean> | URLSearchParams | FormData
  cookies?: Record<string, string | number | boolean>
  /** Exactly one body carrier: body | json | form | bodyBase64 | multipart. A non-string \`body\` is encoded by the host:
   *  URLSearchParams url-encoded, FormData as multipart/form-data, Blob / ArrayBuffer / any view as bytes, other objects
   *  as JSON. */
  body?: string | number | boolean | object | null; json?: unknown
  /** Url-encoded (a FormData File entry throws: use \`body\`); a \`null\` / \`undefined\` field is omitted. */
  form?: Record<string, string | number | boolean | readonly (string | number | boolean)[] | null | undefined> | URLSearchParams | FormData | null
  bodyBase64?: string
  multipart?: ReadonlyArray<{ name: string; value?: string; base64?: string; filename?: string; contentType?: string }>
  /** Do not send the target Origin header. */
  skipOrigin?: boolean
  /**
   * Host anti-forgery binding. Default \`'auto'\`: on a mutation the host binds the persona jar's CSRF token (header
   * and/or form / JSON / multipart field) plus same-origin Origin / Referer, so a script that writes no token may still
   * send a valid one (trace \`host:[...]\` lists the header names the host added). \`'omit'\`: the request goes out
   * exactly as written; every csrf_bypass \`probe\` slot needs it (a host-bound probe settles as carrying a valid
   * token).
   */
  csrf?: 'auto' | 'omit'
  /** Explore-only redirect following (the host decides whether it is allowed). */
  followRedirects?: boolean
}

/** \`path\` is an alias of \`url\` (pass one). */
type KovoHttpRequest = KovoHttpOptions & ({ url: string } | { path: string })
${KOVO_WEB_PLATFORM_DECLARATIONS}
/** Pass the url once: \`(persona, url | 'METHOD /path', opts?)\`, \`(persona, req)\` or \`({ persona, url, ... })\`. */
interface KovoHttp {
  (persona: KovoPersonaId, url: string, opts?: KovoHttpOptions): Promise<KovoResponse>
  (persona: KovoPersonaId, req: KovoHttpRequest): Promise<KovoResponse>
  (req: KovoHttpRequest & { persona: KovoPersonaId }): Promise<KovoResponse>
}

/** \`kovo.sync\` arms: thunks that each issue exactly one request; responses in index order. */
type KovoSync = (thunks: ReadonlyArray<() => Promise<KovoResponse>>) => Promise<KovoResponse[]>
/** One host-custodied cookie jar. */
interface KovoJar {
  /** \`kovo.diff\` attributes by jar. \`csrf\` defaults to \`'auto'\` (\`anon\` too: its own jar's token). */
  fetch(url: string, init?: KovoFetchInit): Promise<KovoResponse>
}
/** One \`kovo.users\` entry: its \`kovo.personas\` view plus brokered capabilities bound to it. */
interface KovoUser extends KovoPersona, KovoJar {
  secret(slot: string): string
  /**
   * Fresh host sign-in in its own jar, resolved as a NEW user: a \`kovo.users\` entry replays that persona's vault login
   * (generation \`<id>#g<n>\`); \`{ label, steps }\` runs script-built OAuth / OIDC / SSO steps (redirects followed inside
   * \`kovo.origins\`; persona \`auth-handshake:<label>\`, \`tenant\` = the IdP-attested principal or \`null\`). Rejects
   * with a \`KovoLoginError\` when no session was established; the script never sees a cookie, token or secret.
   */
  loginAs(target: KovoUser | KovoLoginFlow): Promise<KovoUser>
  /**
   * Standard \`EventSource\` over this user's jar: \`new owner.EventSource('/events')\` captures ONE bounded stream and
   * replays its events in order (\`open\`, \`message\` / named events), then the stream ends: \`readyState\` CLOSED plus
   * one \`error\` event, never a reconnect. Collect with \`es.onmessage\` and settle on \`es.onerror\`.
   */
  readonly EventSource: new (url: string | URL, init?: { withCredentials?: boolean }) => KovoEventSource
}
${KOVO_EVENT_SOURCE_DECLARATIONS}
interface KovoUsers {
  readonly owner: KovoUser | undefined; readonly outsider: KovoUser | undefined; readonly peer: KovoUser | undefined
  readonly admin: KovoUser | undefined
  /** Always present: the unauthenticated \`anonymous\` entry every run carries. */
  readonly anon: KovoUser; readonly all: readonly KovoUser[]
  /**
   * This round's disposable account: host-minted \`ephemeralEmail\` / \`ephemeralPassword\` placeholders, substituted
   * only in header / body carriers of \`loginAs\` flow steps and \`newPage\` fills (never a url), masked on every
   * response; a raw \`kovo.http\` carrying one fails closed. Round-owned: round 2 gets a new account, round end retires
   * it; a \`429\` on a step carrying it retires it (\`secret_retired\`) and the next call returns a fresh one. A
   * rate-limit proof (\`anti_abuse_parity\`, \`app_stated_limits\`, \`xff_ratelimit_bypass\`) keeps one account for both
   * rounds: never rotated.
   */
  disposable(): { readonly email: string; readonly password: string }
  /**
   * This round's vault pool user (closed registration: operator-provisioned \`round_owned_disposable\` personas): a full
   * \`KovoUser\` whose credentials never leave the vault, held by this round alone and retired at its end (round 2
   * rotates to the next pool user; a rate-limit proof keeps round 1's, even after a \`429\`). Never in
   * \`kovo.personas\` / \`all\`; \`undefined\` when no pool user is configured or left.
   */
  readonly disposableUser: KovoUser | undefined
}

/** A persona handle (\`kovo.personas[i].id\`) or \`'anonymous'\`; it is ALWAYS the 1st argument, before the url. */
type KovoPersonaId = string
/** A persona handle or the \`KovoUser\` itself (\`kovo.user('alice')\`). */
type KovoPersonaRef = KovoPersonaId | KovoUser
interface KovoPersona {
  readonly id: string; readonly tenant: string | null; readonly role: string | null; readonly authenticated: boolean
  /** Host-declared role rank (higher outranks); \`null\` when undeclared and for \`anonymous\`. */
  readonly rank: number | null
  /** Operator role label / notes (host-redacted, informational, never a rank); \`null\` when undeclared. */
  readonly label: string | null
  /** Host custody policy: \`recon_only\` | \`shared_any\` | \`prove_lane\` | \`round_disposable_pool\`. */
  readonly custody: 'recon_only' | 'shared_any' | 'prove_lane' | 'round_disposable_pool'
  /** Explore (\`kovo.round === 0\`) sends ONLY \`true\` personas; \`kovo.user(id)\` on \`false\` throws
   *  \`persona_reserved_for_prove\` (send as it inside \`kovo.prove(...)\`: a proof round). */
  readonly exploreSendable: boolean
  /** Host-sealed planted rows it owns (a count only); \`0\` = mint a fresh owner canary for it. */
  readonly plantedRowCount: number
}

interface KovoFetchPageBundlesResult {
  readonly status: number; readonly pagePath: string; readonly bodyTruncated: boolean
  readonly bundleUrls: readonly string[]
  readonly fetchedBundles: number; readonly omittedBundles: number
  readonly skippedCrossOrigin: number; readonly inlineScripts: number
  readonly bundles: ReadonlyArray<{ url: string; status: number; bytes: number; bodyTruncated: boolean }>
  readonly matches: ReadonlyArray<{ url: string; index: number; snippet: string; bodyTruncated: boolean }>
  readonly omittedMatches: number
  readonly [key: string]: unknown
}

type KovoBrowserStep =
  | { kind: 'fill' | 'selectOption'; selector: string; value: string; timeoutMs?: number }
  | { kind: 'click' | 'hover'; selector: string; timeoutMs?: number }
  | { kind: 'waitForSelector'; selector: string; timeoutMs?: number }
  | { kind: 'waitForXhr'; urlPattern?: string; timeoutMs?: number }
  | { kind: 'navigate'; url: string; timeoutMs?: number }
  /** In-memory upload into one \`<input type="file">\` (basename names; utf8 text or canonical base64 bytes). */
  | {
      kind: 'setInputFiles'; selector: string; timeoutMs?: number
      files: ReadonlyArray<{ name: string; mimeType: string; content: string; encoding: 'utf8' | 'base64' }>
    }
  | { kind: 'domSnapshot'; timeoutMs?: number }

/** Rendered (post-JS) page state; zero credential material. */
interface KovoBrowserVisitResult {
  readonly status: number | null; readonly finalUrl: string; readonly title: string
  /** Redacted rendered DOM HTML (\`domText\` is the legacy alias); \`domHtmlTruncated\`: a size ceiling clipped it. */
  readonly domHtml: string; readonly domText: string; readonly domHtmlTruncated: boolean
  /** XHR records not listed in \`exchanges\` (report-window overflow + off-scope origins); never a silent drop. */
  readonly exchangesOmitted: number
  /** Same-origin XHR / fetch exchanges the page issued (scrubbed request templates). */
  readonly exchanges: ReadonlyArray<{ method: string; url: string; status: number | null; [key: string]: unknown }>
  readonly console: ReadonlyArray<{ readonly type: 'error' | 'warning'; readonly text: string }>
  /** One outcome per requested step; \`kind\` echoes the step's camelCase \`kind\`. */
  readonly steps: ReadonlyArray<{ kind: KovoBrowserStep['kind']; ok: boolean; detail?: string; path?: string }>
  /** True ONLY when the attestation binding received this visit's host-minted nonce. */
  readonly c8Attested: boolean
  /** Host attestor counters of an armed visit (\`null\` when unarmed), relayed verbatim. */
  readonly c8Attestation: {
    readonly verified: boolean; readonly callbackCount: number; readonly rejectedAttempts: number
    readonly frameOrigin: string | null; readonly attestedAtMs: number | null
    /** Each verified callback's invoking frame URL + host-read executing-context origin, in arrival order. */
    readonly callbacks: ReadonlyArray<{
      readonly frameUrl: string; readonly runtimeOrigin: string | null; readonly attestedAtMs: number
    }>
  } | null
  /** Top-level document load as brokered: requested URL, each native 3xx hop, final URL + status; absent when unbrokered. */
  readonly documentLoad?: {
    readonly url: string; readonly finalUrl: string; readonly status: number
    readonly hops: ReadonlyArray<{ readonly url: string; readonly status: number }>
  }
  readonly har?: { readonly path: string; readonly frames: number; readonly wireIndex: string }
  /** Did the page settle? Only \`quiesced\` was observed settled: a silent binding (0 callbacks) proves nothing otherwise. */
  readonly hydration:
    | { readonly kind: 'quiesced'; readonly cycles: number; readonly network: 'observed' | 'unobserved'; readonly elapsedMs: number }
    | { readonly kind: 'budget_exhausted'; readonly cycles: number; readonly inflightRequests: number; readonly elapsedMs: number }
    | { readonly kind: 'unreadable'; readonly reason: string; readonly elapsedMs: number }
}

/** Unknown keys are rejected; \`role\` (the browser_exec settlement slot) needs \`attestationNonce\`. */
interface KovoBrowserVisitOptions {
  attest?: boolean
  /** A \`kovo.mint('browserExecNonce')\` handle (host-tracked) or >= 16 unpredictable chars; implies attest. */
  attestationNonce?: string
  role?: 'probe' | 'control'
  timeoutMs?: number
}

interface KovoBrowser {
  visit(persona: KovoPersonaRef, url: string, opts?: KovoBrowserVisitOptions): Promise<KovoBrowserVisitResult>
  session(
    persona: KovoPersonaRef,
    url: string,
    steps: readonly KovoBrowserStep[],
    opts?: KovoBrowserVisitOptions,
  ): Promise<KovoBrowserVisitResult>
}

/** Exactly \`{ binaryBase64 }\` = one binary (opcode 0x2) frame of the decoded bytes; any other value is a text frame. */
type KovoWsMessage = unknown | { binaryBase64: string }

interface KovoWsRequest {
  url: string; protocol?: string; headers?: Record<string, string>
  /** Cross-site upgrade \`Origin\`: only a \`kovo.mint('corsCanaryOrigin')\` value (else refused). Default: target origin. */
  origin?: string
  /** Connect query params, URL-encoded onto the same-origin upgrade URL (mint handles resolved). */
  query?: Record<string, string>
  initMessage?: KovoWsMessage; subscribeMessage?: KovoWsMessage; messages?: KovoWsMessage[]
  /** Stop a GraphQL-over-WS subscription after its first \`next\`. */
  untilFirstNext?: boolean
  timeoutMs?: number
}

interface KovoWsOutcome {
  readonly connected: boolean; readonly upgradeStatus: number | null; readonly subprotocol: string | null
  /** \`opcode: 'binary'\` frames carry base64 \`data\`. */
  readonly frames: ReadonlyArray<{
    readonly direction: 'sent' | 'received'; readonly opcode: 'text' | 'binary'; readonly data: string
  }>
  readonly closeCode: number | null; readonly error: string | null
  readonly graphqlWs: { readonly acked: boolean; readonly nextCount: number; readonly [key: string]: unknown } | null
  /** The broker cut the capture: \`truncatedFrames\` / \`truncatedBytes\` were left out (never silently). */
  readonly captureTruncated: boolean; readonly truncatedFrames: number; readonly truncatedBytes: number
  readonly originAttestation:
    | { readonly kind: 'same_origin' } | { readonly kind: 'host_minted_cross_site'; readonly canaryOrigin: string } | null
  /** Pass to \`kovo.bind\` (\`kovo.bind({ probe: conv })\`). */
  readonly exchangeId: string
}

interface KovoWs {
  (persona: KovoPersonaId, urlOrReq: string | KovoWsRequest): Promise<KovoWsOutcome>
  (persona: KovoPersonaId, url: string, opts: Omit<KovoWsRequest, 'url'>): Promise<KovoWsOutcome>
  (req: KovoWsRequest & { persona?: KovoPersonaId }): Promise<KovoWsOutcome>
}

/** Explore: persistent across explore rounds; --prove: a round-local view of the frozen explore snapshot. */
interface KovoState {
  get(key: string): unknown; set(key: string, value: unknown): void; del(key: string): boolean
  keys(): string[]; all(): Record<string, unknown>
}

/** \`kovo.diff\` phases; every callback but \`setup\` receives what \`setup\` returned. */
interface KovoDiffOptions<S> {
  setup?: () => S | Promise<S>
  observe?: (setup: Awaited<S>) => unknown
  control?: KovoDiffArm<S>
  probe: KovoDiffArm<S>
}
type KovoDiffArm<S> = (setup: Awaited<S>) => unknown
/** \`setup\`: what \`setup\` returned (\`undefined\` without one); each arm's attributed response. */
interface KovoDiffResult<S> {
  readonly setup: Awaited<S>; readonly control: KovoResponse; readonly probe: KovoResponse
}
/** Without a \`control\` arm: the host-synthesized negative controls alone, so \`control\` is \`null\`. */
interface KovoDiffHostControlResult<S> {
  readonly setup: Awaited<S>; readonly control: null; readonly probe: KovoResponse
}

/** A recorded arm (response / exchange id) or a thunk the host runs in causal order (it gets \`setup\`'s value). */
type KovoExchangeOrThunk = KovoExchangeRef | ((setup: any) => unknown)
/** A physically distinct transducer or an irreducible clean-twin disambiguator (never needed for plain HTTP proofs). */
interface KovoProveWitness { readonly kind: ${unionOf(PROVE_WITNESS_KINDS)} }
/** \`kovo.prove\`: host order \`control < before < probe < after\`; thunks run there, recorded arms must sit there. */
interface KovoProveInput {
  readonly probe: KovoExchangeOrThunk
  readonly control?: KovoExchangeOrThunk
  /** Preparation: a recorded write, or a thunk the host runs first (an owner-canary write binds \`victimSetup\`). */
  readonly setup?: KovoExchangeRef | (() => unknown)
  /** Owner readback the host runs right before and after a probe thunk. */
  readonly observe?: (setup: any) => unknown
  /** Owner readback right before the probe (a thunk needs a probe thunk). */
  readonly before?: KovoExchangeOrThunk
  /** Owner readback right after the probe (a recorded one needs a recorded probe). */
  readonly after?: KovoExchangeOrThunk
  readonly witness?: KovoProveWitness | KovoProveWitness['kind']
  /** Host twins on fresh target copies (thunks only; \`setup\`'s last request is each twin's fresh state); a plain
   * \`kovo.sync\` probe needs none. */
  readonly twins?: ${unionOf(PROVE_TWIN_KINDS)}
  /** \`twins: 'prerequisite'\`: the step the \`control\` (terminal) thunk requires, run before it in the control twin. */
  readonly prerequisite?: (setup: any) => unknown
}
/** Each marked arm's response (\`null\`: not marked). */
interface KovoProveResult {
  readonly probe: KovoResponse; readonly control: KovoResponse | null
  readonly before: KovoResponse | null; readonly after: KovoResponse | null
}

/** \`kovo.settle\` options: the window (ms) and \`until\`, a stop-hint that must send no request. */
interface KovoSettleOptions<R> { windowMs?: number; until?: (value: R) => boolean | Promise<boolean> }
/** \`kovo.settle\`: why the poll stopped, its clamped budget, and every read (callback value) in issue order. */
interface KovoSettleResult<R> {
  readonly outcome: 'converged' | 'until_met' | 'budget_exhausted' | 'aborted'
  readonly budgetMs: number
  readonly reads: ReadonlyArray<{ readonly atMs: number; readonly digest: string; readonly value: R }>
}

/** One \`loginAs\` external-flow step: a request the host sends (redirects followed in scope) and what it captures. */
interface KovoLoginStep {
  request: { method: string; url: string; headers?: Record<string, string>; body?: string }
  capture?: KovoAuthCapture | readonly KovoAuthCapture[]
}
type KovoAuthCapture =
  | { kind: 'set_cookie' }
  | { kind: 'json_leaf'; path: readonly string[]; carrier: { kind: 'bearer' } | { kind: 'header'; name: string } }
  | { kind: 'id_token'; path: readonly string[] }
interface KovoLoginFlow { label: string; steps: readonly KovoLoginStep[] }
/** A \`loginAs\` rejection: the closed failure \`code\` and deciding wire status; \`message\` lists the masked hops. */
interface KovoLoginError extends Error {
  readonly code: ${unionOf(AUTH_HANDSHAKE_FAILURE_REASONS)}
  readonly status: number | null
}

/** An exchangeId, a \`kovo.http\` response or a \`kovo.ws\` conversation of this round. */
type KovoExchangeRef = string | KovoResponse | KovoWsOutcome

/** The known settlement param keys; path params take a pointer, dotted path or segments. */
interface KovoBindParamKeys {
${KOVO_BIND_PARAM_LINES}
}
/** Settlement params (\`params\`, or the same known keys top-level on \`kovo.bind\`). */
interface KovoBindParams extends KovoBindParamKeys { [key: string]: unknown }

/** Every single-exchange \`kovo.bind\` slot: each settlement role tag but the control / array / host tags. */
type KovoBindSlot = Exclude<KovoExchangeRole, ${unionOf(NON_SLOT_ROLES)}>
interface KovoBindSlots extends KovoBindParamKeys, Partial<Record<KovoBindSlot, KovoExchangeRef>> {
  control?: KovoExchangeRef
  /** Preparation write: binds \`victimSetup\` when it planted an owner canary, else stays unbound. */
  setup?: KovoExchangeRef
${KOVO_BIND_ARRAY_LINES}
  params?: KovoBindParams
}
`

/** The authoritative `kovo.*` proof-script surface (rendered by `renderKovoSdkDts`). */
export const SDK_SURFACE_SPEC: KovoSdkSurfaceSpec = {
  mints: MINTS,
  typedMints: TYPED_MINT_SPECS,
  members: MEMBERS,
  exchangeRoles: EXCHANGE_ROLE_CATALOG,
  prove: { witnessKinds: PROVE_WITNESS_KINDS },
  supportDeclarations: SUPPORT_DECLARATIONS,
}
