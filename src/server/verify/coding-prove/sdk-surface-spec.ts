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
import { MINT_DOMAIN } from '../../kernel/support/formatted-canary-custody.ts'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  OOB_CUSTODY_GRACE_MAX_MS,
  PROVE_SETTLE_POLL_INTERVAL_MS,
} from '../../run-safety-budgets.ts'
import { ALLOWED_BOOLEAN_STYLES } from './prove-dialects-catalog.ts'
import { SINGLE_SLOTS } from './prove-explicit-bindings.ts'
import type { ProveOobCarrier } from './prove-host-ports.ts'
import { MINT_CONTRACT } from './prove-mint-contract.ts'
import { PROVE_WITNESS_KINDS } from './prove-sealed-round-facts.ts'
import { canarySecretBytesOf, type ProveCanaryFormat } from './prove-mint-formats.ts'
import type { ProveMintKind } from './prove-round-state.ts'
import type { BooleanOperandFormat } from './prove-boolean-operands-opts.ts'
import { KOVO_WS_USAGE } from './prove-ws-external.ts'
import { exchangeRoleCatalog } from './sdk-exchange-roles.ts'
import { CROSS_SITE_MEMBER } from './sdk-cross-site-spec.ts'
import { TARGET_LOGS_MEMBER } from './sdk-logs-spec.ts'
import { COLD_RESTART_MEMBER, FORK_MEMBER } from './sdk-fork-spec.ts'
import { PHASE_BLOCK_MEMBERS } from './sdk-prove-spec.ts'
import { renderSupportDeclarations } from './sdk-support-declarations.ts'
import {
  unionOf,
  type KovoSdkSurfaceSpec,
  type SdkMemberSpec,
  type SdkMintSpec,
} from './sdk-surface-types.ts'

// Exhaustive `Record`s over the host's own format types: a new format fails tsc until it is rendered here.
// `mutationCanary` refuses `uuid` (below its 128-bit bar), so that kind never declares it.
const MUTATION_CANARY_FORMATS: Record<Exclude<ProveCanaryFormat, 'url' | 'uuid'> | 'default', 1> = {
  default: 1,
  slug: 1,
  email: 1,
  httpsUrl: 1,
}
const VICTIM_CANARY_FORMATS: Record<Exclude<ProveCanaryFormat, 'url'> | 'default', 1> = {
  ...MUTATION_CANARY_FORMATS,
  uuid: 1,
}
const BOOLEAN_OPERAND_FORMATS: Record<BooleanOperandFormat, 1> = { numeric: 1, alphanumeric: 1 }
const canaryOptsOf = (formats: object): string => `{ format?: ${unionOf(Object.keys(formats))} }`
/** Hex digits of the host secret behind `format`, off the runtime's own draw size (one width, or one per kind). */
const hexWidthOf = (format: ProveCanaryFormat): string => {
  const [victim, mutation] = (['victimCanary', 'mutationCanary'] as const).map(
    kind => canarySecretBytesOf(kind, format) * 2,
  )
  return victim === mutation ? `${victim}` : `${victim} (mutationCanary: ${mutation})`
}
const CANARY_FORMAT_DOC =
  `\`format\` lays the host secret out for strict fields: slug = ${hexWidthOf('slug')} hex, email = ` +
  `\`<${hexWidthOf('email')} hex>@${MINT_DOMAIN}\`, uuid = RFC 9562 v4, httpsUrl = ` +
  `\`https://<${hexWidthOf('httpsUrl')} hex>.${MINT_DOMAIN}/cb\` (formatted values are sent verbatim). A formatted ` +
  "victimCanary seeds the owner's object in every mode (read / write / delete), exactly like the default token. " +
  "A uuid mutationCanary is refused at mint (a v4 UUID's fixed version / variant nibbles leave it below the 128-bit " +
  "mutation bar) and only slug is credited as a typed state delta: use `format: 'slug'` for mutations."
const NO_OPTS = 'Record<string, never>'
/** `kovo.mint('oobCanary')` carriers keyed by the host's `ProveOobCarrier`: a new carrier fails tsc until documented. */
const OOB_CARRIER_DOCS: Record<ProveOobCarrier, string> = {
  live: 'broker callback URL (default)',
  json: 'the live callback served as JSON',
  inert: 'non-routable twin that never calls back (the control)',
  imds: 'internal metadata sentinel URL (blind internal boundary)',
  internal: 'any-method internal sentinel URL (confirms only with its body read back, never blind)',
  https: 'live over TLS',
  internal_https: 'internal over TLS',
  internal_tcp: 'private raw-TCP sentinel port',
  redirect: 'live URL the broker answers with a 3xx into a private sentinel',
}
const OOB_CARRIERS = unionOf(Object.keys(OOB_CARRIER_DOCS))
const PASSWORD_CANARY_UNARMED = unionOf(MINT_CONTRACT.passwordCanary.unarmedReasons)

const MINTS: Readonly<Record<ProveMintKind, SdkMintSpec>> = {
  victimCanary: {
    opts: canaryOptsOf(VICTIM_CANARY_FORMATS),
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      'Victim-owned canary planted by the victim persona; a probe response carrying it proves cross-tenant reach.\n' +
      CANARY_FORMAT_DOC,
  },
  mutationCanary: {
    opts: canaryOptsOf(MUTATION_CANARY_FORMATS),
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc: 'Attacker-written value; a later readback carrying it proves the mutation landed (`format`: as victimCanary).',
  },
  mathChallenge: {
    opts:
      "{ openDelim?: string; closeDelim?: string; template?: string; operator?: '*' | '+'; " +
      'mode?: KovoProveMode }',
    optsRequired: false,
    returns:
      '{ readonly id: string; readonly challengeId: string; readonly expr: KovoMintHandle; ' +
      'readonly benign: KovoMintHandle }',
    doc:
      'Arithmetic expression whose evaluated result appearing in the response proves server-side evaluation.\n' +
      '`template` (replaces the delimiters): the whole expression in the target syntax with exactly one `{a}` and ' +
      'one `{b}` slot; the host substitutes its own factors (default shape: `openDelim a*b closeDelim`).\n' +
      "`operator` (default `'*'`): the arithmetic the expression runs; pass `'+'` when the target syntax only adds.",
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
    opts: `{ carrier?: ${OOB_CARRIERS}; reply?: Response; secretPlaceholder?: string }`,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      `Out-of-band callback carrier: ${Object.entries(OOB_CARRIER_DOCS)
        .map(([c, d]) => `\`${c}\` = ${d}`)
        .join('; ')}. ` +
      'The internal / TLS / redirect carriers mint only when the broker has that base; any other carrier fails fast.\n' +
      'Pair a live mint (the probe) with an `inert` one (the control). `reply`: a 200 `new Response(body, ' +
      "{ headers: { 'content-type': type } })` the live URL serves instead (its body may embed oobCanary handles), " +
      'e.g. an external DTD. For a target that checks the shape of what it fetches, `secretPlaceholder` names the text in ' +
      "your reply to replace with that URL's own secret: `{ reply: Response.json({ title: 'SECRET' }), " +
      "secretPlaceholder: 'SECRET' }`.",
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
      'Two expressions rendered from `template` with host-drawn operands, plus a host-minted inert `control` literal; ' +
      'send `control`, `exprA`, `exprB` once each in the same field, with `kovo.mint("fsSnapshot")` after every send. ' +
      'The code writes its value into a NEW file under the fsSentinel `dir`: the three products of the 64-bit-safe ' +
      'slots joined, e.g. `echo $(( {a1} * {b1} ))$(( {a2} * {b2} ))$(( {a3} * {b3} )) > <dir>/k`, or the 96-bit ' +
      '`{a}*{b}` where the math is arbitrary-precision (python3, bc, node BigInt; never `$((...))`). Mountless ' +
      '(no fsSentinel, lab exec observer): the `{a1}`..`{b3}` slots only, their joined products run ' +
      'as a command path (keep the slash: a slash-less name is a PATH lookup that never execs), e.g. ' +
      '`./$(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3}))`. (A field that is the whole command takes no leading ' +
      'separator; prepend one, e.g. `; `, only when the field is appended to an existing command.)',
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
    doc:
      'Canary absolute URL an open redirect must send the client to (3xx, refresh, or post-submit script navigation).\n' +
      'Other spellings carry its host: `new URL(canary).host`, `//${new URL(canary).host}`.',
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
    opts: '{ persona: KovoUser | KovoPersonaId }',
    optsRequired: true,
    returns:
      "{ readonly kind: 'armed'; readonly persona: string; readonly value: KovoMintHandle } | " +
      `{ readonly kind: 'unarmed'; readonly persona: string; readonly reason: ${PASSWORD_CANARY_UNARMED} }`,
    doc:
      'Host-drawn >= 128-bit password for `persona`; send `value` wherever its account takes a password. Armed ONLY on a ' +
      'persona this round signed in itself via `external_flow`, or on a configured user while the round runs on a ' +
      'disposable fork; on the live target a configured user, and everywhere a `persona_login` generation (shared vault ' +
      'account), stays unarmed.',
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
    opts: '{ persona: KovoUser | KovoPersonaId; decoy?: boolean }',
    optsRequired: true,
    returns: 'KovoMintHandle',
    doc:
      "One-time code of `persona`'s enrolled TOTP factor, computed by the host when the request is sent; `decoy: true` = " +
      'a wrong code of the same format. Send the handle as the whole code field (header, JSON or form body, `page.fill`; ' +
      "never the URL) on the persona's own origins. Throws `no_host_factor_atom` when the host holds no factor for it. " +
      'A `session_elevation` round sends the decoy as `wrongFactor` and, after `afterRead`, the valid code on a new ' +
      '`kovo.jar()`: the two answers show that the field is a factor.',
  },
  webhookKey: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'string',
    doc:
      'Fresh random key for `webhook_forgery` against a receiver that verifies a delivery with a key the delivery itself ' +
      'carries: send it as the inline key and compute the signature with it (`crypto.subtle` HMAC). First send the ' +
      'delivery with an altered signature (the control), then correctly signed (the probe), changing nothing else: ' +
      '`await kovo.control(() => deliver(altered))`, then `await kovo.probe(() => deliver(signed), { observe: () => ' +
      'user.fetch(list) })`, so the list is read without the event id after the refused control and with it after the ' +
      'probe. Never register the key with the target.',
  },
  webauthnKeypair: {
    opts: NO_OPTS,
    optsRequired: false,
    returns:
      '{ readonly id: string; ' +
      'create(options: { challenge: string | Uint8Array; rp?: { id?: string }; user?: { id?: string | Uint8Array } }): ' +
      'KovoPasskeyRegistration; ' +
      'get(options: { challenge: string | Uint8Array; rpId?: string }): KovoPasskeyAssertion; ' +
      'tamperedGet(options: { challenge: string | Uint8Array; rpId?: string }): KovoPasskeyAssertion }',
    doc:
      'Fresh ES256 passkey. `create(options)` answers a registration ceremony and `get(options)` a sign-in, as ' +
      '`navigator.credentials` does: pass the options JSON the target served, send the returned credential JSON back. ' +
      'The host signs for the target origin and keeps the private key; a script only gets public data and signatures. ' +
      'E.g. `await alice.fetch(finishUrl, { method: "POST", json: passkey.create(await started.json()) })`. ' +
      '`tamperedGet(options)` is a host test extension, not a WebAuthn method: the same sign-in signed with a wrong ' +
      'key (well-formed, never valid), the negative control of `get`.',
  },
  browserExecNonce: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      'Host-tracked `browser_exec` sink nonce: the writer plants a payload executing the handle (`user.fetch`); a ' +
      'page a DIFFERENT persona opens with `newPage()` after the mint is auto-armed with it (popups included), and ' +
      'its clean `goto` of the rendering page is the probe; the host renders the pre-write clean twin itself. A ' +
      '`route` or a typed nonce voids the witness; a nonce in the URL proves only `xss_reflected` / `xss_dom`, beside a ' +
      'second page of the same user on the same route with a plain value.',
  },
}

/** Slot tags the host settlements read off the phase blocks (plus host-sent tags). */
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
  "Recipe: `const out = await kovo.ws(a, { url: '/graphql', protocol: 'graphql-transport-ws', initMessage: " +
    "{ type: 'connection_init' }, subscribeMessage: { id: '1', type: 'subscribe', payload: { query } }, " +
    'untilFirstNext: true })`',
  'then read `out.connected`, `out.graphqlWs?.nextCount` and `out.frames` (plain sockets: `messages: [...]`).',
  'Return the call from a `kovo.probe` / `kovo.control` thunk to mark the conversation as that arm.',
  'Connect params ride `query: { k: v }` (primitive values, appended to the same-origin upgrade URL); a `{ binaryBase64 }` message is ' +
    "one binary frame, and binary `out.frames` (`opcode: 'binary'`) carry base64 `data`.",
]

/**
 * Every `kovo.*` member a proof / explore round exposes (pinned to the runtime by the contract test), in the order both
 * `kovo.d.ts` files render: the proof blocks, the cross-site transports and the token jar first.
 */
const MEMBERS: Readonly<Record<string, SdkMemberSpec>> = {
  ...PHASE_BLOCK_MEMBERS,
  crossSite: CROSS_SITE_MEMBER,
  jar: member(
    '(opts?: KovoAuthJarOptions) => KovoAuthJar',
    'Open an isolated, host-custodied anonymous session for login or step-up transitions (refuses manual cookies, auth',
    "headers and `redirect: 'follow'`: every jar credential comes from the wire). Cookies are automatic. When the login",
    "returns a JSON token, name its leaf: `kovo.jar({ bearer: '/access_token' })` sends it as `Authorization: Bearer` on",
    'every later same-origin fetch of that jar. To act as a token another request minted (an API token user `a` created,',
    "an OAuth code exchange), pass that response: `kovo.jar({ bearer: '/token', from: mint })`.",
    "An `oob_custody` URL sent on it also needs the identical mint request sent once as `kovo.user('anonymous')` (only a 401 counts).",
    'A jar session replayed after its logout never confirms `temporal_revocation`: the host must have signed the session in',
    'itself, so send login, logout and replay as `kovo.user(id)`.',
  ),
  round: member('0 | 1 | 2', '0 = explore round, 1 / 2 = proof rounds.'),
  args: member(
    'Readonly<Record<string, unknown>>',
    '`--args` JSON (oracle params, e.g. statePath, tamperKind, effect, handler, mintedUrl).',
  ),
  origin: member('string', 'Target origin; relative urls resolve against it.'),
  origins: member('readonly string[]', 'Every origin the broker may reach.'),
  personas: member(
    'readonly KovoUser[]',
    'Run personas (`id` is what every `persona` argument takes), then the unauthenticated `anonymous` entry LAST',
    '(`authenticated: false`); pair RBAC roles by `rank` (declared role rank), never by array order.',
    '`label` carries operator notes (e.g. disposable account); the same list is `/kovo-shared/personas.json`.',
    'The same array as `kovo.users.all`: each entry is the full `KovoUser` (JSON shows its metadata only).',
  ),
  user: member(
    '(id: KovoPersonaId | KovoUserSlot) => KovoUser',
    "`kovo.users` entry by `kovo.personas` id (`'anonymous'` included) or slot name (`'owner'`, `'anon'`, ...); an unknown",
    'id or an unfilled slot throws.',
    'In explore (`kovo.round === 0`) an `exploreSendable: false` id throws `persona_reserved_for_prove`: wrap the send in',
    '`kovo.probe(...)` (kovo-run then runs the script as a proof round).',
    'Replaying a session after its logout (`temporal_revocation`) needs such a configured user, never a `kovo.jar()`:',
    '/kovo-sdk/examples/a07-revoked-session-replay.ts.',
  ),
  forgeSession: member(
    "(opts: { readonly secret: { readonly from: KovoExchangeRef; readonly envKey?: string; readonly jsonPath?: string; readonly line?: number }; readonly alg: 'HS256' | 'HS384' | 'HS512'; readonly claims: Readonly<Record<string, unknown>>; readonly carrier: { readonly kind: 'cookie'; readonly name: string } | { readonly kind: 'authorization_bearer' } }) => KovoAuthJar",
    'Open a host-custodied forged session signed inside the host from a secret recovered by a proven `file_boundary`',
    '`out_of_root_read` hop (`secret.from`, never a raw string secret). Never returns the signed token; automatically',
    'replays the safe readback to attest `emittedCapabilities`, runs all 3 required negative controls (anon, wrong-key',
    'JWS, actor session) before the forged probe, and injects the token on a fresh empty jar. Mark its `fetch` with `kovo.probe`.',
  ),
  sync: member(
    'KovoSync',
    'Explicit release barrier: each thunk issues exactly one request (`user.fetch`), captured unsent;',
    'all arms are released together on one host order tick under the round lease (`burst_not_quiesced` otherwise).',
    'Partial (`burst_partial_arms`), over-ceiling (`burst_over_ceiling`) or 5xx/429 (`burst_arm_unstable`) barriers fail',
    'closed; replaying a released write serially afterwards fails `burst_serial_twin_after_release` (twin BEFORE sync).',
  ),
  users: member(
    'KovoUsers',
    '`const { owner, outsider, peer, admin, anon, all } = kovo.users`: `kovo.personas` views + `fetch(url, init?)`',
    '(brokered as that persona) + `newPage()` (a Playwright page on its session,',
    'on the same copy of the target, closed at round end) + `secret(slot)`. Slots come from tenant +',
    'declared rank alone; `anon` is always present, any other slot the topology cannot fill is `undefined`',
    '(`kovo.users.admin ?? owner`). By id: `kovo.users.<personaId>`, or `kovo.user(id)` when a slot or built-in name',
    'takes that id. A fixed slot map, NOT an array (`kovo.users.find` and an unknown id throw): iterate / search',
    '`kovo.users.all.find(...)`.',
    'Pass users into helpers as parameters (`(user: KovoUser) => ...`) or loop',
    '`for (const user of [owner, outsider])`; a hoisted `function` reading an outer slot loses its narrowing.',
    "`kovo.users.disposable()`: this round's fresh host-minted account (`{ email, password }` placeholders, a new one",
    'every round) for sign-up / destructive checks; sign it up with `anon.loginAs({ label, steps })` (`user.fetch`',
    'refuses a placeholder). A rate-limit proof (`anti_abuse_parity`, `app_stated_limits`, `xff_ratelimit_bypass`) keeps',
    'ONE account for both rounds and never rotates it on a `429`. An account the round signed up is the subject of a',
    'revocation that ends the whole account (`password_reset`, `account_disable`).',
  ),
  fetchPageBundles: member(
    '(user: KovoUser | KovoPersonaId, pagePath: string, opts?: { match?: string | RegExp; maxBundles?: number; ' +
      'contextChars?: number }) => Promise<KovoFetchPageBundlesResult>',
    'Live page + same-origin script assets fetched via a brokered GET, searched for `match`.',
  ),
  mint: member(
    'KovoMint',
    "Host-minted premise material, one call per value: `kovo.mint(kind, opts?)`, e.g. `kovo.mint('victimCanary')`.",
    'Kinds are the `KovoMintCatalog` keys; an unknown kind or option key fails closed as `sandbox_api_misuse`.',
  ),
  ws: member('KovoWs', 'Host-brokered WebSocket conversation.', ...KOVO_WS_RECIPE),
  delivery: member(
    "(kind: 'smtp' | 'webhook', opts: { readonly to: KovoMintHandle }) => Promise<{ readonly kind: 'smtp' | 'webhook'; " +
      'readonly headers: Readonly<Record<string, string>>; readonly body: string; readonly json: any; ' +
      'readonly links: readonly string[] }>',
    "The one mail or webhook request this round caused to your own `kovo.mint('mutationCanary', { format: 'email' | 'slug' })`",
    "address (`slug`: send a URL ending in `'/sink/' + slug`), or to your `kovo.users.disposable().email`. `links`: a mail's",
    'URLs in order; `json`: the parsed body of a JSON delivery, else `null`; header names are lower-case. Waits for an app',
    `that sends it after answering (at most ${OOB_CUSTODY_GRACE_DEFAULT_MS}ms). Throws when none landed, when two landed for`,
    'one request, and for an address anyone else also sent.',
  ),
  fork: FORK_MEMBER,
  coldRestart: COLD_RESTART_MEMBER,
  targetLogs: TARGET_LOGS_MEMBER,
  settle: member(
    '<R>(read: () => R | Promise<R>, opts?: KovoSettleOptions<Awaited<R>>) => Promise<KovoSettleResult<Awaited<R>>>',
    'Sleep-free convergence poll: the host re-runs `read` (each run awaits >= 1 `user.fetch`) every registered',
    `interval (${PROVE_SETTLE_POLL_INTERVAL_MS}ms) until two consecutive reads' last responses match (status + ` +
      'normalized body) or, with `until`, `until(value)` is truthy (`undefined` is refused; a queued job reads `queued` twice; ' +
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

const EXCHANGE_ROLE_CATALOG = exchangeRoleCatalog(EXCHANGE_ROLES)
/** `KovoExchangeRole` tags that are no single settlement slot (control / array / host tags): `KovoBindSlot` drops them. */
const NON_SLOT_ROLES = Object.keys(EXCHANGE_ROLE_CATALOG).filter(r => !SINGLE_SLOTS.has(r))

/** The authoritative `kovo.*` proof-script surface (rendered by `renderKovoSdkDts`). */
export const SDK_SURFACE_SPEC: KovoSdkSurfaceSpec = {
  mints: MINTS,
  members: MEMBERS,
  exchangeRoles: EXCHANGE_ROLE_CATALOG,
  prove: { witnessKinds: PROVE_WITNESS_KINDS },
  supportDeclarations: renderSupportDeclarations(NON_SLOT_ROLES),
}
