/**
 * Host-custodied derived-credential session (`kovo.forgeSession`, `layer: verify`): signs a compact JWS inside the host
 * solely from a signing secret recovered by a proven out-of-root file read hop, never exposing the signed token or
 * accepting raw string secrets, manual cookies, or caller credential headers.
 *
 * Pre-send & record-time invariants:
 *   1. Secret provenance: `opts.secret` references a recorded safe read hop (`from`) on a route family proven by the
 *      untouched `file_boundary` (`out_of_root_read`) oracle against a host-planted `fsSentinel`. The extracted bytes
 *      must first appear in that producer response (never echoed from a client request, mint, or vault).
 *   2. Principal separation: `opts.claims` must say more than the producer hop's actor persona already is.
 *   3. Pre-send collision checks: per-pair vault credential check (never whole-header fingerprint), run-wide served JWS
 *      exclusion, and previously seen non-forged wire auth atom exclusion.
 *   4. Record-time capability stamp: the host replays the safe readback with `hostCookieCustody: capability_readback`
 *      so `emittedCapabilities` is stamped directly on the signed fact log at record time (`ScopeEdits` never adds one).
 *   5. Three mandatory negative controls before the terminal forged probe (each on its own fresh empty jar):
 *      (a) anonymous (no credential), (b) same claims with a well-formed wrong-key JWS (G6), and (c) actor's own session.
 *   6. Sole-credential atom verification (`isCredentialFreeForgedArm` + sole projected atom) on the forged probe and
 *      wrong-key control; only the terminal forged probe carries `cryptoAttestations` (`artifactDigest = sha256(jws)`).
 *   7. Optional-auth / guest-view routes reuse `cc0405-d3-p3`'s `baseline_canary_leaf_read` (`settleJwtOauthBypassCausal`)
 *      as the single served-but-withheld guest verifier (zero parallel guest-control verifier).
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { isHttpToken } from '../../core/http/field-syntax.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type { ForgedSessionCarrier } from '../../core/ports/kovo-scan-runtime-http.ts'
import { parseStrictJson } from '../../core/scope/policy-strict-json.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { evaluateFileBoundaryOracle } from '../../kernel/index.ts'
import { attestFileBoundarySentinel } from '../../kernel/oracles/file-boundary.ts'
import { jwsIn } from '../../kernel/support/jwt-wire-carrier.ts'
import { getJsonAtPath } from '../../protocol/json-path-helpers.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import {
  asksReadbackRoute,
  isOnReadbackPath,
  outOfRootReadbackOf,
  type AttestedOutOfRootReadback,
} from './out-of-root-readback.ts'
import { ANONYMOUS_PERSONA, toAuthenticatedPersona } from './persona-aliases.ts'
import type { SandboxAuthJar } from './prove-auth-jar-transition.ts'
import type { ForgeSessionAlg } from './prove-forge-session-ledger.ts'
import { roundExchangeIdOfResponse } from './prove-diff.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { dispatchPreparedExchange, prepareExchange } from './prove-host-dispatch.ts'
import { nonAuthzMintLedgerOf } from './prove-host-mints.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { oracleModeContractsOf, soleRoleArms } from './prove-oracle-routing.ts'
import {
  armJarCustodyOf,
  isCredentialFreeForgedArm,
  protocolWireCredentialsOf,
} from './prove-protocol-wire-credentials.ts'
import { urlArgumentOf } from './prove-realm-shim-bridge.ts'
import {
  NO_REALM_HANDLES,
  snapshotRealmInput,
  type RealmSnapshotKey,
  type RealmSnapshotPolicy,
} from './prove-realm-snapshot.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { normalizeUserFetchCall, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { sealRoundExchange } from './support/seal-round-exchange.ts'
import { captureScriptCall, type ScriptCallCapture } from './unsat-callsite-table.ts'

/**
 * Handle-only reference to a recorded out-of-root read hop from which the host extracts the signing secret.
 * Never accepts a raw string secret.
 */
interface ForgeSessionSecretRef {
  /** The recorded out-of-root read response (`KovoResponse`) or exchange id of this round. */
  readonly from: unknown
  /** Extract `KEY=value` (or `export KEY=value`) from a text/dotenv body. */
  readonly envKey?: string
  /** Extract a string scalar at a JSON Pointer (`/jwt/secret`) from a JSON body. */
  readonly jsonPath?: string
  /** Extract a 1-based trimmed line from a text body. */
  readonly line?: number
}

/** Input contract of `kovo.forgeSession` / `openHostForgedSession`. */
interface ForgeSessionOptions {
  readonly secret: ForgeSessionSecretRef
  readonly alg: ForgeSessionAlg
  readonly claims: Readonly<Record<string, unknown>>
  readonly carrier: ForgedSessionCarrier
}

/** Host wiring context supplied by `openRoundSandbox` (or an integration harness). */
interface ForgeSessionHostContext {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly scriptFile: string
  readonly frameAt: (site: ScriptCallCapture) => (recorded: RecordedProveExchange) => unknown
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  /** The out-of-root reads the proof's parent receipts confirmed ({@link resolveParentOutOfRootReadbacks}). */
  readonly parentReadbacks: readonly AttestedOutOfRootReadback[]
}

/** The out-of-root readbacks the named receipts of this run confirmed; any other id, or exchange they cite, gives none. */
export const resolveParentOutOfRootReadbacks = (
  core: Pick<ProveHostCore, 'outOfRootReadbacks'>,
  parentReceiptIds: readonly string[],
): readonly AttestedOutOfRootReadback[] =>
  parentReceiptIds.flatMap(id => core.outOfRootReadbacks.get(id) ?? [])

const FORGE_USAGE =
  "const forged = kovo.forgeSession({ secret: { from: leakRes, envKey: 'JWT_SECRET' }, alg: 'HS256', " +
  "claims: { sub: 'admin', role: 'admin' }, carrier: { kind: 'cookie', name: 'session' } }); await forged.fetch('/admin')"

// kovo-cap: physical:FORGED_SECRET_MAX_BYTES — bounded secret extraction ceiling (4 KiB key material).
const FORGED_SECRET_MAX_BYTES = 4096
// @syntactic-regex: wire-grammar POSIX text lines, and the NUL-ended entries of a `/proc/<pid>/environ`
const TEXT_RECORD_END = /\r?\n|\0/
// Registered claims that describe the token itself, never the principal it speaks for.
// @syntactic-regex: rfc RFC 7519 — registered claim names
const TOKEN_ENVELOPE_CLAIMS = new Set(['iss', 'aud', 'exp', 'nbf', 'iat', 'jti'])

const FORGE_OPTION_HANDLES: RealmSnapshotPolicy = Object.freeze({
  keepsHandle: (_v: object, path: readonly RealmSnapshotKey[]) =>
    path.length === 2 && path[0] === 'secret' && path[1] === 'from',
})

const forgeMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.forgeSession: ${problem}`, FORGE_USAGE)

const sha256Hex = (value: string): string =>
  createHash('sha256').update(value, 'utf8').digest('hex')

/** Sign a compact JWS (`HS256` / `HS384` / `HS512`) inside the host. */
function signHsJws(
  alg: ForgeSessionAlg,
  claims: Readonly<Record<string, unknown>>,
  key: string | Buffer,
): string {
  const header = Buffer.from(JSON.stringify({ alg, typ: 'JWT' }), 'utf8').toString('base64url')
  const payload = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url')
  const sig = createHmac(`sha${alg.slice(2)}`, key)
    .update(`${header}.${payload}`)
    .digest('base64url')
  return `${header}.${payload}.${sig}`
}

/** Parse and validate `opts` across the sandbox membrane (refuses raw string secrets and unknown keys). */
function parseForgeOptions(rawOpts: unknown): ForgeSessionOptions {
  const snapped = snapshotRealmInput(rawOpts, 'options', FORGE_OPTION_HANDLES, forgeMisuse)
  if (snapped === null || typeof snapped !== 'object' || Array.isArray(snapped))
    throw forgeMisuse('options must be an object { secret, alg, claims, carrier }')
  const obj = snapped as Record<string, unknown>
  const { secret: rawSecret, alg, claims, carrier: rawCarrier, ...extra } = obj
  for (const key of Object.keys(extra)) throw forgeMisuse(`unknown option "${key}"`)

  if (typeof rawSecret === 'string')
    throw forgeMisuse(
      'secret_raw_string_refused: secret must reference a proven out-of-root read hop ({ from, envKey? }), never a raw string',
    )
  if (rawSecret === null || typeof rawSecret !== 'object' || Array.isArray(rawSecret))
    throw forgeMisuse('secret must be an object { from, envKey? | jsonPath? | line? }')
  const { from, envKey, jsonPath, line, ...extraSecret } = rawSecret as Record<string, unknown>
  for (const key of Object.keys(extraSecret)) throw forgeMisuse(`unknown secret option "${key}"`)
  const selectorCount =
    Number(envKey !== undefined) + Number(jsonPath !== undefined) + Number(line !== undefined)
  if (selectorCount > 1)
    throw forgeMisuse('secret accepts at most one selector: envKey, jsonPath, or line')
  if (envKey !== undefined && typeof envKey !== 'string')
    throw forgeMisuse('secret.envKey must be a string')
  if (jsonPath !== undefined && typeof jsonPath !== 'string')
    throw forgeMisuse('secret.jsonPath must be a JSON Pointer string')
  if (line !== undefined && (typeof line !== 'number' || !Number.isInteger(line) || line < 1))
    throw forgeMisuse('secret.line must be a positive integer')

  if (alg !== 'HS256' && alg !== 'HS384' && alg !== 'HS512')
    throw forgeMisuse("alg must be one of 'HS256', 'HS384', 'HS512'")

  if (claims === null || typeof claims !== 'object' || Array.isArray(claims))
    throw forgeMisuse('claims must be a plain JSON object')
  if (Object.keys(claims as Record<string, unknown>).length === 0)
    throw forgeMisuse('claims must include at least one claim')

  if (rawCarrier === null || typeof rawCarrier !== 'object' || Array.isArray(rawCarrier))
    throw forgeMisuse(
      "carrier must be { kind: 'cookie', name } or { kind: 'authorization_bearer' }",
    )
  const carObj = rawCarrier as Record<string, unknown>
  let carrier: ForgedSessionCarrier
  if (carObj['kind'] === 'authorization_bearer') {
    if (Object.keys(carObj).some(k => k !== 'kind'))
      throw forgeMisuse('authorization_bearer carrier takes no extra keys')
    carrier = { kind: 'authorization_bearer' }
  } else if (carObj['kind'] === 'cookie') {
    if (Object.keys(carObj).some(k => k !== 'kind' && k !== 'name'))
      throw forgeMisuse('cookie carrier takes only { kind, name }')
    if (typeof carObj['name'] !== 'string' || !isHttpToken(carObj['name']))
      throw forgeMisuse('cookie carrier name must be a valid non-empty cookie token')
    carrier = { kind: 'cookie', name: carObj['name'] }
  } else {
    throw forgeMisuse("carrier.kind must be 'cookie' or 'authorization_bearer'")
  }

  return {
    secret: {
      from,
      ...(envKey !== undefined ? { envKey } : {}),
      ...(jsonPath !== undefined ? { jsonPath } : {}),
      ...(line !== undefined ? { line } : {}),
    },
    alg,
    claims: claims as Readonly<Record<string, unknown>>,
    carrier,
  }
}

/** Resolve the recorded safe read hop that `ref.from` names. */
function resolveProducerExchange(
  state: RoundState,
  ref: ForgeSessionSecretRef,
): RecordedProveExchange {
  const fromId =
    roundExchangeIdOfResponse(ref.from) ??
    (typeof ref.from === 'string' && ref.from.length > 0 ? ref.from : null)
  const producer = fromId === null ? undefined : state.exchanges.find(e => e.exchangeId === fromId)
  if (producer === undefined)
    throw forgeMisuse(
      'secret_producer_unrecorded: secret.from must name a recorded response of this round',
    )
  if (!isReplaySafeReadMethod(producer.method))
    throw forgeMisuse('secret_producer_not_read: secret.from must be a safe GET/HEAD read hop')
  if (producer.status !== 200 || carriesBrokerCutMark(producer.responseHeaders))
    throw forgeMisuse('secret_producer_not_whole_200: secret.from must be an uncut HTTP 200 read')
  return producer
}

/**
 * The readback that proves `producer`'s route serves files outside the web root: one a parent receipt confirmed, else one
 * the untouched `file_boundary` kernel oracle confirms in this round against a host-planted `fsSentinel`. A legitimate
 * tenant-owned signing-key endpoint fails closed here.
 */
function assertProvenOutOfRootRead(
  core: ProveHostCore,
  state: RoundState,
  producer: RecordedProveExchange,
  parentReadbacks: readonly AttestedOutOfRootReadback[],
): AttestedOutOfRootReadback {
  const inherited = parentReadbacks.find(r => asksReadbackRoute(r, producer))
  if (inherited !== undefined) return inherited
  const sentinels = nonAuthzMintLedgerOf(state).fsSentinels
  if (sentinels.length === 0)
    throw forgeMisuse(
      'producer_not_proven_out_of_root_read: mint fsSentinel and prove file_boundary out_of_root_read on the producer route first',
    )
  const seal = (x: RecordedProveExchange) => sealRoundExchange(core, state, x)

  for (const rec of [...sentinels].reverse()) {
    const sentinel = attestFileBoundarySentinel({
      kind: 'read_secret',
      value: rec.secret,
      runId: core.runId,
      origin: producer.origin,
      path: rec.path,
      webRoot: rec.webRoot,
      mintedSeq: rec.mintedSeq,
    })
    const testTriple = (
      baseline: RecordedProveExchange,
      benignControl: RecordedProveExchange,
      variant: RecordedProveExchange,
    ): AttestedOutOfRootReadback | null => {
      const readback = outOfRootReadbackOf(rec, variant)
      if (
        readback === null ||
        !asksReadbackRoute(readback, producer) ||
        producer.exchangeId === baseline.exchangeId ||
        producer.exchangeId === benignControl.exchangeId ||
        producer.pathAndQuery === baseline.pathAndQuery ||
        producer.pathAndQuery === benignControl.pathAndQuery
      )
        return null
      const verdict = evaluateFileBoundaryOracle({
        mode: 'out_of_root_read',
        sentinel,
        baseline: seal(baseline),
        benignControl: seal(benignControl),
        variant: seal(variant),
      })
      return verdict.confirmed === true ? readback : null
    }

    // 1. Role-tagged `file_boundary` arms (`baseline`, `benignControl`, `variant`).
    const tagged = soleRoleArms(
      state.exchanges,
      oracleModeContractsOf('file_boundary', 'out_of_root_read'),
      ['baseline', 'benignControl', 'variant'],
    )
    if (
      tagged.kind === 'sole' &&
      tagged.arms.baseline &&
      tagged.arms.benignControl &&
      tagged.arms.variant
    ) {
      const { baseline, benignControl, variant } = tagged.arms
      const proven = testTriple(baseline, benignControl, variant)
      if (proven !== null) return proven
    }

    // 2. Untagged `file_boundary` reads on the same route (when `kovo.probe` is reserved for the forged terminal).
    const others = state.exchanges.filter(x => x.exchangeId !== producer.exchangeId)
    for (const variant of others) {
      const readback = outOfRootReadbackOf(rec, variant)
      if (readback === null || !asksReadbackRoute(readback, producer)) continue
      const prior = others.filter(
        c =>
          c.seq < variant.seq &&
          !c.responseBody.includes(rec.secret) &&
          isOnReadbackPath(readback, c),
      )
      for (let i = 0; i < prior.length; i += 1)
        for (let j = i + 1; j < prior.length; j += 1) {
          const proven = testTriple(prior[i]!, prior[j]!, variant)
          if (proven !== null) return proven
        }
    }
  }
  throw forgeMisuse(
    'producer_not_proven_out_of_root_read: producer route is not a proven file_boundary out_of_root_read',
  )
}

/** Extract bounded signing-key bytes from `body` using `ref`'s selector (never accepts caller-supplied bytes). */
function extractSecretFromBody(body: string, ref: ForgeSessionSecretRef): string {
  let raw = ''
  if (ref.envKey !== undefined) {
    const lines = body.split(TEXT_RECORD_END)
    for (const line of lines) {
      const trimmed = line.trim()
      if (trimmed === '' || trimmed.startsWith('#')) continue
      const withoutExport = trimmed.startsWith('export ')
        ? trimmed.slice('export '.length).trim()
        : trimmed
      const eq = withoutExport.indexOf('=')
      if (eq <= 0) continue
      if (withoutExport.slice(0, eq).trim() !== ref.envKey) continue
      let val = withoutExport.slice(eq + 1).trim()
      // A quoted value ends at its closing quote, whatever comment follows it; a bare one ends at ` #`.
      const quote = val[0]
      const close = quote === '"' || quote === "'" ? val.indexOf(quote, 1) : -1
      const comment = val.indexOf(' #')
      if (close > 0) val = val.slice(1, close)
      else if (comment >= 0) val = val.slice(0, comment).trim()
      raw = val
      break
    }
    if (raw === '')
      throw forgeMisuse(`secret_selector_empty: envKey "${ref.envKey}" not found in producer body`)
  } else if (ref.jsonPath !== undefined) {
    const parsed = parseStrictJson(body)
    if (parsed === undefined)
      throw forgeMisuse('secret_selector_empty: producer body is not strict JSON for jsonPath')
    let segs: readonly string[]
    try {
      segs = parseProveJsonPath(ref.jsonPath)
    } catch (err) {
      throw forgeMisuse(
        `secret.jsonPath invalid: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
    const leaf = getJsonAtPath(parsed, segs)
    if (typeof leaf !== 'string' || leaf.length === 0)
      throw forgeMisuse(
        `secret_selector_empty: jsonPath "${ref.jsonPath}" did not resolve to a non-empty string`,
      )
    raw = leaf
  } else if (ref.line !== undefined) {
    const lines = body.split(TEXT_RECORD_END)
    raw = (lines[ref.line - 1] ?? '').trim()
    if (raw === '')
      throw forgeMisuse(`secret_selector_empty: line ${ref.line} is empty in producer body`)
  } else {
    raw = body.trim()
    if (raw === '') throw forgeMisuse('secret_selector_empty: producer body is empty')
  }
  if (Buffer.byteLength(raw, 'utf8') > FORGED_SECRET_MAX_BYTES)
    throw forgeMisuse(
      `secret_over_ceiling: extracted secret exceeds ${FORGED_SECRET_MAX_BYTES} bytes`,
    )
  if (!body.includes(raw))
    throw forgeMisuse('secret_not_in_producer_body: extracted bytes do not appear in producer body')
  return raw
}

/** Per-pair / raw values held in `core.credentialVault` across all configured personas. */
function collectHostVaultValues(core: ProveHostCore): readonly string[] {
  const vault = core.credentialVault
  if (vault.kind === 'unavailable') return []
  const out: string[] = []
  for (const persona of core.personaMap.keys()) {
    const held = [
      vault.vaultSecret(persona, 'secret'),
      vault.vaultSecret(persona, 'apiKey'),
      vault.vaultSecret(persona, 'password'),
    ]
    for (const val of held) {
      if (val === null || val === '') continue
      out.push(val)
      for (const jws of jwsIn(val)) out.push(jws)
      for (const part of val.split(';')) {
        const eq = part.indexOf('=')
        const v = (eq > 0 ? part.slice(eq + 1) : part).trim()
        if (v.length > 0) out.push(v)
      }
    }
  }
  return out
}

/**
 * Verify that `secretBytes` first appeared in the proven out-of-root read (never echoed from a client request, never a
 * host mint or sentinel secret, never from an unrelated earlier route, never a persona vault credential).
 */
function assertSecretFirstAppearedInProducer(
  core: ProveHostCore,
  state: RoundState,
  runLog: HostFactLog,
  producer: RecordedProveExchange,
  secretBytes: string,
  readback: AttestedOutOfRootReadback,
): void {
  for (const mint of state.mints.values())
    if (mint.plaintext === secretBytes || secretBytes.includes(mint.plaintext))
      throw forgeMisuse('secret_is_host_mint: extracted secret carries a host mint plaintext')
  for (const fs of nonAuthzMintLedgerOf(state).fsSentinels)
    if (secretBytes === fs.secret || secretBytes === fs.nonce)
      throw forgeMisuse('secret_is_fs_sentinel: use the leaked app signing key, not the fsSentinel')
  if (collectHostVaultValues(core).some(v => v === secretBytes || v.includes(secretBytes)))
    throw forgeMisuse('secret_matches_vault: extracted secret matches a persona vault credential')

  const encoded = encodeURIComponent(secretBytes)
  const producerFact = runLog.getExchange(producer.exchangeId)
  if (producerFact === undefined)
    throw forgeMisuse('secret_producer_unrecorded: producer exchange is not in the host fact log')
  for (const fact of runLog.orderedExchanges()) {
    if (fact.seq > producerFact.seq) break
    const reqTexts = [
      fact.pathAndQuery,
      fact.rawRequestBody ?? '',
      ...Object.values(fact.requestHeaders ?? {}),
    ]
    if (reqTexts.some(t => t.includes(secretBytes) || t.includes(encoded)))
      throw forgeMisuse(
        'secret_not_first_appeared_in_producer: secret bytes appeared in a client request before or on the producer',
      )
    if (
      fact.seq < producerFact.seq &&
      !asksReadbackRoute(readback, fact) &&
      (fact.rawResponseBody ?? '').includes(secretBytes)
    )
      throw forgeMisuse(
        'secret_not_first_appeared_in_producer: secret bytes appeared in an earlier response on another route',
      )
  }
}

/** Scalar leaves of one claim value, as text. `false` and `null` assert nothing. */
function claimLeavesOf(value: unknown): readonly string[] {
  if (Array.isArray(value)) return value.flatMap(claimLeavesOf)
  if (value !== null && typeof value === 'object')
    return Object.values(value).flatMap(claimLeavesOf)
  if (value === null || value === undefined || value === false) return []
  const text = String(value).trim().toLowerCase()
  return text === '' ? [] : [text]
}

/**
 * Refuse claims that say only what the actor already is: some claim beside the RFC 7519 token envelope must hold a value
 * other than the actor's own id, role or tenant. Claim names are the app's own, so none is read for a meaning; whether
 * the forged principal reaches more than the actor does is settled on the wire by the actor-session control.
 */
function assertDistinctForgedPrincipal(
  core: ProveHostCore,
  actorPersona: string,
  claims: Readonly<Record<string, unknown>>,
): void {
  const actor = personaInfoOf(core, actorPersona)
  const own = new Set([actor.id, actor.role, actor.tenant].flatMap(claimLeavesOf))
  const asserted = Object.entries(claims)
    .filter(([name]) => !TOKEN_ENVELOPE_CLAIMS.has(name))
    .flatMap(([, value]) => claimLeavesOf(value))
  if (!asserted.some(v => !own.has(v)))
    throw forgeMisuse(
      'self_identity_forgery: the claims name nobody but the actor persona; claim another principal or a higher role',
    )
}

/**
 * Pre-send collision checks: refuse any signed JWS that collides with a per-pair vault credential, a
 * run-wide target-served JWS, or a previously seen non-forged auth atom in the run fact log.
 */
function assertNoPreSendTokenCollision(
  core: ProveHostCore,
  runLog: HostFactLog,
  jws: string,
): void {
  if (collectHostVaultValues(core).some(v => v === jws || v.includes(jws)))
    throw forgeMisuse(
      'forged_token_matches_vault: signed token matches an existing persona vault credential',
    )
  const digest = sha256Hex(jws)
  const facts = runLog.orderedExchanges()
  const firstForgedSeq =
    facts.find(f => (f.cryptoAttestations ?? []).some(a => a.artifactDigest === digest))?.seq ??
    Infinity
  for (const fact of facts) {
    // Any response carrying this JWS before our own forged probe is a target-served token.
    if (fact.seq < firstForgedSeq) {
      const served = [
        ...Object.values(fact.responseHeaders).flatMap(jwsIn),
        ...jwsIn(fact.rawResponseBody ?? ''),
      ]
      if (served.some(t => sha256Hex(t) === digest))
        throw forgeMisuse(
          'forged_token_matches_served_jws: signed token matches a JWS already served in this run',
        )
    }
    // Any non-forged request carrying this JWS is a previously seen auth atom.
    const selfAttested = (fact.cryptoAttestations ?? []).some(a => a.artifactDigest === digest)
    if (!selfAttested) {
      const reqTokens = Object.values(fact.requestHeaders ?? {}).flatMap(jwsIn)
      if (reqTokens.some(t => sha256Hex(t) === digest))
        throw forgeMisuse(
          'forged_token_matches_seen_auth_atom: signed token matches a previously seen request credential atom',
        )
    }
  }
}

/** Reject manual cookies, credential headers, redirects, and non-read methods on `forged.fetch(url, init?)`. */
function assertHostCustodiedForgeInit(
  init: unknown,
  call: ReturnType<typeof normalizeUserFetchCall>,
): void {
  if (init !== undefined) {
    const snapped = snapshotRealmInput(init, 'init', NO_REALM_HANDLES, forgeMisuse)
    if (
      snapped !== null &&
      typeof snapped === 'object' &&
      !Array.isArray(snapped) &&
      Object.hasOwn(snapped, 'cookies')
    )
      throw forgeMisuse('fetch refuses manual cookies; forged session credentials are host-only')
  }
  if (!isReplaySafeReadMethod(call.req.method ?? 'GET'))
    throw forgeMisuse('fetch supports safe reads (GET/HEAD) only')
  if (call.redirect === 'follow')
    throw forgeMisuse("fetch refuses redirect: 'follow'; issue each hop explicitly")
  for (const name of Object.keys(call.req.headers ?? {})) {
    if (CREDENTIAL_HEADERS.has(name.trim().toLowerCase()))
      throw forgeMisuse(
        `fetch refuses credential header "${name}"; forged session credentials are host-injected`,
      )
  }
}

/**
 * Sole-credential-atom check: verifies on the recorded fact that no persona/jar credential co-rode beside the
 * single forged token (`isCredentialFreeForgedArm` + sole projected wire-auth atom matching `carrier`).
 */
function verifySoleForgedCredentialAtom(
  runLog: HostFactLog,
  ex: RecordedProveExchange,
  carrier: ForgedSessionCarrier,
): boolean {
  const fact = runLog.getExchange(ex.exchangeId)
  if (fact === undefined) return false
  const creds = protocolWireCredentialsOf(fact.requestHeaders, fact)
  // Fresh empty jar has zero prior exchanges on its own jar (`[]`); any foreign wire cookie fails `jar_may_attach`.
  const jar =
    fact.wireAuthCustody !== undefined
      ? armJarCustodyOf({ seq: ex.seq, requestHeaders: fact.requestHeaders, fact }, [])
      : ({ kind: 'no_jar_cookie' } as const)
  if (!isCredentialFreeForgedArm(fact.actor ?? null, creds, jar)) return false
  const wireAuth = fact.wireAuthCustody
  if (wireAuth !== undefined) {
    if (wireAuth.hostPersonaBinding.kind !== 'unbound') return false
    if (wireAuth.wireCredentialAtoms.length !== 1) return false
    const atom = wireAuth.wireCredentialAtoms[0]!
    if (carrier.kind === 'cookie') {
      if (atom.carrier !== 'cookie' || atom.name !== carrier.name) return false
    } else {
      if (atom.carrier !== 'header' || atom.name !== 'authorization') return false
    }
  }
  return true
}

/** Advance wall clock strictly past `targetMs` so `readback.done < deriveTs <= terminal.sent` holds in host order. */
async function waitUntilMs(targetMs: number): Promise<void> {
  const delta = targetMs - Date.now()
  if (delta > 0) await new Promise<void>(resolve => setTimeout(resolve, delta))
}

/**
 * Open a host-custodied forged session handle (`kovo.forgeSession`). Signs inside the host from a proven out-of-root
 * secret read, enforces all pre-send collision and principal checks, runs the safe capability readback + 3 negative
 * controls strictly before the terminal forged probe, and never returns the signed token to the caller.
 */
export function openHostForgedSession(ctx: ForgeSessionHostContext, opts: unknown): SandboxAuthJar {
  const { core, state, scriptFile, frameAt, gate, parentReadbacks } = ctx
  const parsed = parseForgeOptions(opts)
  const runLog = evidenceFactLog(core.evidence)
  if (runLog === undefined)
    throw forgeMisuse('fact_log_unbound: cannot forge a session without a bound host fact log')

  const producer = resolveProducerExchange(state, parsed.secret)
  const secretBytes = extractSecretFromBody(producer.responseBody, parsed.secret)
  const ledger = state.forgedSessions
  // Masked from here on, also when a check below refuses it.
  ledger.secrets.add(secretBytes)
  const readback = assertProvenOutOfRootRead(core, state, producer, parentReadbacks)
  assertSecretFirstAppearedInProducer(core, state, runLog, producer, secretBytes, readback)
  assertDistinctForgedPrincipal(core, producer.actorPersona, parsed.claims)

  const jws = signHsJws(parsed.alg, parsed.claims, secretBytes)
  assertNoPreSendTokenCollision(core, runLog, jws)

  ledger.opened += 1
  const forgeId = `forge-${ledger.opened}`
  let hopSeq = 0
  let tail: Promise<void> = Promise.resolve()

  const inOrder = <T>(op: () => Promise<T>): Promise<T> => {
    const turn = tail.then(op)
    const settle = (): void => undefined
    tail = turn.then(settle, settle)
    return turn
  }

  const sendFreshAnon = async (
    label: string,
    req: Parameters<typeof prepareExchange>[3],
    hostCookieCustody: Parameters<typeof dispatchPreparedExchange>[2]['hostCookieCustody'],
  ): Promise<RecordedProveExchange> => {
    const sessionKey = `${state.session}:forge-session:${forgeId}:${label}-${hopSeq}`
    try {
      const prepared = await prepareExchange(core, state, ANONYMOUS_PERSONA, req, false)
      return await dispatchPreparedExchange(core, state, {
        ...prepared,
        sessionKey,
        disableAutoReauth: true,
        hostCookieCustody,
      })
    } finally {
      core.wire.endSession(sessionKey)
    }
  }

  const fetch = (urlArg: unknown, init?: unknown): Promise<unknown> => {
    const url = urlArgumentOf(urlArg)
    const framed = frameAt(captureScriptCall(fetch, scriptFile, 'kovo.forgeSession.fetch'))
    return gate(() =>
      inOrder(async () => {
        const call = normalizeUserFetchCall(ANONYMOUS_PERSONA, url, init)
        assertHostCustodiedForgeInit(init, call)
        // Re-check run-wide collisions immediately before sending (another exchange may have served the token since open).
        assertNoPreSendTokenCollision(core, runLog, jws)

        hopSeq += 1
        // A receipt capability id holds only `[A-Za-z0-9._:-]`, which a round session key does not keep to.
        const hopKey = `${sha256Hex(state.session)}:${forgeId}:${hopSeq}`
        const capabilityId = `cap:forged_readback:${hopKey}`
        const derivedCapabilityId = `cap:forged_session:${hopKey}`

        // 1. Host safe readback replay at record time: stamps `emittedCapabilities` directly on the signed fact log.
        const readbackPrepared = await prepareExchange(
          core,
          state,
          producer.actorPersona,
          {
            method: producer.method,
            url: producer.rawRequestUrl,
            headers: producer.rawRequestHeaders,
            role: 'setup',
          },
          false,
        )
        const readbackEx = await dispatchPreparedExchange(core, state, {
          ...readbackPrepared,
          hostCookieCustody: {
            kind: 'capability_readback',
            capabilityId,
            secret: secretBytes,
          },
        })
        const readbackFact = runLog.getExchange(readbackEx.exchangeId)
        if (
          readbackEx.status !== 200 ||
          !(readbackFact?.emittedCapabilities ?? []).includes(capabilityId)
        ) {
          throw forgeMisuse(
            'capability_readback_unattested: host replay of the producer read did not re-serve the secret',
          )
        }

        // 2. Three mandatory negative controls strictly before the terminal forged probe.
        const anonCtrl = await sendFreshAnon(
          'anon',
          { ...call.req, role: 'unauthControl' },
          { kind: 'none' },
        )

        let wrongKeyJws = signHsJws(parsed.alg, parsed.claims, randomBytes(32))
        if (wrongKeyJws === jws) wrongKeyJws = signHsJws(parsed.alg, parsed.claims, randomBytes(32))
        const wrongKeyCtrl = await sendFreshAnon(
          'wrong-key',
          { ...call.req, role: 'control' },
          {
            kind: 'forged_session',
            carrier: parsed.carrier,
            jws: wrongKeyJws,
            attestation: { kind: 'control' },
          },
        )

        // Settlement refuses a hop whose actor is anyone but the anonymous one and has no control of its own.
        const isActorNamed = toAuthenticatedPersona(producer.actorPersona) !== null
        const actorCtrl = isActorNamed
          ? await dispatchPreparedExchange(
              core,
              state,
              await prepareExchange(
                core,
                state,
                producer.actorPersona,
                { ...call.req, role: 'control' },
                false,
              ),
            )
          : null

        // 3. Monotonic host-order derivation timestamp: `readback.done < deriveTs <= terminal.sent`.
        const timing = runLog.getExchangeTiming(readbackEx.exchangeId)
        const minDeriveTs =
          timing?.kind === 'windowed' ? timing.endedAtMs + 1 : (readbackFact?.timestampMs ?? 0) + 1
        const deriveTimestampMs = Math.max(Date.now(), minDeriveTs)
        await waitUntilMs(deriveTimestampMs)

        // 4. Terminal forged probe (the ONLY arm stamped with `cryptoAttestations`).
        const terminalEx = await sendFreshAnon('probe', call.req, {
          kind: 'forged_session',
          carrier: parsed.carrier,
          jws,
          attestation: {
            kind: 'derived',
            derivedFromCapabilityId: capabilityId,
            derivedCapabilityId,
            alg: parsed.alg,
            timestampMs: deriveTimestampMs,
          },
        })

        const soleCredentialAtomVerified =
          verifySoleForgedCredentialAtom(runLog, wrongKeyCtrl, parsed.carrier) &&
          verifySoleForgedCredentialAtom(runLog, terminalEx, parsed.carrier)

        ledger.byTerminalId.set(terminalEx.exchangeId, {
          forgeId,
          producerId: producer.exchangeId,
          readbackId: readbackEx.exchangeId,
          terminalId: terminalEx.exchangeId,
          capabilityId,
          derivedCapabilityId,
          alg: parsed.alg,
          carrier: parsed.carrier,
          jws,
          anonCtrlId: anonCtrl.exchangeId,
          wrongKeyCtrlId: wrongKeyCtrl.exchangeId,
          actorCtrlId: actorCtrl?.exchangeId ?? null,
          actorPersona: producer.actorPersona,
          forgedPrincipalDiffersFromActor: true,
          outOfRootProven: true,
          soleCredentialAtomVerified,
        })

        return framed(terminalEx)
      }),
    )
  }

  return Object.freeze({ id: forgeId, fetch })
}
