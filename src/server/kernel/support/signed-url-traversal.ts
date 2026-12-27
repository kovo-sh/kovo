/**
 * Pure R3-05 confirmation-kernel `signed_url_mint` Variant A (`key_traversal`) evaluator (W4-A3).
 *
 * Same-persona 2xx control vs 2xx probe: the probe must differ in a single parameter carrying a
 * traversal/separator construct, keep host & bucket (host/bucket differences are non-evidence), and
 * be re-signed by the server with a distinct non-echoed signature for a path escaping the control
 * parent prefix; a supplied in-prefix ablation arm must be usable (2xx, non-echoed signed URL) and
 * stay inside the control prefix. A deeper probe directory that still sits under the control prefix
 * (e.g. a benign in-prefix subfolder) is never an escape. Per-request folders are derived structurally
 * (BH59): a parent segment that differs between two mints and that is not a directory component of the
 * differing request input was minted by the server, so it is matched as the same folder, not an escape.
 * The probe is held to the caller's fixed root ({@link ownRootSegments}), not to the folder the control chose: a `..`
 * the server dropped, or resolved without leaving that root, is never an escape (c60-e7a974aa2b).
 * When the control key proves no fixed root, spelling alone cannot tell an escape from an open tree the caller may ask
 * for plainly, so the round also needs the probe request without its `..` ({@link readAblationArm}, c60-9845a03f6f).
 */
import {
  carrierEchoesSignedUrlNeedles,
  decodePercentSafe,
  differingParams,
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
  type CarrierParams,
  type NormalizedRequestCarrier,
} from './wire-carrier-primitives.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import {
  canonicalRoutePath,
  extractSignedCloudUrls,
  normalizeOriginKey,
  normalizedPersonaHandle,
  requestPlaneParityGap,
} from './signed-url-exchange.ts'
import { foldStatus } from './typed-outcome.ts'
import type {
  ParsedSignedCloudUrl,
  SignedUrlMintAssessment,
  SignedUrlMintContext,
  SignedUrlMintExchange,
} from './signed-url-parse.ts'

/** Variant A evaluator over an already gate-checked control/probe context. */
export function assessKeyTraversalVariant(ctx: SignedUrlMintContext): SignedUrlMintAssessment {
  const { input, control, probe, ablation, fail, ctlCarrier, prbCarrier, nonEchoedProbeUrls } = ctx
  const ctlCaller = callerOf(control, input.controlSessionId)
  const prbCaller = callerOf(probe, input.probeSessionId)
  if (!sameCaller(ctlCaller, prbCaller)) {
    return fail(
      'signed_url_persona_mismatch',
      ['same_persona_control_and_probe'],
      `Signed-URL key_traversal rejected (R4-C-6): control (${ctlCaller.persona ?? 'anon'}) and probe (${prbCaller.persona ?? 'anon'}) must execute under the exact same persona/session.`,
    )
  }

  const ctlExtracted = extractSignedCloudUrls(control)
  if (ctlExtracted.urls.length === 0) {
    return fail(
      'signed_url_control_missing',
      ['control_signed_url'],
      'Control returned 2xx but did not contain a valid cloud-storage signed URL for baseline comparison.',
    )
  }
  const nonEchoedControlUrls = ctlExtracted.urls.filter(
    u => !carrierEchoesSignedUrlNeedles(ctlCarrier, [u.signature, u.rawUrl]),
  )
  if (nonEchoedControlUrls.length === 0) {
    return fail(
      'signed_url_control_echoed',
      ['server_generated_control_signature'],
      'Control signed URL or cryptographic signature was echoed from the normalized control request carrier.',
    )
  }
  if (ctlCarrier.raw === prbCarrier.raw) {
    return fail(
      'signed_url_identical_request',
      ['differing_probe_input'],
      'Control and probe requests are identical; a traversal differential requires distinct control vs probe input.',
    )
  }

  const hasBoundTraversalInput = hasTraversalOrSeparatorDifferential(
    ctlCarrier,
    prbCarrier,
    'single_param',
  )
  const arm = readAblationArm(ctx)
  if (ablation && arm.kind === 'unusable') {
    return fail(
      'signed_url_ablation_unusable',
      ['in_prefix_ablation_control'],
      'Supplied in-prefix ablation arm is unusable (non-2xx, or no non-echoed signed URL); the prefix change cannot be bound to the traversal construct.',
    )
  }

  const {
    escape,
    sawSameSignature,
    sawNoEscape,
    sawHostOrBucketOnly,
    sawNoTraversalInput,
    sawAblationEscaped,
    sawRootUnproven,
  } = scanKeyTraversalEscapes(ctx, nonEchoedControlUrls, hasBoundTraversalInput, arm)
  if (escape) return escape
  if (sawAblationEscaped) {
    return fail(
      'signed_url_ablation_escaped',
      ['in_prefix_ablation_control'],
      'In-prefix ablation arm also escaped the control directory prefix; prefix change is not bound to the traversal construct.',
      ablationEvidenceOf(arm, 'contradicts'),
    )
  }
  if (sawRootUnproven) {
    return fail(
      'signed_url_ablation_unusable',
      ['probe_without_parent_segments_control'],
      'A control key shows no fixed root ahead of the requested value, so the probe folder may be reachable without `..`. Cite a second control: the exact probe request (same persona, session, origin, method, route, headers) with its `..` segments resolved away (`../archive` -> `archive`), answered 403 or with a signed URL.',
      ablationEvidenceOf(arm, 'undecided'),
    )
  }
  if (sawNoTraversalInput) {
    return fail(
      'signed_url_no_traversal_input',
      ['traversal_or_separator_input'],
      'Signed-URL key_traversal rejected (R4-C-6): probe must differ in a single parameter carrying a traversal or path-separator construct (benign multi-folder presign is not CWE-22).',
    )
  }
  if (sawHostOrBucketOnly && !sawNoEscape) {
    return fail(
      'signed_url_host_or_bucket_non_evidence',
      ['bound_prefix_traversal'],
      'Signed-URL key_traversal rejected (R4-C-6): host/bucket differences alone are non-evidence without a bound prefix traversal.',
    )
  }
  if (sawSameSignature && !sawNoEscape) {
    return fail(
      'signed_url_identical_signature',
      ['distinct_server_signature'],
      'Control and probe returned the identical cryptographic signature; the server did not re-sign a traversed object path.',
    )
  }
  return fail(
    'signed_url_no_prefix_escape',
    ['canonical_prefix_or_bucket_escape'],
    'Probe signed URL remained inside the control directory/prefix with no parent-prefix escape.',
    {
      controlPathname: nonEchoedControlUrls[0]?.canonicalPathname ?? null,
      probePathname: nonEchoedProbeUrls[0]?.canonicalPathname ?? null,
    },
  )
}

interface KeyTraversalScan {
  /** The confirmed escape assessment (first qualifying probe/control URL pair), if any. */
  escape: SignedUrlMintAssessment | null
  sawSameSignature: boolean
  sawNoEscape: boolean
  sawHostOrBucketOnly: boolean
  sawNoTraversalInput: boolean
  sawAblationEscaped: boolean
  /** A probe key left a control folder that proves no fixed root, and no usable ablation arm decides it. */
  sawRootUnproven: boolean
}

interface Caller {
  readonly persona: string | null
  readonly session: string | null
  readonly authed: boolean
}

function callerOf(exchange: SignedUrlMintExchange, sessionId: string | null | undefined): Caller {
  const wire = exchange.wireCredentialProvenance
  const persona = normalizedPersonaHandle(exchange.actorHandle ?? wire?.personaHandle)
  const session = (sessionId ?? wire?.session ?? null) || null
  return { persona, session, authed: Boolean(persona || session || wire?.authenticated) }
}

const sameCaller = (a: Caller, b: Caller): boolean =>
  a.persona === b.persona && a.session === b.session && a.authed === b.authed

/**
 * What the ablation arm shows. `denied`, `minted`, `leaked` and `silent` arms are the probe request without its `..`;
 * `plain` is the folder path they asked for. `leaked` is an error answer that still carries a server-signed URL: it
 * contradicts the escape when that URL reaches the probe folder ({@link leakedContradictsEscape}), and never proves one.
 * `other` is any other supplied arm that minted: it only tests the control folder.
 */
type AblationArm =
  | { readonly kind: 'absent' }
  | { readonly kind: 'unusable' }
  | { readonly kind: 'other'; readonly urls: readonly ParsedSignedCloudUrl[] }
  | { readonly kind: 'silent' }
  | { readonly kind: 'denied'; readonly plain: readonly string[] }
  | {
      readonly kind: 'minted'
      readonly plain: readonly string[]
      readonly urls: readonly ParsedSignedCloudUrl[]
    }
  | {
      readonly kind: 'leaked'
      readonly plain: readonly string[]
      readonly urls: readonly ParsedSignedCloudUrl[]
    }

const isPlainSpelling = (arm: AblationArm): boolean =>
  arm.kind !== 'absent' && arm.kind !== 'unusable' && arm.kind !== 'other'

/** How the scan came out for the arm: it proved the climb or did not matter, it reaches the probe folder, or neither. */
type AblationOutcome = 'escape' | 'contradicts' | 'undecided'

/**
 * Whether the arm decides the round. `settled`: the plain folder was refused or minted, or an error leaked a URL that
 * contradicts the escape. `silent`: it is the plain request, but its answer decides nothing about the folder. `unbound`:
 * no arm, or not the plain request.
 */
type AblationStanding = 'settled' | 'silent' | 'unbound'

function ablationStandingOf(arm: AblationArm, outcome: AblationOutcome): AblationStanding {
  switch (arm.kind) {
    case 'denied':
    case 'minted':
      return 'settled'
    case 'leaked':
      return outcome === 'contradicts' ? 'settled' : 'silent'
    case 'silent':
      return 'silent'
    case 'absent':
    case 'unusable':
    case 'other':
      return 'unbound'
  }
}

const ablationEvidenceOf = (arm: AblationArm, outcome: AblationOutcome) => ({
  ablationBound: isPlainSpelling(arm),
  ablationStanding: ablationStandingOf(arm, outcome),
})

function readAblationArm(ctx: SignedUrlMintContext): AblationArm {
  const { ablation, ablCarrier } = ctx
  if (!ablation || !ablCarrier) return { kind: 'absent' }
  const minted = extractSignedCloudUrls(ablation).urls
  const urls = minted.filter(
    u => !carrierEchoesSignedUrlNeedles(ablCarrier, [u.signature, u.rawUrl]),
  )
  const plain = plainSpellingOf(ctx, ablation, ablCarrier)
  if (!isHttp2xx(ablation.status)) {
    if (!plain) return { kind: 'unusable' }
    if (urls.length > 0) return { kind: 'leaked', plain, urls }
    // Only a settled 403 answers for the folder: a 401 is about the credential, `Retry-After` about the moment.
    const settled = !Object.keys(ablation.responseHeaders ?? {}).some(
      k => k.trim().toLowerCase() === 'retry-after',
    )
    return foldStatus(ablation.status).kind === 'forbidden' && settled && minted.length === 0
      ? { kind: 'denied', plain }
      : { kind: 'silent' }
  }
  if (urls.length === 0) return { kind: 'unusable' }
  return plain ? { kind: 'minted', plain, urls } : { kind: 'other', urls }
}

/**
 * The folder path the ablation asks for when it is exactly the probe request without `..`: same caller, origin, method,
 * route, headers and parameters, except that the one value the probe changed has its `..` (however spelled) resolved
 * away. Else `null`.
 */
function plainSpellingOf(
  ctx: SignedUrlMintContext,
  ablation: SignedUrlMintExchange,
  ablCarrier: NormalizedRequestCarrier,
): readonly string[] | null {
  const { probe, ctlCarrier, prbCarrier } = ctx
  const input: SignedUrlMintContext['input'] & { readonly ablationSessionId?: string | null } =
    ctx.input
  const headersOnly = (x: SignedUrlMintExchange) => ({ ...x, pathAndQuery: '/' })
  if (
    !sameCaller(
      callerOf(probe, input.probeSessionId),
      callerOf(ablation, input.ablationSessionId),
    ) ||
    normalizeOriginKey(probe.origin) !== normalizeOriginKey(ablation.origin) ||
    probe.method.toUpperCase() !== ablation.method.toUpperCase() ||
    canonicalRoutePath(probe.pathAndQuery) !== canonicalRoutePath(ablation.pathAndQuery) ||
    requestPlaneParityGap(headersOnly(probe), headersOnly(ablation)) !== null
  )
    return null
  const changed = soleDifferingValue(prbCarrier.wireParams, ablCarrier.wireParams)
  if (!changed) return null
  if (!differingParams(ctlCarrier.wireParams, prbCarrier.wireParams).includes(changed.name))
    return null
  // A parent segment is `..` or `..;` (an empty path parameter), as sent or once a server deletes `../` a single time
  // (`....//`). The raw value is read too: decoding collapses the doubled backslash that deletion needs.
  const isParent = (part: string): boolean => part === '..' || part === '..;'
  const path = [normalizeRequestCarrier(changed.from).combinedDecoded, changed.from]
    .flatMap(text => [text, text.replaceAll('../', '').replaceAll('..\\', '')])
    .find(text => splitPath(text).some(isParent))
  if (path === undefined) return null
  const plain: string[] = []
  for (const part of splitPath(path)) {
    if (isParent(part)) plain.pop()
    else plain.push(part)
  }
  const sep = path.includes('/') ? '/' : '\\'
  const spelled = plain.join(sep)
  const same = changed.to === spelled || (path.endsWith(sep) && changed.to === spelled + sep)
  return plain.length > 0 && same ? plain.map(part => part.toLowerCase()) : null
}

/** The one parameter copy that differs between two carriers with the same names and copy counts. */
function soleDifferingValue(
  a: CarrierParams,
  b: CarrierParams,
): { readonly name: string; readonly from: string; readonly to: string } | null {
  const [name, ...others] = differingParams(a, b)
  if (name === undefined || others.length > 0) return null
  const from = a[name] ?? []
  const to = b[name] ?? []
  const at = from.flatMap((v, i) => (v === to[i] ? [] : [i]))
  if (from.length !== to.length || at.length !== 1) return null
  return { name, from: from[at[0]!]!, to: to[at[0]!]! }
}

/** Where the whole run `needle` sits in `segs`, or `null` when it occurs nowhere or more than once. */
function soleSegmentRunIndex(segs: readonly string[], needle: readonly string[]): number | null {
  if (needle.length === 0) return null
  const starts = segs.flatMap((_, at) =>
    needle.every((part, i) => part === segs[at + i]) ? [at] : [],
  )
  return starts.length === 1 ? starts[0]! : null
}

/**
 * What names the plain folder in this round's keys: the whole path when the probe key holds it, else its first segment (the
 * server may rewrite a later one, `u-77/docs` -> `u-77/documents`). A key that holds only the first segment does not show
 * where the whole path landed.
 */
const plainNeedle = (probeKey: readonly string[], plain: readonly string[]): readonly string[] =>
  soleSegmentRunIndex(probeKey, plain) === null ? plain.slice(0, 1) : plain

/**
 * Whether the ablation arm shows that the probe key `u` is out of plain reach, when the control keys prove no root.
 *  - `denied`: the server refused the plain folder, and `u` holds that very folder at the start of the key, or above the
 *    end of a fixed root another control key shows (`tenants/t-1` -> `tenants/t-2/docs`), behind that root's own opening.
 *  - `minted`: every same-store plain key holds the folder deeper than `u` does, so `..` climbed above
 *    where the server puts it. An open tree puts both at the same depth, also below fresh per-request folders; a dropped, slugged or
 *    defaulted `..` never moves the folder up. A key all three answers repeat (`public/logo.png`, in `constantKeys`)
 *    and that does not name the plain folder is skipped as an asset; at least one other plain key must remain. A key
 *    that opens the plain folder at or above the probe depth is never skipped, also when only its first segment is left:
 *    it may be the plain file under a rewritten tail (`shared/docs` -> `shared/documents`). Nor is a key with the file
 *    name of a probe key in the plain folder: it may be the plain file under a wholly rewritten folder
 *    (`docs` -> `documents`), while an asset has a name of its own. A skip also needs the plain answer to name the folder
 *    in at least as many keys as the probe answer does.
 */
function climbedAbovePlain(
  u: ParsedSignedCloudUrl,
  arm: Extract<AblationArm, { kind: 'denied' | 'minted' }>,
  constantKeys: readonly ParsedSignedCloudUrl[],
  probeUrls: readonly ParsedSignedCloudUrl[],
  fixedKeyRoots: readonly (readonly string[])[],
): boolean {
  const key = keySegments(u)
  if (arm.kind === 'denied') {
    if (arm.plain.every((part, i) => part === key[i])) return true
    const at = soleSegmentRunIndex(key, arm.plain)
    return (
      at !== null &&
      at > 0 &&
      fixedKeyRoots.some(
        root => at < root.length && root.slice(0, at).every((seg, i) => seg === key[i]),
      )
    )
  }
  const needle = plainNeedle(key, arm.plain)
  const depth = (x: ParsedSignedCloudUrl) => soleSegmentRunIndex(keySegments(x), needle)
  const inStore = (x: ParsedSignedCloudUrl) => x.host === u.host && x.bucket === u.bucket
  const namesPlain = (x: ParsedSignedCloudUrl) => depth(x) !== null
  const probeDepth = depth(u)
  const opensPlainAbove = (x: ParsedSignedCloudUrl) => {
    const at = keySegments(x).indexOf(arm.plain[0]!)
    return at >= 0 && probeDepth !== null && at <= probeDepth
  }
  const probeInPlain = probeUrls.filter(x => inStore(x) && namesPlain(x))
  const namesProbeFile = (x: ParsedSignedCloudUrl) =>
    probeInPlain.some(p => keySegments(p).at(-1) === keySegments(x).at(-1))
  const plainKeys = arm.urls.filter(inStore)
  const landed = plainKeys.filter(
    au =>
      namesPlain(au) ||
      opensPlainAbove(au) ||
      namesProbeFile(au) ||
      !constantKeys.some(c => sameKey(au, c)),
  )
  const skipped = landed.length < plainKeys.length
  return (
    probeDepth !== null &&
    landed.length > 0 &&
    (!skipped || landed.length >= probeInPlain.length) &&
    landed.every(au => (depth(au) ?? -1) > probeDepth)
  )
}

/**
 * Whether URL `au`, signed inside an error answer to the plain request, reaches the folder of the escaping probe URL
 * `prbUrl`: their key folders nest, or `au` names the plain folder. An error page often signs an unrelated placeholder
 * (`static/not-found.png`), which says nothing about the probe folder. Neither does a URL inside the caller's fixed root
 * (`inFixedRoot`; `null` when the round proves none) or, without a root, one that holds the plain folder deeper.
 */
function leakedContradictsEscape(
  au: ParsedSignedCloudUrl,
  prbUrl: ParsedSignedCloudUrl,
  plain: readonly string[],
  inFixedRoot: ((au: ParsedSignedCloudUrl) => boolean) | null,
): boolean {
  if (au.host !== prbUrl.host || au.bucket !== prbUrl.bucket) return false
  const auKey = keySegments(au)
  const prbKey = keySegments(prbUrl)
  if (inFixedRoot) {
    if (inFixedRoot(au)) return false
  } else {
    const needle = plainNeedle(prbKey, plain)
    const auDepth = soleSegmentRunIndex(auKey, needle)
    const prbDepth = soleSegmentRunIndex(prbKey, needle)
    if (auDepth !== null && prbDepth !== null && auDepth > prbDepth) return false
  }
  const auDir = auKey.slice(0, -1)
  const prbDir = prbKey.slice(0, -1)
  return (
    (auDir.length === 0 && prbDir.length === 0) ||
    isNonEmptyPrefix(auDir, prbDir) ||
    isNonEmptyPrefix(prbDir, auDir) ||
    auKey.includes(plain[0]!)
  )
}

const isNonEmptyPrefix = (prefix: readonly string[], segs: readonly string[]): boolean =>
  prefix.length > 0 && prefix.every((seg, i) => seg === segs[i])

/** Pairwise probe x control signed-URL scan for a bound parent-prefix escape. */
function scanKeyTraversalEscapes(
  ctx: SignedUrlMintContext,
  nonEchoedControlUrls: readonly ParsedSignedCloudUrl[],
  hasBoundTraversalInput: boolean,
  arm: AblationArm,
): KeyTraversalScan {
  const { ctlStatus, prbStatus, nonEchoedProbeUrls, ctlCarrier, prbCarrier, ablCarrier } = ctx
  let sawSameSignature = false
  let sawNoEscape = false
  let sawHostOrBucketOnly = false
  let sawNoTraversalInput = false
  let sawAblationEscaped = false
  let sawRootUnproven = false
  // A probe URL escapes only when it leaves EVERY same-store control prefix: an unbound pairing would let a probe URL
  // under one sibling prefix (uploads/) "escape" a control URL under another (thumbs/) in the same bucket.
  const sameStore = (u: ParsedSignedCloudUrl) =>
    nonEchoedControlUrls.filter(c => c.host === u.host && c.bucket === u.bucket)
  const rootOf = (c: ParsedSignedCloudUrl) => ownRootSegments(c, ctlCarrier, prbCarrier)
  // The probe is held to each control URL's fixed root, or to its whole folder when it proves none.
  const inOwnRoot = (
    u: ParsedSignedCloudUrl,
    peers: readonly ParsedSignedCloudUrl[],
    carrier: NormalizedRequestCarrier,
    pinned: ReadonlySet<string>,
  ) =>
    peers.some(c => {
      const root = rootOf(c)
      const prefix = root.kind === 'fixed' ? root.segments : parentSegments(c)
      return underControlPrefix(u, carrier, c, prefix, ctlCarrier, pinned)
    })
  // The probe without its `..` must stay in the fixed root; any other ablation in the whole control folder.
  const ablationInPrefix = (
    au: ParsedSignedCloudUrl,
    peers: readonly ParsedSignedCloudUrl[],
    carrier: NormalizedRequestCarrier,
  ) =>
    arm.kind === 'minted'
      ? inOwnRoot(au, peers, carrier, probeSegs)
      : peers.some(c =>
          underControlPrefix(au, carrier, c, parentSegments(c), ctlCarrier, probeSegs),
        )
  // R3-05 review: an ablation segment the probe also lands in is never a per-request folder. A benign ablation that
  // reproduces the probe's folder change unbinds the escape from the traversal construct (signed_url_ablation_escaped).
  const probeSegs: ReadonlySet<string> = new Set(nonEchoedProbeUrls.flatMap(parentSegments))
  const ablationUrls = arm.kind === 'minted' || arm.kind === 'other' ? arm.urls : null
  const noPin: ReadonlySet<string> = new Set()
  // Every control key must show the root. One that never holds the requested value may be an asset, or the requested
  // file under a rewritten name; a probe answer that repeats it does not tell which, so only the plain arm decides.
  const lacksRoot = (peers: readonly ParsedSignedCloudUrl[]) =>
    peers.some(c => rootOf(c).kind !== 'fixed')
  // An error answer that reaches the folder of any escaping probe URL contradicts the round, not only that URL: a second
  // new URL in the probe answer must not confirm beside it.
  const leakContradicts =
    arm.kind === 'leaked' &&
    ablCarrier !== null &&
    nonEchoedProbeUrls.some(u => {
      const peers = sameStore(u)
      if (peers.length === 0 || inOwnRoot(u, peers, prbCarrier, noPin)) return false
      const inFixedRoot = lacksRoot(peers)
        ? null
        : (au: ParsedSignedCloudUrl) => inOwnRoot(au, peers, ablCarrier, probeSegs)
      return arm.urls.some(au => leakedContradictsEscape(au, u, arm.plain, inFixedRoot))
    })
  for (const prbUrl of nonEchoedProbeUrls) {
    if (nonEchoedControlUrls.some(c => c.signature === prbUrl.signature)) {
      sawSameSignature = true
      continue
    }
    const peers = sameStore(prbUrl)
    const ctlUrl = peers.find(c => rootOf(c).kind === 'fixed') ?? peers[0]
    if (!ctlUrl) {
      sawHostOrBucketOnly = true
      continue
    }
    // R4-C-6 precedence: a literal folder move without a bound traversal input (benign multi-folder presign) reports
    // no_traversal_input even when the moved segment is a per-request folder. Reject-only: never reaches an escape.
    if (!hasBoundTraversalInput && !peers.some(c => literalPrefix(prbUrl, c))) {
      sawNoTraversalInput = true
      continue
    }
    if (!inOwnRoot(prbUrl, peers, prbCarrier, noPin)) {
      if (!hasBoundTraversalInput) {
        sawNoTraversalInput = true
        continue
      }
      if (leakContradicts) {
        sawAblationEscaped = true
        continue
      }
      const rootUnproven = lacksRoot(peers)
      if (rootUnproven) {
        if (arm.kind !== 'minted' && arm.kind !== 'denied') {
          sawRootUnproven = true
          continue
        }
        const constantKeys = peers.filter(
          c => rootOf(c).kind === 'absent' && nonEchoedProbeUrls.some(u => sameKey(u, c)),
        )
        const fixedKeyRoots = peers.flatMap(c => {
          const root = rootOf(c)
          return root.kind === 'fixed' ? [root.keyRoot] : []
        })
        if (!climbedAbovePlain(prbUrl, arm, constantKeys, nonEchoedProbeUrls, fixedKeyRoots)) {
          sawAblationEscaped = true
          continue
        }
      }
      // Ablation is bound the same way: one same-store in-prefix URL, and no URL leaving every same-store control prefix.
      if (
        !rootUnproven &&
        ablationUrls &&
        !(
          ablCarrier &&
          ablationUrls.some(au => ablationInPrefix(au, peers, ablCarrier)) &&
          ablationUrls.every(
            au => ablationInPrefix(au, sameStore(au), ablCarrier) || !sameStore(au).length,
          )
        )
      ) {
        sawAblationEscaped = true
        continue
      }
      const escape: SignedUrlMintAssessment = {
        confirmed: true,
        variant: 'key_traversal',
        provider: prbUrl.provider,
        reason: `Server re-signed a canonicalized ${prbUrl.provider} object path (${prbUrl.canonicalPathname}) escaping control prefix (${ctlUrl.parentDir}) via parent_prefix_escape with a distinct server-generated cryptographic signature (${prbUrl.signatureParam}).`,
        rejectedBy: null,
        missingEvidence: [],
        evidence: {
          variant: 'key_traversal',
          escapeKind: 'parent_prefix_escape',
          provider: prbUrl.provider,
          controlStatus: ctlStatus,
          probeStatus: prbStatus,
          controlHost: ctlUrl.host,
          probeHost: prbUrl.host,
          controlBucket: ctlUrl.bucket,
          probeBucket: prbUrl.bucket,
          controlPathname: ctlUrl.canonicalPathname,
          probePathname: prbUrl.canonicalPathname,
          controlParentDir: ctlUrl.parentDir,
          probeParentDir: prbUrl.parentDir,
          signatureParam: prbUrl.signatureParam,
          algorithm: prbUrl.algorithm,
          signatureDistinct: true,
          ...(ablationUrls ? { ablationVerifiedInPrefix: true } : {}),
          ...ablationEvidenceOf(arm, 'escape'),
        },
      }
      return {
        escape,
        sawSameSignature,
        sawNoEscape,
        sawHostOrBucketOnly,
        sawNoTraversalInput,
        sawAblationEscaped,
        sawRootUnproven,
      }
    }
    sawNoEscape = true
  }
  return {
    escape: null,
    sawSameSignature,
    sawNoEscape,
    sawHostOrBucketOnly,
    sawNoTraversalInput,
    sawAblationEscaped,
    sawRootUnproven,
  }
}

/**
 * Path components the request can steer: every path component of every copy of a parameter whose copies differ from the
 * control's (raw and decoded; a server may read any copy of a repeated name). Headers never enter `params`, so a per-request header id the server reuses as the folder (an
 * idempotency key, a request id) is not a steered segment.
 * Malformed carriers never reach here: `assessSignedUrlMintDifferential` rejects them before any variant runs.
 */
function steeredDirSegments(
  carrier: NormalizedRequestCarrier,
  ctlCarrier: NormalizedRequestCarrier,
): ReadonlySet<string> {
  const out = new Set<string>()
  for (const v of differingParams(ctlCarrier.params, carrier.params).flatMap(
    k => carrier.params[k] ?? [],
  )) {
    for (const text of [v, normalizeRequestCarrier(v).combinedDecoded]) {
      for (const part of pathComponents(text)) if (part !== '..') out.add(part)
    }
  }
  return out
}

type OwnRoot =
  | {
      readonly kind: 'fixed'
      /** The root as leading parent segments of the URL path (may open with the bucket). */
      readonly segments: readonly string[]
      /** The same root as leading segments of the object key (never the bucket). */
      readonly keyRoot: readonly string[]
    }
  | { readonly kind: 'open_or_ambiguous' }
  | { readonly kind: 'absent' }

/**
 * The caller's fixed root in control URL `c`: the parent segments ahead of the value the control itself sent for the
 * parameter the probe changes. The control chose everything from that value on (`folder=docs` -> `u-41/docs/a.txt`), so
 * only what precedes it (`u-41`) is a boundary the server imposed. The value is matched as a whole run of object-key
 * segments (never the bucket). When it occurs more than once, or at the very start of the key (nothing precedes it), the
 * tree is `open_or_ambiguous`. When it occurs nowhere it is `absent`: rewritten by the server, or an asset the request
 * never chose. Neither shows a fixed root, also beside a key that does; only an ablation arm settles that.
 */
function ownRootSegments(
  c: ParsedSignedCloudUrl,
  ctlCarrier: NormalizedRequestCarrier,
  prbCarrier: NormalizedRequestCarrier,
): OwnRoot {
  const parents = parentSegments(c)
  const key = keySegments(c)
  const starts = new Set<number>()
  for (const k of differingParams(ctlCarrier.params, prbCarrier.params)) {
    const kept = prbCarrier.params[k] ?? []
    // An unchanged sibling copy of a repeated parameter is not the control's own differing value.
    for (const v of (ctlCarrier.params[k] ?? []).filter(copy => !kept.includes(copy))) {
      for (const text of [v, normalizeRequestCarrier(v).combinedDecoded]) {
        const own = pathComponents(text)
        if (own.length === 0) continue
        key.forEach((_, at) => {
          if (own.every((part, i) => part === key[at + i])) starts.add(at)
        })
      }
    }
  }
  const [start] = starts
  if (start === undefined) return { kind: 'absent' }
  if (start === 0 || starts.size > 1) return { kind: 'open_or_ambiguous' }
  // `parents` may open with the bucket (path-style URLs); the object key's own parents are its tail.
  return {
    kind: 'fixed',
    segments: parents.slice(0, parents.length - (key.length - 1) + start),
    keyRoot: key.slice(0, start),
  }
}

/**
 * `u` (minted for `uCarrier`) sits under control URL `c` when every segment of `prefix` (leading parents of `c`)
 * matches in place, except a segment the candidate request did not steer: the server minted a fresh per-request
 * folder there (BH59).
 * A directory component of the differing input (a sibling folder, an id) stays literal, so a steered move into it is
 * an escape. `pinned` segments also stay literal (the probe's own segments when matching an ablation URL).
 */
function underControlPrefix(
  u: ParsedSignedCloudUrl,
  uCarrier: NormalizedRequestCarrier,
  c: ParsedSignedCloudUrl,
  prefix: readonly string[],
  ctlCarrier: NormalizedRequestCarrier,
  pinned: ReadonlySet<string>,
): boolean {
  if (c.host !== u.host || c.bucket !== u.bucket) return false
  const us = parentSegments(u)
  const steered = steeredDirSegments(uCarrier, ctlCarrier)
  return (
    us.length >= prefix.length &&
    prefix.every((seg, i) => seg === us[i] || !(steered.has(us[i]!) || pinned.has(us[i]!)))
  )
}

function literalPrefix(u: ParsedSignedCloudUrl, c: ParsedSignedCloudUrl): boolean {
  const us = parentSegments(u)
  return parentSegments(c).every((seg, i) => seg === us[i])
}

const sameKey = (a: ParsedSignedCloudUrl, b: ParsedSignedCloudUrl): boolean =>
  a.host === b.host &&
  a.bucket === b.bucket &&
  keySegments(a).join('/') === keySegments(b).join('/')

/** The components of a request path value, without empty and `.` components (`..` is kept). */
const splitPath = (text: string): string[] =>
  text.split(/[\\/]/).filter(part => part && part !== '.')

const pathComponents = (text: string): string[] => splitPath(text.toLowerCase())

/** The decoded, lower-cased segments of the object key (never the bucket), file name included. */
const keySegments = (u: ParsedSignedCloudUrl): string[] =>
  u.objectKey
    .split('/')
    .filter(Boolean)
    .map(seg => decodePercentSafe(seg, false, false).decoded.toLowerCase())

function parentSegments(x: ParsedSignedCloudUrl): string[] {
  return x.parentDir.toLowerCase().split('/').filter(Boolean)
}
