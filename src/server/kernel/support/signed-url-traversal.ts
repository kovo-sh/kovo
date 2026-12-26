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
 */
import {
  carrierEchoesSignedUrlNeedles,
  differingParams,
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
  type NormalizedRequestCarrier,
} from '../../proof-kernel/reflection.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { extractSignedCloudUrls, normalizedPersonaHandle } from './signed-url-exchange.ts'
import type {
  ParsedSignedCloudUrl,
  SignedUrlMintAssessment,
  SignedUrlMintContext,
} from './signed-url-parse.ts'

/** Variant A evaluator over an already gate-checked control/probe context. */
export function assessKeyTraversalVariant(ctx: SignedUrlMintContext): SignedUrlMintAssessment {
  const {
    input,
    control,
    probe,
    ablation,
    fail,
    ctlCarrier,
    prbCarrier,
    ablCarrier,
    nonEchoedProbeUrls,
  } = ctx
  const ctlPersona = normalizedPersonaHandle(
    control.actorHandle ?? control.wireCredentialProvenance?.personaHandle,
  )
  const prbPersona = normalizedPersonaHandle(
    probe.actorHandle ?? probe.wireCredentialProvenance?.personaHandle,
  )
  const ctlSess =
    (input.controlSessionId ?? control.wireCredentialProvenance?.session ?? null) || null
  const prbSess = (input.probeSessionId ?? probe.wireCredentialProvenance?.session ?? null) || null
  const ctlAuthed = Boolean(
    ctlPersona || ctlSess || control.wireCredentialProvenance?.authenticated,
  )
  const prbAuthed = Boolean(prbPersona || prbSess || probe.wireCredentialProvenance?.authenticated)
  if (ctlPersona !== prbPersona || ctlSess !== prbSess || ctlAuthed !== prbAuthed) {
    return fail(
      'signed_url_persona_mismatch',
      ['same_persona_control_and_probe'],
      `Signed-URL key_traversal rejected (R4-C-6): control (${ctlPersona ?? 'anon'}) and probe (${prbPersona ?? 'anon'}) must execute under the exact same persona/session.`,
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
  const ablationUrls =
    ablation && ablCarrier && isHttp2xx(ablation.status)
      ? extractSignedCloudUrls(ablation).urls.filter(
          u => !carrierEchoesSignedUrlNeedles(ablCarrier, [u.signature, u.rawUrl]),
        )
      : []
  if (ablation && ablationUrls.length === 0) {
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
  } = scanKeyTraversalEscapes(
    ctx,
    nonEchoedControlUrls,
    hasBoundTraversalInput,
    ablation ? ablationUrls : null,
  )
  if (escape) return escape
  if (sawAblationEscaped) {
    return fail(
      'signed_url_ablation_escaped',
      ['in_prefix_ablation_control'],
      'In-prefix ablation arm also escaped the control directory prefix; prefix change is not bound to the traversal construct.',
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
}

/** Pairwise probe x control signed-URL scan for a bound parent-prefix escape. */
function scanKeyTraversalEscapes(
  ctx: SignedUrlMintContext,
  nonEchoedControlUrls: readonly ParsedSignedCloudUrl[],
  hasBoundTraversalInput: boolean,
  ablationUrls: readonly ParsedSignedCloudUrl[] | null,
): KeyTraversalScan {
  const { ctlStatus, prbStatus, nonEchoedProbeUrls, ctlCarrier, prbCarrier, ablCarrier } = ctx
  let sawSameSignature = false
  let sawNoEscape = false
  let sawHostOrBucketOnly = false
  let sawNoTraversalInput = false
  let sawAblationEscaped = false
  // A probe URL escapes only when it leaves EVERY same-store control prefix: an unbound pairing would let a probe URL
  // under one sibling prefix (uploads/) "escape" a control URL under another (thumbs/) in the same bucket.
  const sameStore = (u: ParsedSignedCloudUrl) =>
    nonEchoedControlUrls.filter(c => c.host === u.host && c.bucket === u.bucket)
  const inPrefix = (
    u: ParsedSignedCloudUrl,
    peers: readonly ParsedSignedCloudUrl[],
    uCarrier: NormalizedRequestCarrier,
    pinned: ReadonlySet<string>,
  ) => peers.some(c => underControlPrefix(u, uCarrier, c, ctlCarrier, pinned))
  // R3-05 review: an ablation segment the probe also lands in is never a per-request folder. A benign ablation that
  // reproduces the probe's folder change unbinds the escape from the traversal construct (signed_url_ablation_escaped).
  const probeSegs: ReadonlySet<string> = new Set(nonEchoedProbeUrls.flatMap(parentSegments))
  const noPin: ReadonlySet<string> = new Set()
  for (const prbUrl of nonEchoedProbeUrls) {
    if (nonEchoedControlUrls.some(c => c.signature === prbUrl.signature)) {
      sawSameSignature = true
      continue
    }
    const peers = sameStore(prbUrl)
    const ctlUrl = peers[0]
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
    if (!inPrefix(prbUrl, peers, prbCarrier, noPin)) {
      if (!hasBoundTraversalInput) {
        sawNoTraversalInput = true
        continue
      }
      // Ablation is bound the same way: one same-store in-prefix URL, and no URL leaving every same-store control prefix.
      if (
        ablationUrls &&
        !(
          ablCarrier &&
          ablationUrls.some(au => inPrefix(au, peers, ablCarrier, probeSegs)) &&
          ablationUrls.every(
            au => inPrefix(au, sameStore(au), ablCarrier, probeSegs) || !sameStore(au).length,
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
        },
      }
      return {
        escape,
        sawSameSignature,
        sawNoEscape,
        sawHostOrBucketOnly,
        sawNoTraversalInput,
        sawAblationEscaped,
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
      for (const part of text.toLowerCase().split(/[\\/]/))
        if (part && part !== '.' && part !== '..') out.add(part)
    }
  }
  return out
}

/**
 * `u` (minted for `uCarrier`) sits under control URL `c` when every control parent segment matches in place,
 * except a segment the candidate request did not steer: the server minted a fresh per-request folder there (BH59).
 * A directory component of the differing input (a sibling folder, an id) stays literal, so a steered move into it is
 * an escape. `pinned` segments also stay literal (the probe's own segments when matching an ablation URL).
 */
function underControlPrefix(
  u: ParsedSignedCloudUrl,
  uCarrier: NormalizedRequestCarrier,
  c: ParsedSignedCloudUrl,
  ctlCarrier: NormalizedRequestCarrier,
  pinned: ReadonlySet<string>,
): boolean {
  if (c.host !== u.host || c.bucket !== u.bucket) return false
  const us = parentSegments(u)
  const cs = parentSegments(c)
  const steered = steeredDirSegments(uCarrier, ctlCarrier)
  return (
    us.length >= cs.length &&
    cs.every((seg, i) => seg === us[i] || !(steered.has(us[i]!) || pinned.has(us[i]!)))
  )
}

function literalPrefix(u: ParsedSignedCloudUrl, c: ParsedSignedCloudUrl): boolean {
  const us = parentSegments(u)
  return parentSegments(c).every((seg, i) => seg === us[i])
}

function parentSegments(x: ParsedSignedCloudUrl): string[] {
  return x.parentDir.toLowerCase().split('/').filter(Boolean)
}
