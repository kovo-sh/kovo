/**
 * Test-only independent verifier for portable `SignedProofReceiptBundle` exports.
 *
 * Production never re-verifies its own receipt bundles (operators verify exported bundles
 * out-of-band), so this lives under `tests/helpers/` and reuses the production digest and
 * signing-envelope primitives so tests prove the exported bytes round-trip.
 */
import { createHmac, timingSafeEqual, verify as cryptoVerify } from 'node:crypto'
import type { KeyLike, KeyObject } from 'node:crypto'
import type { CausalEdgeKind, ReplayMode } from '../../src/server/composite-receipt.ts'
import { canonicalJson } from '../../src/server/core/json/canonical-json.ts'
import {
  compositeRecordDigest,
  recordDigest,
  sha256Hex,
} from '../../src/server/app/export/receipt-export-common.ts'
import { isPortableCompositeReceiptRecord } from '../../src/server/app/export/receipt-export-composite.ts'
import {
  loadOrCreateReceiptSigningKeyPair,
  payloadSigningBytes,
} from '../../src/server/app/export/receipt-export-signing.ts'
import type {
  ReceiptBundleAlgorithm,
  SignedProofReceiptBundle,
} from '../../src/server/app/export/receipt-export-types.ts'
import type { Store } from '../../src/server/store.ts'
import { isKnownCompositeVerdict } from '../../src/shared/composite-retest-meta.ts'

/** Exhaustive over the production unions: a new edge kind or replay mode is a compile error here until listed. */
const EDGE_KINDS: Readonly<Record<CausalEdgeKind, true>> = {
  value_binding: true,
  derived_crypto_binding: true,
  state_transition_binding: true,
  async_pivot_binding: true,
}
const REPLAY_MODE_SET: Readonly<Record<ReplayMode, true>> = {
  fresh_clean_replay: true,
  one_shot_transcript: true,
}
const VALID_EDGE_KINDS = new Set<string>(Object.keys(EDGE_KINDS))
const VALID_REPLAY_MODES = new Set<string>(Object.keys(REPLAY_MODE_SET))

export interface ReceiptBundleVerifyOptions {
  algorithm?: ReceiptBundleAlgorithm
  secret?: string | Buffer
  publicKey?: KeyLike | string | Buffer
}

export interface VerifyProofReceiptBundleResult {
  valid: boolean
  reason?: string
  verifiedRecords: number
  verifiedCompositeRecords?: number
}

/** Return the workspace's Ed25519 public key for verifying default-signed receipt bundles. */
export function getReceiptSigningPublicKey(storage: Store): KeyObject {
  return loadOrCreateReceiptSigningKeyPair(storage).publicKey
}

/**
 * Independently verify a portable `SignedProofReceiptBundle` — checks every single-hop and
 * composite record SHA-256, the bundle payload SHA-256, and the cryptographic signature
 * (HMAC-SHA256 or Ed25519).
 */
export function verifyProofReceiptBundle(
  bundle: unknown,
  options: ReceiptBundleVerifyOptions,
): VerifyProofReceiptBundleResult {
  if (!bundle || typeof bundle !== 'object') {
    return { valid: false, reason: 'Receipt bundle must be a JSON object.', verifiedRecords: 0 }
  }
  const candidate = bundle as Partial<SignedProofReceiptBundle>
  if (
    !candidate.payload ||
    typeof candidate.payload !== 'object' ||
    candidate.payload.schemaVersion !== 1 ||
    !Array.isArray(candidate.payload.records) ||
    typeof candidate.payloadSha256 !== 'string' ||
    typeof candidate.signature !== 'string' ||
    (candidate.keyId !== undefined && typeof candidate.keyId !== 'string') ||
    (candidate.algorithm !== 'hmac-sha256' && candidate.algorithm !== 'ed25519')
  ) {
    return { valid: false, reason: 'Receipt bundle is malformed.', verifiedRecords: 0 }
  }
  if (
    typeof candidate.payload.receiptCount !== 'number' ||
    !Number.isInteger(candidate.payload.receiptCount) ||
    candidate.payload.receiptCount !== candidate.payload.records.length
  ) {
    return {
      valid: false,
      reason: `Bundle receiptCount (${String(candidate.payload.receiptCount)}) does not match records.length (${candidate.payload.records.length}).`,
      verifiedRecords: 0,
    }
  }
  if (options.algorithm && candidate.algorithm !== options.algorithm) {
    return {
      valid: false,
      reason: `Bundle algorithm "${candidate.algorithm}" does not match expected "${options.algorithm}".`,
      verifiedRecords: 0,
    }
  }

  const computedPayloadHash = sha256Hex(canonicalJson(candidate.payload))
  if (computedPayloadHash !== candidate.payloadSha256) {
    return {
      valid: false,
      reason: 'Bundle payload SHA-256 mismatch (payload was modified).',
      verifiedRecords: 0,
    }
  }

  for (const rec of candidate.payload.records) {
    const { recordSha256, ...rest } = rec
    const expectedRecHash = recordDigest(rest)
    if (expectedRecHash !== recordSha256) {
      return {
        valid: false,
        reason: `Record SHA-256 mismatch for finding ${rec.findingId}.`,
        verifiedRecords: 0,
      }
    }
  }

  const rawComposites = candidate.payload.compositeReceipts
  if (rawComposites !== undefined) {
    if (!Array.isArray(rawComposites)) {
      return { valid: false, reason: 'Composite receipts field is malformed.', verifiedRecords: 0 }
    }
    for (const comp of rawComposites) {
      if (!isPortableCompositeReceiptRecord(comp) || !VALID_REPLAY_MODES.has(comp.replayMode)) {
        return {
          valid: false,
          reason: 'Composite receipt record is malformed.',
          verifiedRecords: 0,
        }
      }
      if (
        comp.compositeVerdict !== undefined &&
        comp.compositeVerdict !== null &&
        !isKnownCompositeVerdict(comp.compositeVerdict)
      ) {
        return {
          valid: false,
          reason: `Composite receipt ${comp.chainId} contains an invalid compositeVerdict.`,
          verifiedRecords: 0,
        }
      }
      for (const edge of comp.causalEdges) {
        if (!edge || typeof edge !== 'object' || !VALID_EDGE_KINDS.has(edge.kind)) {
          return {
            valid: false,
            reason: `Composite receipt ${comp.chainId} contains an invalid causal edge kind.`,
            verifiedRecords: 0,
          }
        }
      }
      const { recordSha256, ...rest } = comp
      const expectedCompHash = compositeRecordDigest(rest)
      if (expectedCompHash !== recordSha256) {
        return {
          valid: false,
          reason: `Composite receipt SHA-256 mismatch for chain ${comp.chainId}.`,
          verifiedRecords: 0,
        }
      }
    }
  }

  const providedSig = Buffer.from(candidate.signature, 'base64url')
  if (providedSig.length === 0) {
    return { valid: false, reason: 'Bundle signature is empty.', verifiedRecords: 0 }
  }
  const bytes = payloadSigningBytes(candidate.payload, candidate.payloadSha256, {
    algorithm: candidate.algorithm,
    keyId: candidate.keyId ?? null,
  })
  if (candidate.algorithm === 'hmac-sha256') {
    if (!options.secret) {
      return {
        valid: false,
        reason: 'HMAC secret is required to verify receipt bundle.',
        verifiedRecords: 0,
      }
    }
    const expectedSig = createHmac('sha256', options.secret).update(bytes).digest()
    if (expectedSig.length !== providedSig.length || !timingSafeEqual(expectedSig, providedSig)) {
      return {
        valid: false,
        reason: 'Bundle HMAC signature verification failed.',
        verifiedRecords: 0,
      }
    }
  } else {
    if (!options.publicKey) {
      return {
        valid: false,
        reason: 'Ed25519 public key is required to verify receipt bundle.',
        verifiedRecords: 0,
      }
    }
    let ok = false
    try {
      ok = cryptoVerify(null, bytes, options.publicKey, providedSig)
    } catch {
      ok = false
    }
    if (!ok) {
      return {
        valid: false,
        reason: 'Bundle Ed25519 signature verification failed.',
        verifiedRecords: 0,
      }
    }
  }

  return rawComposites !== undefined
    ? {
        valid: true,
        verifiedRecords: candidate.payload.records.length,
        verifiedCompositeRecords: rawComposites.length,
      }
    : { valid: true, verifiedRecords: candidate.payload.records.length }
}
