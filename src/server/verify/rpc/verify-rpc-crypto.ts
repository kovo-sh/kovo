/**
 * Host-custody crypto derivations (`crypto.hmacSign` / `crypto.hash` / `crypto.jwtSign`) of the
 * `VerifyRpcServer` class chain.
 */
import { createHash, randomBytes } from 'node:crypto'
import {
  computeNonSecretLiteralHmac,
  consumeRunSealBudget,
  hostHashDerive,
} from '../../boundary/custody/derived.ts'
import type {
  HostHashAlg,
  HostHmacAlg,
  HostHmacEncoding,
  HostJwtAlg,
} from '../../boundary/custody/derived.ts'
import type { HostCryptoAttestation } from '../../composite-receipt.ts'
import { asRecord } from '../../verify-claims.ts'
import { normalizeHashArgs, normalizeHmacSignArgs } from '../../../shared/worker-rpc.ts'
import { VerifyRpcBrowserOobBase } from './verify-rpc-browser-oob.ts'

export abstract class VerifyRpcCryptoBase extends VerifyRpcBrowserOobBase {
  /** Charges the run-scoped seal budget once (explicit run cap, else the safety-budget cap, else the default). */
  private chargeRunSealBudget(): void {
    const maxPerRun = this.options.maxSealsPerRun ?? this.options.safetyBudgets?.maxSealsPerRun
    consumeRunSealBudget(
      this.options.runId,
      undefined,
      maxPerRun !== undefined ? { maxPerRun } : {},
    )
  }

  protected handleCryptoHmacSign(args: Record<string, unknown>, nonce: string): unknown {
    // Canonical alias/enum parsing (shared contract); malformed args fail closed before any budget is charged.
    const normalized = normalizeHmacSignArgs(args),
      { payload } = normalized,
      alg: HostHmacAlg = normalized.alg,
      encoding: HostHmacEncoding = normalized.encoding
    // R2-C-4: Charge run-scoped seal budget for every HMAC signing request.
    this.chargeRunSealBudget()

    if (normalized.keySource === 'literal') {
      const lit = computeNonSecretLiteralHmac({
        literalKey: normalized.literalKey,
        payload,
        alg,
        encoding,
        isRedacted: v => this.scrub(v) !== v,
        vault: this.capabilityVault,
      })
      const ts = this.nextHostTimestampMs()
      const record = this.transcript.record({
        op: 'crypto',
        startedAt: ts,
        durationMs: 0,
        request: {
          origin: this.options.targetOrigins?.[0] ?? '',
          method: 'HMAC_SIGN',
          pathAndQuery: `/crypto/hmac/${alg}`,
          headers: {},
          bodyBytes: Buffer.byteLength(payload),
          bodySha256: lit.payloadDigest,
          personaHandle: null,
          sessionRole: 'probe',
          actorRoleLabel: null,
          nonce,
        },
        artifact: { kind: 'crypto', alg, artifactDigest: lit.signatureDigest },
      })
      return this.scrubRecord({
        exchangeId: record.exchangeId,
        signature: lit.signature,
        literalKeyUsed: true,
        attestation: {
          alg,
          encoding,
          payloadDigest: lit.payloadDigest,
          runId: this.capabilityVault.runId,
          timestampMs: ts,
        },
      })
    }

    // R2-C-4: Sealed capability custody path — enforce key entropy floor and return ONLY an opaque derived handle (NEVER raw HMAC output!).
    const { secretHandle } = normalized,
      slotArgs = this.resolveDerivedSlotArgs(args, secretHandle, 'hmac'),
      signed = this.capabilityVault.hostHmacSign({
        secretHandle,
        payload,
        alg,
        encoding,
        runId: this.capabilityVault.runId,
        ...slotArgs.sealArgs,
        sealOutput: true,
        enforceKeyEntropy: true,
      })
    const derivedHandle = signed.derivedHandle!,
      { exchangeId, ts } = this.recordDerivedCrypto({
        method: 'HMAC_SIGN',
        pathAndQuery: `/crypto/hmac/${alg}`,
        derivedFromCapabilityId: signed.attestation.derivedFromCapabilityId,
        derivedHandle,
        alg: signed.attestation.alg,
        artifactDigest: signed.attestation.signatureDigest,
        wireLiteral: signed.signature,
        bodyBytes: Buffer.byteLength(payload),
        bodySha256: signed.attestation.payloadDigest,
        nonce,
        reservedHandle: slotArgs.reservedHandle,
      })
    const {
      sourceSecretDigest: _omitSrc,
      signatureDigest: _omitSig,
      ...publicAtt
    } = signed.attestation
    return this.scrubRecord({
      exchangeId,
      derivedHandle,
      handle: derivedHandle,
      attestation: { ...publicAtt, derivedCapabilityId: derivedHandle, timestampMs: ts },
    })
  }

  /** `crypto.hash`: digest a sealed capability host-side (fail-closed on redaction placeholders/literals/unknown handles), seal it, and attest it exactly like `crypto.hmacSign`. */ protected handleCryptoHash(
    args: Record<string, unknown>,
    nonce: string,
  ): unknown {
    // Canonical alias/enum/affix parsing (shared contract); malformed args fail closed before any budget is charged.
    const normalized = normalizeHashArgs(args),
      { inputHandle, prefix, suffix } = normalized,
      alg: HostHashAlg = normalized.alg,
      encoding: HostHmacEncoding = normalized.encoding
    const affixes = {
      ...(prefix !== undefined ? { prefix } : {}),
      ...(suffix !== undefined ? { suffix } : {}),
    }
    // R2-C-4: Charge the run-scoped seal budget only for live sealed inputs (rejected placeholders/literals/unknown handles fail closed without burning budget).
    if (this.capabilityVault.hasActive(inputHandle)) this.chargeRunSealBudget()
    const slotArgs = this.resolveDerivedSlotArgs(args, inputHandle, 'hash'),
      derived = hostHashDerive(
        {
          inputHandle,
          alg,
          encoding,
          ...affixes,
          runId: this.capabilityVault.runId,
          ...slotArgs.sealArgs,
        },
        this.capabilityVault,
      )
    const { derivedHandle, attestation: att } = derived,
      { exchangeId, ts } = this.recordDerivedCrypto({
        method: 'HASH',
        pathAndQuery: `/crypto/hash/${att.alg}`,
        derivedFromCapabilityId: att.derivedFromCapabilityId,
        derivedHandle,
        alg: att.alg,
        artifactDigest: att.digestSha256,
        wireLiteral: derived.digest,
        bodyBytes: 0,
        bodySha256: att.affixDigest,
        nonce,
        reservedHandle: slotArgs.reservedHandle,
      })
    const out = this.scrubRecord({
      exchangeId,
      attestationId: exchangeId,
      handle: derivedHandle,
      derivedHandle,
      alg: att.alg,
      encoding: att.encoding,
      derivedFromCapabilityId: att.derivedFromCapabilityId,
      attestation: {
        derivedFromCapabilityId: att.derivedFromCapabilityId,
        derivedCapabilityId: derivedHandle,
        alg: att.alg,
        encoding: att.encoding,
        runId: att.runId,
        timestampMs: ts,
      },
    })
    return { ...out, digest: derived.digest } // one-way digest returned verbatim (also sealed, so echoes elsewhere stay redacted); the cap:... handle is the custody-preserving carrier
  }

  /** Shared hop/slot/ttl/origin seal args for sealed crypto derivations (hmac/hash); callers charge the seal budget. */ protected resolveDerivedSlotArgs(
    args: Record<string, unknown>,
    sourceHandle: string,
    slotPrefix: string,
  ): {
    sealArgs: {
      hopReceiptId?: string
      slot: string
      ttlMs?: number | null
      allowedOrigins?: string[]
    }
    reservedHandle: string | null
  } {
    const ttlMs =
        args.ttlMs === null ? null : typeof args.ttlMs === 'number' ? args.ttlMs : undefined,
      allowedOrigins = Array.isArray(args.allowedOrigins)
        ? args.allowedOrigins.filter(
            (v): v is string => typeof v === 'string' && v.trim().length > 0,
          )
        : undefined
    const requestedHopId =
        typeof args.hopReceiptId === 'string' && args.hopReceiptId.trim()
          ? args.hopReceiptId.trim()
          : undefined,
      requestedSlot =
        typeof args.slot === 'string' && args.slot.trim() ? args.slot.trim() : undefined
    const effectiveHopId =
        requestedHopId ?? this.capabilityVault.getMeta(sourceHandle)?.hopReceiptId,
      slot =
        requestedSlot && effectiveHopId
          ? this.resolveImmutableSlot(effectiveHopId, requestedSlot)
          : (requestedSlot ?? `${slotPrefix}_${randomBytes(6).toString('hex')}`)
    return {
      sealArgs: {
        ...(requestedHopId ? { hopReceiptId: requestedHopId } : {}),
        slot,
        ...(ttlMs !== undefined ? { ttlMs } : {}),
        ...(allowedOrigins?.length ? { allowedOrigins } : {}),
      },
      reservedHandle:
        requestedSlot && effectiveHopId ? `cap:hop_${effectiveHopId}:${requestedSlot}` : null,
    }
  }

  /** Shared host bookkeeping for sealed crypto derivations: attestation maps (handle + wire literal), signed transcript record, and provenance. */ protected recordDerivedCrypto(i: {
    method: string
    pathAndQuery: string
    derivedFromCapabilityId: string
    derivedHandle: string
    alg: string
    artifactDigest: string
    wireLiteral: string
    bodyBytes: number
    bodySha256: string
    nonce: string
    reservedHandle: string | null
  }): { exchangeId: string; ts: number } {
    if (i.reservedHandle) this.sessionSealedHandles.add(i.reservedHandle)
    this.sessionSealedHandles.add(i.derivedHandle)
    const ts = this.nextHostTimestampMs(),
      hostAttestation: HostCryptoAttestation = {
        derivedFromCapabilityId: i.derivedFromCapabilityId,
        derivedCapabilityId: i.derivedHandle,
        alg: i.alg,
        artifactDigest: i.artifactDigest,
        timestampMs: ts,
      }
    this.jwtDerivations.set(i.derivedHandle, hostAttestation)
    this.hmacDerivations.set(i.wireLiteral, hostAttestation)
    const opaqueHandleDigest = createHash('sha256')
        .update(`${this.compositeSigningKey}:${i.derivedHandle}`)
        .digest('hex'),
      record = this.transcript.record({
        op: 'crypto',
        startedAt: ts,
        durationMs: 0,
        request: {
          origin: this.options.targetOrigins?.[0] ?? '',
          method: i.method,
          pathAndQuery: i.pathAndQuery,
          headers: {},
          bodyBytes: i.bodyBytes,
          bodySha256: i.bodySha256,
          personaHandle: null,
          sessionRole: 'probe',
          actorRoleLabel: null,
          derivedFromCapabilityId: i.derivedFromCapabilityId,
          nonce: i.nonce,
        },
        artifact: {
          kind: 'crypto',
          derivedFromCapabilityId: i.derivedFromCapabilityId,
          derivedCapabilityId: i.derivedHandle,
          alg: i.alg,
          artifactDigest: opaqueHandleDigest,
        },
      })
    const prov = this.getOrCreateProvenance(record.exchangeId, ts)
    prov.emittedCapabilities.add(i.derivedHandle)
    prov.cryptoAttestations.push(hostAttestation)
    prov.observedResponseDigests.add(i.artifactDigest)
    prov.cleanSession = true
    return { exchangeId: record.exchangeId, ts }
  }

  protected handleCryptoJwtSign(args: Record<string, unknown>, nonce: string): unknown {
    const secretHandle = typeof args.secretHandle === 'string' ? args.secretHandle.trim() : ''
    if (!secretHandle) throw new Error('crypto.jwtSign requires secretHandle.')
    const claims = asRecord(args.claims)
    if (!claims) throw new Error('crypto.jwtSign requires a plain claims object.')
    const header = args.header !== undefined ? asRecord(args.header) : undefined
    if (args.header !== undefined && !header)
      throw new Error('crypto.jwtSign header must be a plain object.')
    const alg = (
      typeof args.alg === 'string' ? args.alg.trim().toUpperCase() : 'HS256'
    ) as HostJwtAlg
    if (alg !== 'HS256' && alg !== 'HS384' && alg !== 'HS512')
      throw new Error(`Unsupported JWT HMAC alg "${String(alg)}".`)
    if (header?.alg !== undefined && header.alg !== alg)
      throw new Error('JWT header.alg must match options.alg.')
    const ttlMs =
      args.ttlMs === null ? null : typeof args.ttlMs === 'number' ? args.ttlMs : undefined
    const allowedOrigins = Array.isArray(args.allowedOrigins)
      ? args.allowedOrigins.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      : undefined
    const requestedHopId =
      typeof args.hopReceiptId === 'string' && args.hopReceiptId.trim()
        ? args.hopReceiptId.trim()
        : undefined
    const requestedSlot =
      typeof args.slot === 'string' && args.slot.trim() ? args.slot.trim() : undefined
    this.chargeRunSealBudget()
    const sourceMeta = this.capabilityVault.getMeta(secretHandle)
    const effectiveHopId = requestedHopId ?? sourceMeta?.hopReceiptId
    const effectiveSlot =
      requestedSlot && effectiveHopId
        ? this.resolveImmutableSlot(effectiveHopId, requestedSlot)
        : (requestedSlot ?? `jwt_${randomBytes(6).toString('hex')}`)

    const minted = this.capabilityVault.hostJwtSign({
      secretHandle,
      claims,
      ...(header ? { header } : {}),
      alg,
      ...(requestedHopId ? { hopReceiptId: requestedHopId } : {}),
      slot: effectiveSlot,
      ...(ttlMs !== undefined ? { ttlMs } : {}),
      ...(allowedOrigins?.length ? { allowedOrigins } : {}),
      runId: this.capabilityVault.runId,
      enforceKeyEntropy: true,
    })
    if (requestedSlot && effectiveHopId)
      this.sessionSealedHandles.add(`cap:hop_${effectiveHopId}:${requestedSlot}`)
    this.sessionSealedHandles.add(minted.derivedHandle)
    const ts = this.nextHostTimestampMs()
    const hostAttestation: HostCryptoAttestation = {
      derivedFromCapabilityId: minted.attestation.derivedFromCapabilityId,
      derivedCapabilityId: minted.derivedHandle,
      alg: minted.attestation.alg,
      artifactDigest: minted.attestation.tokenDigest,
      timestampMs: ts,
    }
    this.jwtDerivations.set(minted.derivedHandle, hostAttestation)
    const opaqueHandleDigest = createHash('sha256')
      .update(`${this.compositeSigningKey}:${minted.derivedHandle}`)
      .digest('hex')

    const record = this.transcript.record({
      op: 'crypto',
      startedAt: ts,
      durationMs: 0,
      request: {
        origin: this.options.targetOrigins?.[0] ?? '',
        method: 'JWT_SIGN',
        pathAndQuery: `/crypto/jwt/${alg}`,
        headers: {},
        bodyBytes: 0,
        bodySha256: minted.attestation.claimsDigest,
        personaHandle: null,
        sessionRole: 'probe',
        actorRoleLabel: null,
        derivedFromCapabilityId: minted.attestation.derivedFromCapabilityId,
        nonce,
      },
      artifact: {
        kind: 'crypto',
        derivedFromCapabilityId: minted.attestation.derivedFromCapabilityId,
        derivedCapabilityId: minted.derivedHandle,
        alg: minted.attestation.alg,
        artifactDigest: opaqueHandleDigest,
      },
    })
    const prov = this.getOrCreateProvenance(record.exchangeId, ts)
    prov.emittedCapabilities.add(minted.derivedHandle)
    prov.observedResponseDigests.add(minted.attestation.tokenDigest)
    prov.cryptoAttestations.push(hostAttestation)
    prov.cleanSession = true

    const {
      sourceSecretDigest: _omitJwtSrc,
      tokenDigest: _omitJwtTok,
      ...publicJwtAttestation
    } = minted.attestation
    return this.scrubRecord({
      exchangeId: record.exchangeId,
      derivedHandle: minted.derivedHandle,
      attestation: { ...publicJwtAttestation, timestampMs: ts },
    })
  }
}
