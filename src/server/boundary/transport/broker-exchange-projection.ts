/**
 * Request-broker exchange-projection layer: response jar + CSRF capture, raw-body capture, and the redacted
 * `BrokerExchangeResult` projection (secret matches, wire custody, arm identity, jar lineage).
 *
 * Split out of `broker-exchange-stages.ts` (behavior-preserving); `BrokerExchangeStagesBase` is the only subclass.
 */
import { randomUUID } from 'node:crypto'
import {
  attestVaultCookieSameSite,
  VaultCookieReissueLedger,
} from './broker-vault-cookie-samesite.ts'
import { type NamedSecret, redact, redactHeaders } from '../../redact.ts'
import { projectRedactedPath } from '../../core/redact/redact-path-projection.ts'
import { freezeHostArmIdentity, type HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import { splitResponseCookies } from './broker-token-alone.ts'
import {
  companionRequestOf,
  isUnnamedAnswer,
  splitRenewalProofSetCookies,
} from './broker-renewal-proof.ts'
import { bodyPreviewLimit } from './wire-helpers.ts'
import {
  brokerTrailerProjection,
  capturedBodyText,
  emitBinaryCustodyEvents,
  projectResponseBodyCustody,
  readCompleteBrokerBody,
  responseBodyCaptureProjection,
} from './broker-response-custody.ts'
import {
  emitRequestBinaryCustodyEvent,
  projectRequestBinaryCustody,
} from './broker-request-custody.ts'
import { clipWireHeaders } from '../egress/wire-header-value.ts'
import { attestWireCustody, projectRequestBody } from './broker-wire-custody.ts'
import { type HopWireAuthInput, projectHopWireAuth } from './broker-arm-identity.ts'
import { personaVerifyPathOn } from '../custody/persona-verify-path.ts'
import { personaRequestOf } from './renewed-cookie-lineage.ts'
import { projectWireFraming } from './broker-wire-framing.ts'
import { scrubOutboundRequestPlane } from './broker-outbound-request-plane.ts'
import { rawRequestCookieCustodyOf } from './broker-exact-wire-view.ts'
import { projectBrokerSseCapture } from './broker-sse-projection.ts'
import { redactWithCrossPersonaWitness } from './broker-cross-persona-witness.ts'
import { computeCredentialFingerprint } from './credential-fingerprint.ts'
import { parseSetCookies } from './broker-helpers.ts'
import { parseSetCookieHeaderEntries } from './broker-jar.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  brokerHeaderFields,
  collectExchangeSecretMatches,
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
  normalizeRunKey,
} from './broker-types.ts'
import { vaultWritesOf } from './broker-jar-vault-write.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import {
  captureJarCookiesAndCsrf,
  discardedCookieSecrets,
  type JarCaptureOpts,
} from './broker-exchange-cookie-stage.ts'
import type { Grant } from './broker.ts'
import { VAULT_SECRET_CARRIED_EVENT, vaultSecretAbsentFrom } from './broker-redeemed-admission.ts'
import { targetCopyOf } from './broker-redeemed-tokens.ts'
import { withheldPersonaHeaders } from './broker-document-navigation.ts'
import type { RedirectOutcome } from './broker-redirect-outcome.ts'
import { forkHopSessionOf } from './broker-fork-session.ts'
import type { CsrfWireCarriers } from './broker-csrf-wire-binding.ts'
import type { JarLineage, WireCsrfBinding } from '../../core/ports/kernel-host-ports.ts'
import { type BrokerJarLineageGap, mintJarLineage } from './broker-jar-incarnation.ts'
import {
  BrokerExchangeHopCustodyBase,
  type ExchangeHopState,
} from './broker-exchange-hop-custody.ts'

/** Storage event: a persona exchange's session-jar lineage is unattested (its broker-stated `JarLineageGap`). */
const JAR_LINEAGE_UNATTESTED_EVENT = 'broker.jar_lineage.unattested'

/** Exchange-projection layer of `RequestBroker` (jar/CSRF capture + redacted result projection). */
export abstract class BrokerExchangeProjectionBase extends BrokerExchangeHopCustodyBase {
  /** EXP-B3A: run-wide persona cookie re-issues (read by the vault `SameSite` attestation). */
  private readonly vaultCookieReissues = new VaultCookieReissueLedger()

  /** Per-run cleanup also releases the run's vault cookie re-issues (the broker outlives runs). */
  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.vaultCookieReissues.disposeRun(normalizeRunKey(runId))
  }

  /** Capture response Set-Cookie / CSRF sources into the session jar (retired/transient values are redacted). */
  protected captureExchangeJar(
    s: ExchangeHopState,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    body: string | Buffer | undefined,
  ): void {
    // Asked with some of its cookies left out, the app may answer as to a new visitor: the jar keeps the session it has.
    if (isUnnamedAnswer(s.companionProof, s.response)) {
      s.extraSecrets.push(...discardedCookieSecrets(s.response, s.url))
      return
    }
    // DJ-RCP S2 (CE-22): the persona's `principalEpoch` already moved at this hop's wire settle on ANY `Set-Cookie`
    // (`stampHopJarLineage`), jar-less and `frozen_jar` hops included; a cut raw line leaves the jar state unattested.
    if (s.response.setCookieLineTruncated === true) s.lineage.gap('header_truncated')
    const holder = s.replaceableLogin?.persona
    if (holder) {
      const issued = parseSetCookieHeaderEntries(s.response.headers, s.url).map(i => ({
        name: i.entry.cookie.name,
        value: i.action === 'delete' ? '' : i.entry.cookie.value,
        sameSite: i.entry.cookie.sameSite,
      }))
      const records = holder.session?.bundle?.cookies
      this.vaultCookieReissues.note(s.telemetryRunId ?? 'default', holder.handle, records, issued)
    }
    if (s.discardResponseCookies) {
      s.extraSecrets.push(...discardedCookieSecrets(s.response, s.url))
      return
    }
    // A baseline page that refused the persona may hand it a visitor's cookie: its jar keeps the session it has.
    if (s.identityBaseline && s.includePersona && !isHttp2xxStatus(s.response.status)) {
      s.extraSecrets.push(...discardedCookieSecrets(s.response, s.url))
      return
    }
    if (s.jar) {
      const opts: JarCaptureOpts = {
        storage: this.options.storage ?? grant.storage,
        wasMutating: this.isMutatingMethod(method, typeof body === 'string' ? body : undefined),
        ...{ retiredSecrets: [], transientSecrets: [] },
      }
      const only = s.renewalProofOnlyCookies
      // A proof hop's answer brings no anti-forgery token either: neither its body nor its other headers are read.
      const captured =
        only === null
          ? {
              mediaType: s.obs.mediaType,
              text: capturedBodyText(readCompleteBrokerBody(s.response)),
            }
          : { mediaType: '', text: '' }
      const host = this.jarCaptureHost()
      const { jar, url, vaultCookies } = s
      const { headers, status } = s.response
      const { stored, refused } =
        only === null
          ? splitResponseCookies(s.crossSite, headers, url)
          : splitRenewalProofSetCookies(only, status, headers, url)
      s.extraSecrets.push(...discardedCookieSecrets({ headers: refused }, url))
      const response = { ...s.response, headers: stored }
      const writes = vaultWritesOf(s)
      captureJarCookiesAndCsrf(host, jar, url, response, captured, vaultCookies, writes, opts)
      s.extraSecrets.push(...opts.retiredSecrets, ...opts.transientSecrets)
    }
  }

  /** Capture the pre-redaction response body. */
  protected scanExchangeSecondOrder(s: ExchangeHopState, _req: BrokerHttpRequest, _g: Grant): void {
    s.rawBody = capturedBodyText(readCompleteBrokerBody(s.response))
  }

  /** COUNCIL-ARM-IDENTITY W1 (E1): the current hop's wire-auth / arm identity input (its own sent bytes). */
  protected hopWireAuthInput(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    method: string,
    secrets: readonly NamedSecret[],
  ): HopWireAuthInput {
    const personaHandle = s.personaHandle
    return {
      ...{ s, req, secrets, rawResponseHeaders: s.response.headers },
      // A followed hop that still writes re-sends the exchange's own body; one that dropped it is a `GET`.
      request: s.companionProof
        ? companionRequestOf(s.companionProof, s.response)
        : s.identityBaseline
          ? { kind: 'identity_baseline', isOwnPage: asksOwnVerifyPage(s, req, grant) }
          : personaRequestOf(method, s.wireRequestBody, req.roundMints ?? []),
      nowMs: this.now(),
      tenant: personaHandle ? (grant.personas?.get(personaHandle)?.tenantRef ?? null) : null,
      headerProfile: this.transportConfig.headerProfile,
    }
  }

  /**
   * Whether no hop of the exchange carried a persona vault secret on any carrier (`vaultSecretAbsentFrom`). A persona's
   * own request always reads `false`: its credential may ride a jar rotation the vault no longer spells.
   */
  private attestVaultSecretAbsent(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    redirectPaths: readonly string[],
  ): boolean {
    if (s.includePersona) return false
    const absent = vaultSecretAbsentFrom(
      {
        headers: { ...req.headers, ...s.outboundHeaders },
        urls: [
          new URL(req.pathAndQuery, s.url),
          s.url,
          ...redirectPaths.map(path => new URL(path, s.url)),
        ],
        body: s.wireRequestBody,
      },
      this.personaVaultValues(req, grant),
    )
    const runKey = this.resolveScopeRunKey(req, grant)
    if (!absent)
      (this.options.storage ?? grant.storage)?.event(
        runKey === 'default' ? null : runKey,
        VAULT_SECRET_CARRIED_EVENT,
        'An anonymous request carried a persona vault secret, or a body the host cannot read.',
        { runId: runKey },
      )
    return absent
  }

  /**
   * Project the redacted `BrokerExchangeResult`. Structural evidence must be captured from the
   * pre-redaction bytes: redaction is correct for logs/LLMs but erases what a disclosure verifier
   * needs. Only bounded fingerprints leave this scope; raw values stay in memory for the scan.
   */
  protected projectExchangeResult(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hops: {
      /** The method the final hop sent. */
      method: string
      redirectOrigins: string[]
      redirectPaths: readonly string[]
      redirectOutcome: RedirectOutcome
      injectedCsrfHeaderName?: string | undefined
      /** Broker-observed CSRF carriers of the exchange (`broker-csrf-wire-binding.ts`). */
      csrfCarriers: CsrfWireCarriers
      /** ABN R6: the final hop's CSRF wire binding, stamped before `scrubOutboundRequestPlane` redacts it. */
      csrfWireBinding: WireCsrfBinding | null
      /** COUNCIL-ARM-IDENTITY W1: each earlier followed hop's own arm identity (`mintRedirectHopArmIdentity`). */
      redirectHopArmIdentities: readonly Readonly<HostArmIdentity>[]
    },
  ): BrokerExchangeResult {
    const { response, url, personaHandle, outboundHeaders, obs } = s
    const { derivedJws } = s.prepared
    // An app that echoes its `Authorization` header would hand the persona's claims to every reader of the body.
    const maskJws = (text: string): string => derivedJws?.mask(text) ?? text
    const rawBody = maskJws(s.rawBody)
    // A made-up account is nobody: its exchange names no persona and attests no persona credential.
    const isNobody = s.isMadeUpTwin
    const vaultCookieSameSite = attestVaultCookieSameSite({
      vaultCookieNames: s.wireCredentialProvenance.vaultCookieNames,
      vaultCookies: s.vaultCookies,
      records: personaHandle
        ? grant.personas?.get(personaHandle)?.session?.bundle?.cookies
        : undefined,
      jarCookies: [...(s.jar?.cookies.values() ?? [])].map(entry => entry.cookie),
      reissued: personaHandle
        ? this.vaultCookieReissues.reissued(s.telemetryRunId ?? 'default', personaHandle)
        : new Set(),
    })
    if (vaultCookieSameSite)
      s.wireCredentialProvenance = { ...s.wireCredentialProvenance, vaultCookieSameSite }
    const runKey = this.resolveScopeRunKey(req, grant)
    const effectiveSecrets: NamedSecret[] = [
      ...s.secrets,
      ...this.getRegisteredSecrets(runKey),
      ...s.extraSecrets,
    ]
    const responsePlane = clipWireHeaders(response.headers)
    const rawResponseHeaders = Object.fromEntries(
      Object.entries(responsePlane.headers).map(([name, value]) => [name, maskJws(value)]),
    )
    this.observeEphemeralResponseTokens({
      req,
      grant,
      url,
      status: response.status,
      rawResponseHeaders,
      rawBody,
      mediaType: obs.mediaType,
      includePersona: s.includePersona,
      personaHandle,
      effectiveSecrets,
    })
    if (req.onRawResponse) {
      try {
        req.onRawResponse({
          body: rawBody,
          rawBytes: response.rawBytes ?? Buffer.from(rawBody, 'utf8'),
          bodyTruncated: response.bodyTruncated === true,
          ...(response.wholeBytes !== undefined ? { wholeBytes: response.wholeBytes } : {}),
          headers: { ...rawResponseHeaders },
          redactionSecrets: [...effectiveSecrets],
          ...rawCookieField(s, req),
        })
      } catch {
        /* host hook must never abort exchange */
      }
    }
    const secretMatches = collectExchangeSecretMatches(
      rawBody,
      rawResponseHeaders,
      effectiveSecrets,
    )
    const safeBody = redactWithCrossPersonaWitness(
      rawBody,
      effectiveSecrets,
      {
        handles: grant.personas?.keys() ?? [],
        ownHandle: s.includePersona ? (personaHandle ?? null) : null,
      },
      response.bodyTruncated === true,
    )
    const bodyBytes = response.bodyBytes ?? Buffer.byteLength(rawBody)
    const canaries = [
      ...(req.roundMints ?? []),
      ...[...(grant.personas?.values() ?? [])].flatMap(p => p.canaryMarkers ?? []),
    ]
    const custody = projectResponseBodyCustody(response.rawBytes, {
      rawBody,
      safeBody,
      effectiveSecrets,
      canaries,
      clipped: response.bodyTruncated === true,
    })
    const store = this.options.storage ?? grant.storage
    emitBinaryCustodyEvents(store, runKey, custody, bodyBytes)
    const requestBinaryCustody = projectRequestBinaryCustody(
      {
        hasParts: (req.multipartParts?.length ?? 0) > 0,
        body: s.wireRequestBody,
        headers: outboundHeaders,
      },
      effectiveSecrets,
      canaries,
    )
    emitRequestBinaryCustodyEvent(store, runKey, requestBinaryCustody)
    const wire = attestWireCustody(store, runKey, {
      outboundHeaders,
      attestedHeaderNames: s.wireCredentialProvenance.vaultHeaderNames,
      rawResponseHeaders: response.headers,
      rawBody,
    })
    const hopInput = this.hopWireAuthInput(s, req, grant, hops.method, effectiveSecrets)
    // COUNCIL-ARM-IDENTITY W1 (E1): the pre-redaction wire-auth atoms + the arm identity minted from them.
    const { wireAuth: projected, armIdentity: hopIdentity } = projectHopWireAuth(
      this.wireAuthCustody,
      store,
      runKey,
      hopInput,
      hops.redirectHopArmIdentities,
    )
    const armIdentity = isNobody
      ? freezeHostArmIdentity({ kind: 'unattested', reason: 'ambiguous_source' })
      : hopIdentity
    const speaker: ExchangeHopState = isNobody
      ? {
          ...{ ...s, includePersona: false, personaHandle: undefined },
          wireCredentialProvenance: { ...s.wireCredentialProvenance, personaHandle: null },
        }
      : s
    const vaultSecretAbsent = this.attestVaultSecretAbsent(s, req, grant, hops.redirectPaths)
    const wireAuth = { ...projected, vaultSecretAbsent }
    const answer = {
      ...{ method: hops.method, status: response.status, mediaType: obs.mediaType, body: rawBody },
      isCredentialFree: vaultSecretAbsent && projected.wireCredentialAtoms.length === 0,
    }
    this.appShippedValues.observe(runKey, targetCopyOf(req), answer, grant.personas?.values() ?? [])
    // C100 M2 (E1): every projected exchange lands on the run's ONE HMAC-sealed wire-event axis (secret-free payload).
    const principalCredentialFingerprint = computeCredentialFingerprint(
      outboundHeaders,
      s.wireCredentialProvenance.vaultHeaderNames,
    )
    // Not gated on `includePersona`: a load that lost its only credential no longer speaks for its persona.
    const withheld = withheldPersonaHeaders(req, s.effectivePersona.personaHeaders)
    const sseOpen = {
      log: this.wireEventLogs.logFor(runKey),
      exchangeId: randomUUID(),
      url: projectRedactedPath(`${url.origin}${url.pathname}`, effectiveSecrets),
      status: response.status,
    }
    sseOpen.log.recordHttpExchangeEvent({
      exchangeId: sseOpen.exchangeId,
      method: req.method,
      url: sseOpen.url,
      status: response.status,
      personaHandle: speaker.personaHandle ?? null,
      credentialFingerprint: principalCredentialFingerprint,
    })
    const reqPlane = scrubOutboundRequestPlane({
      outboundHeaders,
      effectiveSecrets,
      injectedCsrfHeaderName: hops.injectedCsrfHeaderName,
      personaHandle: personaHandle ?? null,
      provenance: s.wireCredentialProvenance,
    })
    // The paths below are evidence: `redact()` keeps a signature the kernel compares. Readers that show or join them project
    // them (`projectRedactedPath`), which gives the key the wire event above carries.
    const result: BrokerExchangeResult = {
      origin: s.initialOrigin,
      finalOrigin: url.origin,
      redirectOrigins: hops.redirectOrigins,
      finalPathAndQuery: redact(`${url.pathname}${url.search}`, effectiveSecrets),
      redirectPaths: hops.redirectPaths.map(p => redact(p, effectiveSecrets)),
      redirectOutcome:
        hops.redirectOutcome.kind === 'final'
          ? hops.redirectOutcome
          : {
              ...hops.redirectOutcome,
              refusedTarget: redact(hops.redirectOutcome.refusedTarget, effectiveSecrets),
            },
      method: req.method,
      pathAndQuery: redact(req.pathAndQuery, effectiveSecrets),
      personaHandle: speaker.personaHandle ?? null,
      status: response.status,
      mediaType: obs.mediaType,
      reqHeaders: reqPlane.headers,
      respHeaders: brokerHeaderFields(redactHeaders(rawResponseHeaders, effectiveSecrets)),
      ...brokerTrailerProjection(response.trailers, effectiveSecrets),
      setCookies: parseSetCookies(response.headers),
      bodyPreview: safeBody.slice(0, bodyPreviewLimit),
      body: safeBody,
      bodySha256: custody.bodySha256,
      bodyBytes,
      ...responseBodyCaptureProjection(custody, response.bodyTruncated === true),
      ...(custody.outcome === 'preserved' || custody.outcome === 'masked'
        ? { rawResponseBodyBase64: custody.rawResponseBodyBase64 }
        : {}),
      ...(requestBinaryCustody ? { requestBinaryCustody } : {}),
      ...(response.locationCount !== undefined ? { locationCount: response.locationCount } : {}),
      headerTruncated: response.headerTruncated === true || responsePlane.clippedNames.size > 0,
      reqBody: projectRequestBody(
        s.wireRequestBody,
        effectiveSecrets,
        Math.min(req.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes),
      ),
      durationMs: this.now() - s.started,
      wireCredentialProvenance: speaker.wireCredentialProvenance,
      csrfWireCarriers: hops.csrfCarriers,
      csrfWireBinding: hops.csrfWireBinding,
      ...(reqPlane.credentialFingerprint !== null && !isNobody
        ? { credentialFingerprint: reqPlane.credentialFingerprint }
        : {}),
      principalCredentialFingerprint,
      ...(response.egressIp ? { egressIp: response.egressIp } : {}),
      secretMatches,
      ...(response.tls ? { tls: response.tls } : {}),
      observation: obs,
      ...(s.quiesceStamp ? { originQuiesce: s.quiesceStamp } : {}),
      ...(s.evidenceInvalid ? { evidenceInvalid: s.evidenceInvalid } : {}),
      ...(s.sessionDoubt ? { sessionDoubt: true } : {}),
      ...(withheld.length > 0 ? { withheldPersonaHeaders: withheld } : {}),
      ...(s.personaSession ? { personaSession: s.personaSession } : {}),
      jarLineage: this.mintExchangeJarLineage(speaker, runKey),
      wireFraming: projectWireFraming(this.wireAuthCustody, runKey, hopInput, req),
      ...(s.jarSnapshot ? { jarSnapshot: s.jarSnapshot } : {}),
      ...(derivedJws ? { derivedJws } : {}),
      ...(req.forkDial ? { forkSession: forkHopSessionOf(req.forkDial, speaker) } : {}),
      ...(response.setCookieLineTruncated === true
        ? { responseSetCookieHeaderTruncated: true }
        : {}),
      ...projectBrokerSseCapture(store, runKey, response.sseCapture, effectiveSecrets, sseOpen),
      ...wire,
      wireAuth,
      armIdentity,
    }
    // DJ-RCP S2: a persona exchange the broker could not attest names its gap on the run log (truncation telemetry).
    const lineage = result.jarLineage
    if (lineage?.kind === 'unattested' && lineage.reason !== 'no_persona')
      store?.event(
        runKey === 'default' ? null : runKey,
        JAR_LINEAGE_UNATTESTED_EVENT,
        'Jar lineage unattested.',
        {
          reason: lineage.reason,
        },
      )
    return result
  }

  /** DJ-RCP S2: the exchange's sealed jar lineage (a typed gap whenever the broker cannot attest it). */
  private mintExchangeJarLineage(s: ExchangeHopState, runKey: string): JarLineage {
    const prov = s.wireCredentialProvenance
    const gap = (reason: BrokerJarLineageGap): JarLineage => mintJarLineage({ kind: 'gap', reason })
    if (!s.includePersona || !s.personaHandle) return gap('no_persona')
    if (!s.jar) return gap('no_jar')
    if (prov.authMutated) return gap('auth_mutated')
    if (prov.callerAuthHeaderNames.length > 0) return gap('caller_credential')
    return s.lineage.mint(this.lineageRegistry, runKey, s.personaHandle, s.jar)
  }
}

/** Whether an identity baseline read asks the page its own persona's sign-in is checked on. */
function asksOwnVerifyPage(s: ExchangeHopState, req: BrokerHttpRequest, grant: Grant): boolean {
  const persona = s.personaHandle ? grant.personas?.get(s.personaHandle) : undefined
  return personaVerifyPathOn(persona, s.initialOrigin) === req.pathAndQuery
}

/** DJ-AFL S3b: the `onRawResponse` raw `Cookie` field, captured before `scrubOutboundRequestPlane` (`{}`: none). */
function rawCookieField(
  s: ExchangeHopState,
  req: BrokerHttpRequest,
): { readonly requestCookie?: string | null } {
  const requestCookie = rawRequestCookieCustodyOf({
    req,
    includePersona: s.includePersona,
    vaultCookieNames: s.wireCredentialProvenance.vaultCookieNames,
    outboundHeaders: s.outboundHeaders,
  })
  return requestCookie === undefined ? {} : { requestCookie }
}
