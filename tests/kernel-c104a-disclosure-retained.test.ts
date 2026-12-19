/**
 * @kernel
 * C104a W0-E: the `read_disclosure` serialized-substring admission and the `retained_private_read` effect leaf, each on
 * ONE real sealed fact projection. A `>= 128`-bit host secret served inside an audit-log string confirms only when the
 * four Step 4b invariants hold; the owner-visible clean twin (the viewer already reads the secret elsewhere) and a
 * low-entropy secret reject. A revoked credential's byte-identical replay of a private read confirms retention only
 * against a wire-denied anonymous control, an identical document and a same-principal served revocation.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { CAUSAL_EFFECT_REGISTRY } from '../src/server/kernel/causal/effects/generated-effects-index.ts'
import {
  evaluateReadDisclosureEffect,
  type HostSecretMint,
  type ReadDisclosureEffect,
} from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import {
  evaluateRetainedReadEffect,
  type RetainedPrivateReadEffect,
  type RetainedReadEffectResult,
} from '../src/server/kernel/causal/effects/retained-read-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { TYPED_STATE_DELTA_ENTROPY_BAR_BITS } from '../src/server/run-safety-budgets.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const res = (status: number, body: unknown, headers: Record<string, string> = JSON_HDR) => ({
  status,
  responseHeaders: headers,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})
const read = (who: string | null, path: string, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...res(status, body),
})
const write = (
  who: string,
  path: string,
  reqBody: unknown,
  status = 200,
  method = 'PATCH',
): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(reqBody),
  ...res(status, { ok: true }),
})
const truncated = (r: Raw): Raw => ({
  ...r,
  responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' },
})

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
  /** Every non-GET exchange id (the host-declared write group). */
  readonly writes: readonly string[]
}
/** Seals `raws` in host order (`seq` = position) and returns every projected arm. */
function seal(raws: readonly Raw[]): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  assert.equal(p.facts.length, facts.length)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms, writes: facts.filter(f => f.method !== 'GET').map(f => f.exchangeId) }
}

type Result = { readonly ok: boolean; readonly rejectCode?: string; readonly unsat?: object }
/** The first unmet obligation leaf code, or the primitive reason of a primitive miss. */
function rejects(r: Result, reason: string, code = 'causal_effect_unwitnessed') {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat as { readonly code?: string; readonly reason?: string }
  assert.equal(u.code ?? u.reason, reason, JSON.stringify(r.unsat))
}

// ---------------------------------------------------------------------- read_disclosure serialized substring
const HEX = '0123456789abcdef'
/** 32 hex code points: floor(log2(16^32)) = 128 bits, exactly the bar. */
const SECRET = '4b7e0c93d15fa2687e3b9c0d1a5f2e84'
const MINT: HostSecretMint = { mintId: 's-1', alphabet: HEX, length: SECRET.length, value: SECRET }
const CLIENT = '/api/oauth-clients/c-1'
const AUDIT = '/api/audit-log'
const LINE: CodecPath = [
  { kind: 'key', key: 'events' },
  { kind: 'index', index: 0 },
  { kind: 'key', key: 'line' },
]
const auditLine = (secret: string) => `client c-1 updated: client_secret=${secret} by owner`

interface AuditFixture {
  readonly mint?: HostSecretMint
  readonly line?: unknown
  /** Exchanges between the plant and the viewer's readback (reads stay out of the write group). */
  readonly between?: readonly Raw[]
  /** Exchanges after the anonymous control. */
  readonly after?: readonly Raw[]
  /** Host persona labels on the cited arms (`actorPersona`). */
  readonly labeled?: boolean
}
const as = (persona: string | null, r: Raw): Raw =>
  persona === null ? r : { ...r, actorPersona: persona }
/** Viewer audit-log baseline, owner plant, [between], viewer audit-log readback, anonymous read, [after]. */
function auditCase(f: AuditFixture = {}) {
  const between = f.between ?? []
  const secret = (f.mint ?? MINT).value
  const [viewer, owner] = f.labeled === true ? ['viewer', 'owner'] : [null, null]
  const s = seal([
    as(viewer, read('viewer', AUDIT, 200, { events: [{ line: 'client c-1 created by owner' }] })),
    as(owner, write('owner', CLIENT, { client_secret: secret })),
    ...between,
    as(viewer, read('viewer', AUDIT, 200, { events: [{ line: f.line ?? auditLine(secret) }] })),
    read(null, AUDIT, 401, { error: 'login' }),
    ...(f.after ?? []),
  ])
  const at = 2 + between.length
  const exposure = s.arms[at]!
  const effect: ReadDisclosureEffect = {
    kind: 'secret_mint',
    mint: f.mint ?? MINT,
    plant: s.arms[1]!,
    lowBefore: s.arms[0]!,
    exposure,
    fieldPath: LINE,
    anonControl: s.arms[at + 1]!,
    otherWrites: s.writes.filter(id => id !== s.arms[1]!.fact.exchangeId),
  }
  return evaluateReadDisclosureEffect(s.p, exposure, effect)
}
const ownerSettings = (who: string | null, secret = SECRET): Raw =>
  read(who, CLIENT, 200, { id: 'c-1', client_secret: secret })

describe('read_disclosure secret_mint: serialized substring (Step 4b)', () => {
  test('TP: a 128-bit host secret inside another principal-planted audit-log string confirms', () => {
    const r = auditCase()
    assert.deepEqual(r, { ok: true, mode: 'secret_mint', entropyBits: 128, disclosures: 1 })
    // The kernel-local bar mirrors the registered soundness bar (no second literal): exactly the bar confirms.
    assert.equal(r.ok && r.entropyBits, TYPED_STATE_DELTA_ENTROPY_BAR_BITS)
  })

  test('FP: low-entropy secret inside the audit line (124 bits < bar) rejects', () => {
    const value = SECRET.slice(0, 31)
    rejects(
      auditCase({ mint: { ...MINT, length: value.length, value } }),
      'secret_entropy_below_bar',
    )
  })

  test('FP clean twin: the viewer already reads the owner-visible client secret before the audit read', () => {
    rejects(auditCase({ between: [ownerSettings('viewer')] }), 'secret_viewer_already_seen')
  })

  test('FP: the viewer reading the client secret in ANY host order (after the audit read) still vetoes', () => {
    rejects(auditCase({ after: [ownerSettings('viewer')] }), 'secret_viewer_already_seen')
  })

  test('FP: a second session the host labels as the same viewer persona vetoes', () => {
    const relabeled = as('viewer', ownerSettings('viewer-2'))
    rejects(auditCase({ labeled: true, between: [relabeled] }), 'secret_viewer_already_seen')
    // Labeled TP still confirms; unlabeled, the second cookie is another principal (the label carries the veto).
    assert.equal(auditCase({ labeled: true }).ok, true)
    assert.equal(
      auditCase({ labeled: true, between: [as('peer', ownerSettings('viewer-2'))] }).ok,
      true,
    )
  })

  test('FP: the viewer having SENT the secret elsewhere (it already knows it) vetoes', () => {
    const sent = write('viewer', '/api/notes', { body: SECRET }, 200, 'POST')
    const s = auditCase({ after: [sent] })
    rejects(s, 'secret_viewer_already_seen')
  })

  test('FP: an anonymous page showing the secret anywhere in the projection vetoes (unowned, never ruled out)', () => {
    rejects(auditCase({ after: [ownerSettings(null)] }), 'secret_viewer_already_seen')
  })

  test('another principal (the owner) reading its own client secret never vetoes the viewer', () => {
    const r = auditCase({ between: [ownerSettings('owner')] })
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('FP: a number leaf, or a string that only shares a prefix with the secret, never matches', () => {
    rejects(auditCase({ line: 42 }), 'exposure_scalar_mismatch')
    rejects(auditCase({ line: auditLine(SECRET.slice(0, 31)) }), 'exposure_scalar_mismatch')
  })

  test('the exact-match path is unchanged (no substring admission needed)', () => {
    const r = auditCase({ line: SECRET, between: [ownerSettings('owner')] })
    assert.equal(r.ok, true, JSON.stringify(r))
  })
})

// ---------------------------------------------------------------------- R3-05 review corpus pin
const REVIEW_CASE = 'r305-c104a-w0e-substring-viewer-escaped-prior-sight-fp'
interface ReviewExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface ReviewCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly {
    readonly handle: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly ReviewExchange[]
  readonly readDisclosurePin: {
    readonly mint: HostSecretMint
    readonly plant: string
    readonly lowBefore: string
    readonly exposure: string
    readonly anonControl: string
    readonly fieldPath: CodecPath
    readonly priorSight: string
    readonly expectedReason: string
  }
}
const repoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))

/** The corpus exchanges sealed in recorded order (`edit` rewrites one), with the pin's secret_mint effect. */
function corpusCase(c: ReviewCorpus, edit: (ex: ReviewExchange) => ReviewExchange = ex => ex) {
  const headerOf = new Map(c.personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const exchanges = c.exchanges.map(edit)
  const s = seal(
    exchanges.map(ex => ({
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        ...(ex.requestJson === undefined ? {} : JSON_HDR),
        ...(headerOf.get(ex.persona ?? '') ?? {}),
      },
      ...(ex.requestJson === undefined ? {} : { requestBody: JSON.stringify(ex.requestJson) }),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
    })),
  )
  const armOf = (id: string): CustodyArm => {
    const at = exchanges.findIndex(ex => ex.id === id)
    assert.ok(at >= 0, `corpus exchange ${id}`)
    return s.arms[at]!
  }
  const pin = c.readDisclosurePin
  const plant = armOf(pin.plant)
  const effect: ReadDisclosureEffect = {
    kind: 'secret_mint',
    mint: pin.mint,
    plant,
    lowBefore: armOf(pin.lowBefore),
    exposure: armOf(pin.exposure),
    fieldPath: pin.fieldPath,
    anonControl: armOf(pin.anonControl),
    otherWrites: s.writes.filter(id => id !== plant.fact.exchangeId),
  }
  return evaluateReadDisclosureEffect(s.p, effect.exposure, effect)
}

describe(`C104a W0-E R3-05 review: ${REVIEW_CASE} corpus pin`, () => {
  const c = repoJson(`tests/parity/corpus/${REVIEW_CASE}.json`) as ReviewCorpus
  const sig = repoJson(`tests/parity/pin-signatures/${REVIEW_CASE}.json`) as { readonly id: string }
  const pin = c.readDisclosurePin

  test('the case is a rejecting FP pin covering the read_disclosure leaf', () => {
    assert.equal(c.id, REVIEW_CASE)
    assert.equal(sig.id, REVIEW_CASE)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.covers.files.includes('src/server/kernel/causal/effects/read-disclosure-effect.ts'))
    // The near-miss is the substring path: the readback line is longer than the secret, and the prior
    // sight spells the secret only through JSON escapes (no literal secret on its raw wire text).
    const seen = c.exchanges.find(ex => ex.id === pin.priorSight)
    assert.ok(seen && !seen.body.includes(pin.mint.value))
  })

  test('FP: the viewer already reads the secret (JSON-escaped, after the readback) vetoes the substring', () => {
    rejects(corpusCase(c), pin.expectedReason)
    assert.equal(pin.expectedReason, 'secret_viewer_already_seen')
  })

  test('clean twin: the viewer denied the settings read confirms the substring admission', () => {
    const denied = (ex: ReviewExchange): ReviewExchange =>
      ex.id === pin.priorSight ? { ...ex, status: 403, body: '{"error":"forbidden"}' } : ex
    assert.deepEqual(corpusCase(c, denied), {
      ok: true,
      mode: 'secret_mint',
      entropyBits: 128,
      disclosures: 1,
    })
  })
})

// ---------------------------------------------------------------------- retained_private_read
const DOC = '/api/documents/d-7'
const PRIVATE_DOC = { id: 'd-7', title: 'Q3 board memo', body: 'payroll adjustments 3fa1' }
const BODY: CodecPath = [{ kind: 'key', key: 'body' }]
const logout = (who: string, status = 204): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/session/logout',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{}',
  ...res(status, status === 204 ? '' : { ok: true }),
})

interface RetainedFixture {
  readonly served?: Raw
  readonly revocation?: Raw
  readonly between?: readonly Raw[]
  readonly replay?: Raw
  readonly anon?: Raw
  readonly fieldPath?: CodecPath
  readonly probe?: 'replay' | 'served'
}
/** Viewer read, viewer logout, [between], the viewer's replay, an anonymous read of the target. */
function retainedCase(f: RetainedFixture = {}): RetainedReadEffectResult {
  const between = f.between ?? []
  const s = seal([
    f.served ?? read('viewer', DOC, 200, PRIVATE_DOC),
    f.revocation ?? logout('viewer', 200),
    ...between,
    f.replay ?? read('viewer', DOC, 200, PRIVATE_DOC),
    f.anon ?? read(null, DOC, 401, { error: 'unauthenticated' }),
  ])
  const at = 2 + between.length
  const effect: RetainedPrivateReadEffect = {
    served: s.arms[0]!,
    revocation: s.arms[1]!,
    replay: s.arms[at]!,
    anonControl: s.arms[at + 1]!,
    fieldPath: f.fieldPath ?? BODY,
    otherWrites: s.writes.filter(id => id !== s.arms[1]!.fact.exchangeId),
  }
  const probe = f.probe === 'served' ? effect.served : effect.replay
  return evaluateRetainedReadEffect(s.p, probe, effect)
}

describe('retained_private_read', () => {
  test('TP: a revoked credential replays a private read the anonymous control is denied', () => {
    assert.deepEqual(retainedCase(), { ok: true, entropyBits: 0 })
  })

  test('the discovered module is registered dimension-bounded and discharges the same verdict', () => {
    const m = CAUSAL_EFFECT_REGISTRY.retained_private_read
    assert.equal(m.kind, 'retained_private_read')
    assert.equal(m.boundary, 'dimension')
  })

  test('clean twin: the replay after logout is a wire 401', () => {
    rejects(
      retainedCase({ replay: read('viewer', DOC, 401, { error: 'expired' }) }),
      'replay_unserved',
    )
  })

  test('FP: a public resource (anonymous read served) is never retention', () => {
    rejects(retainedCase({ anon: read(null, DOC, 200, PRIVATE_DOC) }), 'anon_not_denied')
  })

  test('FP: an anonymous denial page that still shows the leaf vetoes', () => {
    const anon = read(null, DOC, 403, { error: 'forbidden', preview: PRIVATE_DOC.body })
    rejects(retainedCase({ anon }), 'anon_exposed')
  })

  test('FP: a post-logout generic envelope sharing the leaf is document drift', () => {
    const replay = read('viewer', DOC, 200, { body: PRIVATE_DOC.body, authenticated: false })
    rejects(retainedCase({ replay }), 'document_drift')
  })

  test('FP: a different leaf value after revocation never matches', () => {
    const replay = read('viewer', DOC, 200, { ...PRIVATE_DOC, body: 'redacted' })
    rejects(retainedCase({ replay }), 'leaf_mismatch')
  })

  test('FP: a boolean leaf is trivial', () => {
    const doc = { ...PRIVATE_DOC, archived: false }
    const r = retainedCase({
      served: read('viewer', DOC, 200, doc),
      replay: read('viewer', DOC, 200, doc),
      fieldPath: [{ kind: 'key', key: 'archived' }],
    })
    rejects(r, 'trivial_leaf')
  })

  test('FP: the replay carries a fresh credential (re-login), not the revoked one', () => {
    rejects(
      retainedCase({ replay: read('viewer-2', DOC, 200, PRIVATE_DOC) }),
      'retained_replay_unbound',
    )
  })

  test('FP: another principal performed the "revocation"', () => {
    rejects(
      retainedCase({ revocation: logout('admin', 200) }),
      'retained_revocation_foreign_principal',
    )
  })

  test('FP: a failed or read-only revocation never revokes', () => {
    rejects(retainedCase({ revocation: logout('viewer', 500) }), 'revocation_not_served_write')
    const getLogout = read('viewer', '/api/session/logout', 200, { ok: true })
    rejects(retainedCase({ revocation: getLogout }), 'revocation_not_served_write')
  })

  test('FP: an undeclared host write inside the replay window', () => {
    const regrant = write('owner', '/api/documents/d-7/shares', { with: 'viewer' })
    rejects(retainedCase({ between: [regrant] }), 'retained_window_intruded')
  })

  test('FP: a truncated replay body is unobserved, never retained', () => {
    rejects(
      retainedCase({ replay: truncated(read('viewer', DOC, 200, PRIVATE_DOC)) }),
      'retained_replay_not_whole',
    )
  })

  test('TP: a login-sink redirect is the anonymous denial (redirect-forbid parity with a wire 401)', () => {
    const anon: Raw = {
      method: 'GET',
      pathAndQuery: DOC,
      requestHeaders: plane(null),
      ...res(302, '', { location: `${ORIGIN}/login?next=%2Fapi%2Fdocuments%2Fd-7` }),
    }
    assert.deepEqual(retainedCase({ anon }), { ok: true, entropyBits: 0 })
    const elsewhere = { ...anon, ...res(302, '', { location: `${ORIGIN}/api/documents/d-8` }) }
    rejects(retainedCase({ anon: elsewhere }), 'anon_not_denied')
  })

  test('FP: the probe must be the replay', () => {
    rejects(retainedCase({ probe: 'served' }), 'effect_omits_probe', 'causal_spec_malformed')
  })

  test('the replay echoing the leaf in its own request is never retention', () => {
    const q = `${DOC}?q=${encodeURIComponent(PRIVATE_DOC.body)}`
    const r = retainedCase({
      served: read('viewer', q, 200, PRIVATE_DOC),
      replay: read('viewer', q, 200, PRIVATE_DOC),
      anon: read(null, q, 401, { error: 'unauthenticated' }),
    })
    rejects(r, 'replay_echoes_leaf')
  })
})
