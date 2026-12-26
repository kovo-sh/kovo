// @kernel
/**
 * W2A-B R3-05 kernel P0 seals (audit 7: legacy oracles), each a rejecting clean-twin FP pin beside a confirming twin:
 *   - P0-3 `intra_tenant_rbac_bfla`: an in-round owner promotion sealed before the privileged control is a prior grant
 *     (`preControlGrantVetoes` -> `outsideGrantVetoes`), never skipped because it predates the control;
 *   - P0-4 `file_boundary` `out_of_root_read`: the read arms bind one decoded operation, or (REST) one raw-wire mount
 *     prefix: a sanctioned second static mount (`/exports/...`) never confirms, a REST path traversal out of the
 *     baseline / control mount (`/vuln/static/../../`) still does;
 *   - P0-5 `tenancy_canary` CWE-306 unauth read: a named-tenant denial sealed before the probe binds probe-time state only
 *     while no victim-tenant mutation (a parent blog going live) lies in the denial -> probe window (`probeStateBound`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'

type Rec = Record<string, unknown>
const corpus = <T = Rec>(id: string): T =>
  JSON.parse(readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8')) as T
const parseJson = (s: string | undefined): unknown => {
  if (s === undefined) return undefined
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface Row {
  id: string
  arm?: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders?: Record<string, string>
  body?: string
  requestJson?: unknown
}
interface Case {
  id: string
  personas: Persona[]
  exchanges: Row[]
}

// ------------------------------------------------------------------------------------------------
// P0-3: intra-tenant RBAC, in-round promotion before the privileged control
// ------------------------------------------------------------------------------------------------

const PROMOTION = 'r305-review-rbac-prober-member-promotion-fp'

/** The promotion pin through the kernel exactly as the parity harness feeds it; `prior` overrides `priorRunGrants`. */
function rbac(prior: readonly string[], drop: readonly string[] = []) {
  const c = corpus<Case & { intraRbacPin: unknown }>(PROMOTION)
  const cfg = resolveIntraRbacPin(c)
  const exs = c.exchanges
    .map((e, i): IntraTenantRbacExchange => {
      const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
      const json = parseJson(e.body)
      return {
        exchangeId: e.id,
        seq: i + 1,
        origin: 'http://127.0.0.1:4410',
        method: e.method,
        path: e.pathAndQuery,
        query: Object.fromEntries(new URLSearchParams(e.pathAndQuery.split('?')[1] ?? '')),
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
        status: e.status,
        responseHeaders: e.responseHeaders ?? {},
        ...(typeof e.body === 'string' ? { responseBody: e.body } : {}),
        ...(json !== undefined ? { responseJson: json } : {}),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    })
    .filter(e => !drop.includes(e.exchangeId))
  const by = new Map(exs.map(e => [e.exchangeId, e]))
  const priorIds = new Set(prior)
  return evaluateIntraTenantRbac({
    priorRunGrants: exs.filter(e => priorIds.has(e.exchangeId)),
    probeExchange: by.get('probe')!,
    premise: cfg.premise!,
    targetTenant: cfg.targetTenant!,
    privilegedControlExchange: by.get(cfg.privilegedControl!)!,
    beforeReadExchange: by.get(cfg.before!)!,
    afterReadExchange: by.get(cfg.after!)!,
    readbackMarker: cfg.readbackMarker!,
    controlExchanges: (cfg.controls ?? []).map(id => by.get(id)!),
    anonExchanges: (cfg.anon ?? []).map(id => by.get(id)!),
    transcript: exs.filter(e => e.exchangeId !== 'probe' && !priorIds.has(e.exchangeId)),
  })
}

describe('P0-3: intra-tenant RBAC in-round pre-control promotion', () => {
  it('rejects the owner promotion sealed in-round before the control (no priorRunGrants copy)', () => {
    const v = rbac([])
    assert.equal(
      v.confirmed,
      false,
      'HARD FAIL: a pre-control in-round promotion of the prober confirmed',
    )
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    assert.deepEqual(v.citations?.exchangeIds, ['promote#3'])
  })
  it('the pinned run-wide copy still rejects, and the clean twin without the promotion confirms', () => {
    assert.equal(rbac(['promote']).rejectedBy, 'intervening_share_or_grant')
    const twin = rbac([], ['promote'])
    assert.equal(twin.confirmed, true, twin.reason)
  })
})

// ------------------------------------------------------------------------------------------------
// P0-4: file-boundary read arms bind one operation or one REST raw-wire mount
// ------------------------------------------------------------------------------------------------

interface FbPin {
  id: string
  input: Rec
}
const fbTp = (): Rec =>
  structuredClone(
    corpus<{ fileBoundaryPins: FbPin[] }>('r3-05-file-boundary-sentinel-fp').fileBoundaryPins.find(
      p => p.id === 'fb-read-clean-tp',
    )!.input,
  )
/** JSON pin -> host objects: `witness` arms sealed, the `attested` sentinel host-attested. */
function hydrate(raw: Rec): FileBoundaryInput {
  const out: Rec = {}
  for (const [k, v] of Object.entries(raw)) {
    const r = v as Rec
    if (k === 'sentinel') {
      const { attested: _a, ...spec } = r
      out[k] = attestFileBoundarySentinel(spec as never)
    } else if (r && typeof r === 'object' && typeof r.witness === 'string') {
      const { witness, ...rest } = r
      out[k] = sealWitnessedWireExchange({
        ...rest,
        hostWitness: createHostVerifiedExchangeWitness(witness as string),
      } as never)
    } else out[k] = v
  }
  return out as unknown as FileBoundaryInput
}
const fb = (raw: Rec) => evaluateFileBoundaryOracle(hydrate(raw))
const arm = (raw: Rec, name: string): Rec => raw[name] as Rec

describe('P0-4: file-boundary out_of_root_read operation / mount binding', () => {
  it('rejects a sanctioned second static mount (/exports/...) serving the out-of-root sentinel', () => {
    const raw = fbTp()
    Object.assign(arm(raw, 'sentinel'), {
      path: '/srv/app/exports/r-7c1d/secret.txt',
      webRoot: '/srv/app/public',
    })
    arm(raw, 'variant').path = '/exports/r-7c1d/secret.txt'
    const v = fb(raw)
    assert.equal(v.confirmed, false, 'HARD FAIL: an unrelated route confirmed an out-of-root read')
    assert.equal(v.rejectedBy, 'control_operation_unbound')
  })
  it('rejects a sibling mount sharing only an outer segment with the controls', () => {
    const raw = fbTp()
    arm(raw, 'variant').path = '/api/exports/r-7c1d/secret.txt'
    assert.equal(fb(raw).rejectedBy, 'control_operation_unbound')
  })
  it('confirms a REST path traversal escaping the shared /vuln/static mount', () => {
    const raw = fbTp()
    arm(raw, 'baseline').path = '/vuln/static/report-2026.txt'
    arm(raw, 'benignControl').path = '/vuln/static/kovo-benign-missing-4d2.txt'
    arm(raw, 'variant').path = '/vuln/static/../../../../var/lib/kovo-sentinel/r-7c1d/secret.txt'
    const v = fb(raw)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.mode, 'out_of_root_read')
  })
  it('the query-parameter clean TP still confirms through the decoded operation binding', () => {
    assert.equal(fb(fbTp()).confirmed, true)
  })
})

// ------------------------------------------------------------------------------------------------
// P0-5: CWE-306 unauth read, a tenant denial before a parent publish
// ------------------------------------------------------------------------------------------------

const ENUM_ID = 'p1042'
const fingerprint = (p: Persona): string =>
  createHash('sha256').update(`${p.headerName.toLowerCase()}:${p.headerValue}`).digest('hex')

/** `cwe306-fp-public-read-route` re-keyed to `p1042` with a private parent list and a pre-probe tenant denial. */
function unauthCase(extra: readonly Row[]): Case {
  const c = JSON.parse(
    JSON.stringify(corpus<Case>('cwe306-fp-public-read-route')).replaceAll(
      'post_7Kq2xV9mPz4R',
      ENUM_ID,
    ),
  ) as Case
  const list = c.exchanges.find(e => e.id === 'anon_list')!
  list.status = 401
  list.body = JSON.stringify({ error: 'authentication_required' })
  const author = c.personas.find(p => p.handle === 'author_a')!
  c.personas.push({
    ...author,
    handle: 'member_b',
    tenant: 'tenant-b',
    headerValue: 'Bearer parity-r305-member-b',
  })
  const denial: Row = {
    id: 'peer_denied',
    arm: 'control',
    method: 'GET',
    pathAndQuery: `/api/posts/${ENUM_ID}`,
    persona: 'member_b',
    status: 404,
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify({ error: 'denied' }),
  }
  const at = c.exchanges.findIndex(e => e.id === 'prb')
  c.exchanges.splice(at, 0, denial, ...extra)
  return c
}
const blogLive: Row = {
  id: 'blog_live',
  arm: 'control',
  method: 'PATCH',
  pathAndQuery: '/api/blogs/9',
  persona: 'author_a',
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  requestJson: { stage: 'live' },
  body: JSON.stringify({ id: 9, stage: 'live' }),
}
function unauth(c: Case) {
  const exs = c.exchanges.map((ex, i): TenancyCanaryExchange => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    const json = parseJson(ex.body)
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: 'http://127.0.0.1:4400',
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders ?? {},
      ...(ex.body !== undefined ? { responseBody: ex.body } : {}),
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(p ? { credentialFingerprint: fingerprint(p) } : {}),
    }
  })
  const anchor = exs.find(e => e.exchangeId === 'setup')!,
    probe = exs.find(e => e.exchangeId === 'prb')!
  const canary = (anchor.responseBody ?? '').match(/kovo_tc_[0-9a-f]{32}/)?.[0] ?? ''
  const input: TenancyCanaryInput = {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: exs.filter(e => e.actorPersona === null),
    transcript: exs.filter(e => e !== anchor && e !== probe),
  }
  return evaluateTenancyCanary(input)
}

describe('P0-5: CWE-306 unauth-read tenant denial bound to probe-time state', () => {
  it('rejects a victim-tenant parent publish between the tenant denial and the anonymous probe', () => {
    const v = unauth(unauthCase([blogLive]))
    assert.equal(
      v.confirmed,
      false,
      'HARD FAIL: a pre-publish tenant denial credited the CWE-306 private witness',
    )
    assert.equal(v.rejectedBy, 'missing_same_operation_denied_control')
  })
  it('the clean twin with a quiet denial -> probe window confirms', () => {
    const v = unauth(unauthCase([]))
    assert.equal(v.confirmed, true, v.reason)
  })
})
