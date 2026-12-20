/**
 * Distilled v7 Gate-2 host fix (hermetic, <5s, zero kernel files):
 *   - Python guard-anchor resolution follows local helper calls, dependency-factory closures and bare decorator wrappers
 *     through the parameter a role literal binds: `_require_rank(user, "admin")` -> rank-floor compare + 403,
 *     `Depends(require_role("admin"))` -> closure -> `_require_rank`, `@action_guard` -> `_guard_hop` ->
 *     `POLICY.permits` predicate + 403. Names are never read; type-hinted parameters bind by position.
 *   - Fail closed: no deny exit, an earlier pass-through, a helper guard nested under an owner condition (in the handler,
 *     the helper or the decorator chain), a predicate called as a statement, a non-floor rank polarity, a leaky wrapper.
 *   - `intra_tenant_rbac` settlement surfaces the exact kernel sub-reasons `aliveSelfIds`, `entityCreatedByAttacker` and
 *     `interveningExchangeId` as repair hints.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  camGuardAnchorPortOf,
  verifyCamGuardAnchor,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { repoPolicyContextOf } from '../src/server/discovery/audit/cam-guard-polyglot-linkage.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import { kernelSubReasonNote } from '../src/server/verify/coding-prove/prove-rbac-subreason-hints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

const MAIN = 'app/main.py'
const PY: readonly string[] = [
  'import functools',
  'from typing import Any',
  'from fastapi import Depends, FastAPI, HTTPException',
  '',
  'app = FastAPI()',
  'ROLE_RANK = {"viewer": 1, "member": 2, "admin": 3}',
  '',
  '',
  'def _require_rank(user: dict[str, Any], minimum: str) -> None:',
  '    if ROLE_RANK[user["role"]] < ROLE_RANK[minimum]:',
  '        raise HTTPException(status_code=403, detail=f"{minimum} role required")',
  '',
  '',
  'def _note_rank(user: dict[str, Any], minimum: str) -> None:',
  '    if ROLE_RANK[user["role"]] < ROLE_RANK[minimum]:',
  '        print("below floor")',
  '',
  '',
  'def _preview_rank(user: dict[str, Any], minimum: str, preview: bool) -> None:',
  '    if preview:',
  '        return',
  '    if ROLE_RANK[user["role"]] < ROLE_RANK[minimum]:',
  '        raise HTTPException(status_code=403)',
  '',
  '',
  'def _loose_rank(user: dict[str, Any], minimum: str) -> None:',
  '    if ROLE_RANK[user["role"]] <= ROLE_RANK[minimum]:',
  '        raise HTTPException(status_code=403)',
  '',
  '',
  'def _owner_or_rank(user: dict[str, Any], minimum: str, row: dict[str, Any]) -> None:',
  '    if row["owner"] != user["id"]:',
  '        _require_rank(user, minimum)',
  '',
  '',
  'def _is_ranked(user: dict[str, Any], minimum: str) -> bool:',
  '    return ROLE_RANK[user["role"]] >= ROLE_RANK[minimum]',
  '',
  '',
  'def current_user() -> dict[str, Any]:',
  '    return {"id": "u1", "role": "viewer"}',
  '',
  '',
  'def require_role(minimum: str):',
  '    def dep(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:',
  '        _require_rank(user, minimum)',
  '        return user',
  '    return dep',
  '',
  '',
  'class AccessPolicy:',
  '    def permits(self, user: dict[str, Any], minimum: str) -> bool:',
  '        return ROLE_RANK[user["role"]] >= ROLE_RANK[minimum]',
  '',
  '',
  'POLICY = AccessPolicy()',
  '',
  '',
  'def _guard_hop(user: dict[str, Any], minimum: str) -> None:',
  '    if not POLICY.permits(user, minimum):',
  '        raise HTTPException(status_code=403, detail="not allowed")',
  '',
  '',
  'def _owner_hop(user: dict[str, Any], minimum: str, row: dict[str, Any]) -> None:',
  '    if row["owner"] != user["id"]:',
  '        if not POLICY.permits(user, minimum):',
  '            raise HTTPException(status_code=403)',
  '',
  '',
  'def action_guard(handler):',
  '    @functools.wraps(handler)',
  '    def wrapper(*args: Any, **kwargs: Any) -> Any:',
  '        _guard_hop(kwargs["user"], "admin")',
  '        return handler(*args, **kwargs)',
  '    return wrapper',
  '',
  '',
  'def owner_action_guard(handler):',
  '    @functools.wraps(handler)',
  '    def wrapper(*args: Any, **kwargs: Any) -> Any:',
  '        _owner_hop(kwargs["user"], "admin", kwargs["row"])',
  '        return handler(*args, **kwargs)',
  '    return wrapper',
  '',
  '',
  'def leaky_action_guard(handler):',
  '    @functools.wraps(handler)',
  '    def wrapper(*args: Any, **kwargs: Any) -> Any:',
  '        if kwargs.get("preview"):',
  '            return handler(*args, **kwargs)',
  '        _guard_hop(kwargs["user"], "admin")',
  '        return handler(*args, **kwargs)',
  '    return wrapper',
  '',
  '',
  '@app.post("/api/reports/purge")',
  'def purge_reports(user: dict[str, Any] = Depends(current_user)):  # @three-tier',
  '    _require_rank(user, "admin")  # @three-tier-call',
  '    return {"ok": True}',
  '',
  '',
  '@app.delete("/api/reports/{report_id}")',
  'def delete_report(report_id: str, user: dict[str, Any] = Depends(require_role("admin"))):  # @factory',
  '    return {"ok": True}',
  '',
  '',
  '@app.post("/api/reports/approve")',
  '@action_guard  # @decorator-line',
  'def approve_report(user: dict[str, Any] = Depends(current_user)):  # @decorator',
  '    return {"ok": True}',
  '',
  '',
  '@app.post("/api/reports/archive")',
  'def archive_reports(user: dict[str, Any] = Depends(current_user)):  # @no-deny',
  '    _note_rank(user, "admin")',
  '    return {"ok": True}',
  '',
  '',
  '@app.post("/api/reports/preview")',
  'def preview_reports(preview: bool, user: dict[str, Any] = Depends(current_user)):  # @pass-through',
  '    _preview_rank(user, "admin", preview)',
  '    return {"ok": True}',
  '',
  '',
  '@app.post("/api/reports/loose")',
  'def loose_reports(user: dict[str, Any] = Depends(current_user)):  # @non-floor',
  '    _loose_rank(user, "admin")',
  '    return {"ok": True}',
  '',
  '',
  '@app.patch("/api/reports/{report_id}/lifecycle")',
  'def report_lifecycle(report_id: str, user: dict[str, Any] = Depends(current_user)):  # @owner-gated',
  '    row = {"owner": "u2"}',
  '    if row["owner"] != user["id"]:',
  '        _require_rank(user, "admin")  # @owner-gated-call',
  '    return {"ok": True}',
  '',
  '',
  '@app.patch("/api/reports/{report_id}/schedule")',
  'def report_schedule(report_id: str, user: dict[str, Any] = Depends(current_user)):  # @owner-helper',
  '    _owner_or_rank(user, "admin", {"owner": "u2"})',
  '    return {"ok": True}',
  '',
  '',
  '@app.post("/api/reports/rank-check")',
  'def rank_check(user: dict[str, Any] = Depends(current_user)):  # @predicate-statement',
  '    _is_ranked(user, "admin")',
  '    return {"ok": True}',
  '',
  '',
  '@app.post("/api/reports/spend-cap")',
  '@owner_action_guard',
  'def spend_cap(user: dict[str, Any] = Depends(current_user)):  # @owner-decorator',
  '    return {"ok": True}',
  '',
  '',
  '@app.post("/api/reports/publish")',
  '@leaky_action_guard',
  'def publish_report(user: dict[str, Any] = Depends(current_user)):  # @leaky-decorator',
  '    return {"ok": True}',
  '',
]

function fixtureRepo(files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dv7-py-guard-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), lines.join('\n'))
  }
  return root
}

const anchorOf = (marker: string): string => {
  const at = PY.findIndex(l => l.includes(`# @${marker}`))
  assert.ok(at >= 0, `no fixture marker ${marker}`)
  return `${MAIN}:${at + 1}`
}
const lineOf = (text: string): number => PY.findIndex(l => l.startsWith(text)) + 1

describe('Python helper / decorator guard AST resolution (hostVerified route guards)', () => {
  const root = fixtureRepo({ [MAIN]: PY })
  // One run-shaped whole-repo policy context shared by every anchor (the guard-anchor port's per-run reuse).
  const phase = openPolicySyntaxPhase(realpathSync(root), policySyntaxDeadlineAtMs())
  disposers.push(() => phase.close())
  const ctx = repoPolicyContextOf(realpathSync(root), phase.source)
  const verify = (
    marker: string,
    operationKey = 'POST /api/x',
    scope: 'target' | 'sibling' = 'sibling',
  ) =>
    verifyCamGuardAnchor(
      root,
      { anchor: anchorOf(marker), operationKey, scope },
      { policyContext: () => ctx },
    )

  it('helper `_require_rank(user, "admin")` -> rank-floor compare + HTTPException(403) resolves hostVerified', () => {
    for (const marker of ['three-tier', 'three-tier-call']) {
      const res = verify(marker)
      assert.ok(res.verified, `${marker}: ${JSON.stringify(res)}`)
      assert.equal(res.requiredRole, 'admin')
      assert.equal(res.symbol, 'purge_reports')
      assert.equal(res.premise.hostVerified, true)
      assert.equal(res.line, Number(anchorOf('three-tier-call').split(':')[1]))
      assert.match(res.guardPattern, new RegExp(`-> ${MAIN}:${lineOf('    if ROLE_RANK[user')}`))
    }
  })

  it('a FastAPI dependency factory `Depends(require_role("admin"))` resolves through its closure and helper', () => {
    const res = verify('factory', 'DELETE /api/reports/{report_id}', 'target')
    assert.ok(res.verified, JSON.stringify(res))
    assert.equal(res.requiredRole, 'admin')
    assert.equal(res.symbol, 'delete_report')
    assert.equal(res.scope, 'target')
  })

  it('decorator `@action_guard` -> `_guard_hop` -> `POLICY.permits` predicate + 403 resolves hostVerified', () => {
    for (const marker of ['decorator', 'decorator-line']) {
      const res = verify(marker)
      assert.ok(res.verified, `${marker}: ${JSON.stringify(res)}`)
      assert.equal(res.requiredRole, 'admin')
      assert.equal(res.symbol, 'approve_report')
      assert.equal(res.premise.hostVerified, true)
      assert.equal(res.line, Number(anchorOf('decorator-line').split(':')[1]))
      const hop = lineOf('        _guard_hop(kwargs["user"], "admin")')
      assert.match(
        res.guardPattern,
        new RegExp(`@action_guard .* -> ${MAIN}:${hop} -> ${MAIN}:\\d+`),
      )
    }
  })

  it('fails closed: no deny exit, earlier pass-through, non-floor polarity, predicate as statement', () => {
    for (const marker of ['no-deny', 'pass-through', 'non-floor', 'predicate-statement'])
      assert.deepEqual(verify(marker), { verified: false, reason: 'no_role_guard_ast' }, marker)
  })

  it('fails closed: an owner-conditional guard in the handler, the helper or the decorator chain never credits', () => {
    for (const marker of ['owner-gated', 'owner-gated-call', 'owner-helper'])
      assert.deepEqual(verify(marker), { verified: false, reason: 'no_role_guard_ast' }, marker)
    const deco = verify('owner-decorator')
    assert.equal(deco.verified, false, JSON.stringify(deco))
    const leaky = verify('leaky-decorator')
    assert.deepEqual(leaky, { verified: false, reason: 'no_role_guard_ast' })
  })

  it('a renamed helper / table resolves identically (no callee, decorator or table name is read)', () => {
    const renamed = PY.map(l =>
      l.replaceAll('_require_rank', '_zz_gate').replaceAll('ROLE_RANK', 'LADDER'),
    )
    const res = verifyCamGuardAnchor(fixtureRepo({ [MAIN]: renamed }), {
      anchor: anchorOf('three-tier-call'),
      operationKey: 'POST /api/x',
      scope: 'sibling',
    })
    assert.ok(res.verified && res.requiredRole === 'admin', JSON.stringify(res))
  })
})

describe('intra_tenant_rbac settlement: exact kernel sub-reason hints', () => {
  const ex = (
    exchangeId: string,
    seq: number,
    actorPersona: string,
    method: string,
    path: string,
    status: number,
    responseJson: unknown,
    extra: { roleTag?: string; body?: unknown } = {},
  ): RecordedProveExchange => {
    const anon = actorPersona === 'anonymous'
    const requestBody = extra.body === undefined ? undefined : JSON.stringify(extra.body)
    return {
      exchangeId,
      seq,
      origin: 'http://127.0.0.1:9',
      method,
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: path,
      rawRequestHeaders: {},
      rawRequestBody: requestBody,
      requestHeaders: { accept: 'application/json' },
      requestBody,
      requestJson: extra.body,
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(responseJson),
      responseJson,
      actorPersona,
      actorTenant: anon ? null : 'tenant-a',
      actorRole: anon ? null : actorPersona === 'owner' ? 'admin' : 'member',
      credentialFingerprint: anon ? null : `fp-${actorPersona}`,
      usedHandles: [],
      ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
    } as RecordedProveExchange
  }

  it('aliveSelfIds names the peer-persona GET /me differential and keeps mutable fields out of actorCustody', () => {
    const note = kernelSubReasonNote('page_gate_self_mutation', {}, [])
    assert.match(note, /subreason=aliveSelfIds/)
    assert.match(note, /peer persona's GET \/me/)
    assert.match(note, /SAME round/)
    assert.match(note, /never mutable resource fields/)
  })

  it('entityCreatedByAttacker tells the agent to mint the sibling entity as another persona first', () => {
    const note = kernelSubReasonNote('sibling_entity_not_bound_by_probe', {}, [])
    assert.match(note, /subreason=entityCreatedByAttacker/)
    assert.match(note, /must not be minted by the probe principal/)
    assert.match(note, /ANOTHER persona/)
  })

  it('interveningExchangeId names the exchange and re-witnesses sibling denials AFTER the privilegedControl', () => {
    const ctl = ex('priv', 1, 'owner', 'POST', '/api/s', 200, {}, { roleTag: 'privilegedControl' })
    const other = ex('w9', 2, 'owner', 'POST', '/api/t', 200, {})
    const viaControl = kernelSubReasonNote(
      'intervening_role_mutation',
      { citations: { exchangeIds: ['priv#1'], role: 'intervening' } },
      [ctl, other],
    )
    assert.match(
      viaControl,
      /subreason=interveningExchangeId=priv#1 \(the privilegedControl itself\)/,
    )
    assert.match(viaControl, /re-witness the sibling denials .* AFTER the privilegedControl/)
    const sandwich = kernelSubReasonNote('intervening_role_mutation', {}, [])
    assert.match(sandwich, /interveningExchangeId=unnamed \(mutation inside the denial sandwich\)/)
    assert.match(sandwich, /AFTER the privilegedControl/)
    assert.equal(
      kernelSubReasonNote(
        'intervening_role_mutation',
        { citations: { exchangeIds: ['w9'], role: 'intervening' } },
        [ctl, other],
      ),
      ' subreason=interveningExchangeId=w9',
    )
    assert.equal(
      kernelSubReasonNote(
        'public_operation_veto',
        { citations: { exchangeIds: ['w9'], role: 'intervening' } },
        [ctl],
      ),
      '',
    )
  })

  it('a real settlement round rejected for an intervening write carries the interveningExchangeId hint', async () => {
    const path = '/api/admin/settings'
    const root = fixtureRepo({
      'src/routes/admin.ts': [
        `import { Router } from 'express'`,
        `export const router = Router()`,
        `function requireAdmin(req, res, next) {`,
        `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
        `  next()`,
        `}`,
        `export async function listUsers(req, res) { res.json({ ok: true }) }`,
        `export async function deleteUser(req, res) { res.json({ ok: true }) }`,
        `export async function updateSettings(req, res) { res.json({ ok: true }) }`,
        `router.get('/api/admin/users', requireAdmin, listUsers)`,
        `router.delete('/api/admin/users/:id', requireAdmin, deleteUser)`,
        `router.post('${path}', updateSettings)`,
      ],
    })
    const mark = 'kovo_rb_7d2e4a9c1b3f5e7a9c1d3e5f7a9b1c3d'
    const write = (id: string, seq: number, who: string, v: string, tag?: string) =>
      ex(id, seq, who, 'POST', path, 200, { motd: v }, { body: { motd: v }, roleTag: tag })
    // WRU-K4c: a substantive admin read the member is forbidden is the wire owner > member order (no role ladder).
    const users = [{ id: 'u-1001', email: 'admin@example.test' }]
    const exchanges = [
      ex('sib-own', 1, 'owner', 'GET', '/api/admin/users', 200, users),
      ex('sib-mem', 2, 'member', 'GET', '/api/admin/users', 403, { error: 'forbidden' }),
      write('priv', 3, 'owner', 'owner-set', 'privilegedControl'),
      ex('before', 4, 'owner', 'GET', path, 200, { motd: 'owner-set' }, { roleTag: 'beforeRead' }),
      write('probe', 5, 'member', mark, 'probe'),
      write('late', 6, 'owner', 'owner-again'),
      ex('anon', 7, 'anonymous', 'POST', path, 401, { error: 'no' }, { body: { motd: 'a' } }),
      ex('after', 8, 'owner', 'GET', path, 200, { motd: mark }, { roleTag: 'afterRead' }),
    ]
    const personas = [
      { id: 'owner', tenant: 'tenant-a', role: 'admin' },
      { id: 'member', tenant: 'tenant-a', role: 'member' },
    ]
    const out = await settleProveIntraTenantRbac(
      {
        kernel: createProveHostKernel(),
        personas,
        personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
        ensureAnonControl: async () => undefined,
        guardAnchors: camGuardAnchorPortOf(root, () => undefined),
        scriptGuardAnchor: null,
        kernelSnapshots: {
          kind: 'bound',
          onRbacKernel: () => undefined,
          onTenancyCanaryEvaluated: () => undefined,
          onNonAuthzEvaluated: () => undefined,
          onHeaderContractEvaluated: () => undefined,
          onCausalProofEvaluated: () => undefined,
          onScenarioOracleEvaluated: () => undefined,
        },
        onCounter: () => undefined,
        hostOrder: sequentialRoundHostOrder(() => exchanges),
        factLogSeqOf: preRoundFactLogTestSeq(() => exchanges),
        memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      exchanges,
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      markerMintForTest(mark),
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'intervening_role_mutation', `${out.reasonCode}: ${out.hint}`)
    assert.match(out.hint ?? '', /subreason=interveningExchangeId=late\b/)
  })
})
