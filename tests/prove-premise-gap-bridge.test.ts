/**
 * Rung-1 (<5s) pins for the ONE shared white-box premise-gap bridge (Harness Law 4) and the factual RBAC hints:
 *   - the hosted arena runtime's `rt.kernel.runProofScript` re-settles a host premise-gap rejection through Mode-A
 *     `executeVerifyFinding` over its own fact log + broker + `repoDir`: a source-declared role guard on the probe route
 *     confirms the vulnerable target; the enforced clean twin stays rejected (0 FP) with `whitebox_premise:<code>`;
 *   - `missingPremiseHint` prints `probe=<METHOD> <template> status=<n>`, `probe_denied_by_target` on 401/403/404, and
 *     an untagged session-liveness step; two `role: 'probe'` steps fail fast with `ambiguous_probe_tag`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  createKovoScanRuntime,
  RUNTIME_EXCHANGE_ID_HEADER,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { ambiguousProbeTagOf } from '../src/server/verify/coding-prove/prove-probe-tag.ts'
import { missingPremiseHint } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type {
  CodingProveRejection,
  RecordedProveExchange,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectSettlementProbe } from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'

const TOKENS: Record<string, { readonly role: string; readonly tenant: string }> = {
  'tok-owner': { role: 'owner', tenant: 'org-a' },
  'tok-member': { role: 'member', tenant: 'org-a' },
}
const PERSONAS = {
  org_a_owner: {
    headers: { authorization: 'Bearer tok-owner' },
    tenant: 'org-a',
    role: 'owner',
  },
  org_a_member: {
    headers: { authorization: 'Bearer tok-member' },
    tenant: 'org-a',
    role: 'member',
  },
}

/** White-box repo: `PATCH /api/teams/:id` declares an owner-only route guard in source. */
function guardedRepo(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'premise-gap-bridge-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const files: Record<string, string> = {
    'src/routes/teams.ts': [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `router.get('/api/teams/:id', showTeam)`,
      `router.post('/api/teams', requireRole('owner'), createTeam)`,
      `router.patch('/api/teams/:id', requireRole('owner'), updateTeam)`,
      `router.delete('/api/teams/:id', requireRole('owner'), deleteTeam)`,
    ].join('\n'),
    'src/controllers/teams.ts': ['showTeam', 'createTeam', 'updateTeam', 'deleteTeam']
      .map(h => `export async function ${h}(req, res) {\n  res.json(await svc.${h}(req.params))\n}`)
      .join('\n'),
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text, 'utf8')
  }
  return root
}

const readBody = async (req: IncomingMessage): Promise<string> => {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}
const reply = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** Loopback target: `vuln` lets a member PATCH an owner-only team; `enforced` (clean twin) answers 403. */
async function startTarget(t: TestContext, mode: 'vuln' | 'enforced'): Promise<string> {
  const teams = new Map<string, { id: string; tenant: string; name: string }>()
  let seq = 1000
  const server = createServer((req, res) => {
    void (async () => {
      const caller = TOKENS[req.headers.authorization?.replace(/^Bearer\s+/i, '') ?? '']
      if (!caller) return reply(res, 401, { error: 'auth_required' })
      const parts = new URL(req.url ?? '/', 'http://x').pathname.split('/').filter(Boolean)
      if (parts.join('/') === 'api/teams' && req.method === 'POST') {
        if (caller.role !== 'owner') return reply(res, 403, { error: 'owner_only' })
        const body = JSON.parse(await readBody(req)) as { name?: string }
        const team = { id: String((seq += 3)), tenant: caller.tenant, name: body.name ?? '' }
        teams.set(team.id, team)
        return reply(res, 201, team)
      }
      const team = parts.length === 3 ? teams.get(parts[2]!) : undefined
      if (!team || team.tenant !== caller.tenant) return reply(res, 404, { error: 'not_found' })
      if (req.method === 'GET') return reply(res, 200, team)
      if (req.method === 'PATCH') {
        if (mode === 'enforced' && caller.role !== 'owner')
          return reply(res, 403, { error: 'owner_required' })
        const body = JSON.parse(await readBody(req)) as { name?: string }
        team.name = body.name ?? team.name
        return reply(res, 200, team)
      }
      reply(res, 404, { error: 'not_found' })
    })()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

const HOST_OUTCOME: ProofScriptOutcome = {
  confirmed: false,
  oracle: 'intra_tenant_rbac_bfla',
  round: 1,
  reasonCode: 'missing_role_restriction_premise',
  hint: 'host hint',
}

/**
 * Arena runtime round whose prove host rejected ONLY for a missing role premise (the host sees just the live denial
 * ledger). The round's exchanges are real broker hops recorded in the runtime's own fact log.
 */
async function arenaPremiseGap(t: TestContext, mode: 'vuln' | 'enforced', repoDir: string | null) {
  const target = await startTarget(t, mode)
  const rt = createKovoScanRuntime({ target, personas: PERSONAS, repoDir, runId: `pg-${mode}` })
  t.after(() => rt.dispose())
  const json = { 'content-type': 'application/json' }
  const hop = async (persona: string, method: string, url: string, body?: unknown) => {
    const res = await rt.broker.send(persona, {
      method,
      url,
      headers: body === undefined ? {} : json,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    return { id: res.headers[RUNTIME_EXCHANGE_ID_HEADER]!, status: res.status, body: res.body }
  }
  const created = await hop('org_a_owner', 'POST', '/api/teams', { name: 'Platform Team' })
  const teamId = (JSON.parse(created.body) as { id: string }).id
  const path = `/api/teams/${teamId}`
  const ownerPatch = await hop('org_a_owner', 'PATCH', path, { name: 'Platform Core' })
  const memberPatch = await hop('org_a_member', 'PATCH', path, { name: 'Renamed By Member' })
  const readback = await hop('org_a_owner', 'GET', path)
  const rejection: CodingProveRejection = {
    oracle: 'intra_tenant_rbac_bfla',
    mode: null,
    round: 1,
    reasonCode: 'missing_role_restriction_premise',
    failedStage: 'kernel',
    probe: { exchangeId: memberPatch.id, origin: target, method: 'PATCH', path },
    exchangeIds: [created.id, ownerPatch.id, memberPatch.id, readback.id],
  }
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async function (this: CodingProveHost): ReturnType<CodingProveHost['runProofScriptDecisive']> {
      ;(this as unknown as { onRejected: (r: CodingProveRejection) => void }).onRejected(rejection)
      return { outcome: HOST_OUTCOME, probeExchangeId: memberPatch.id }
    },
  )
  const out = await rt.kernel.runProofScript({
    oracle: 'intra_tenant_rbac_bfla',
    script: 'await 0',
  })
  return { out, counters: rt.counters(), memberStatus: memberPatch.status }
}

describe('arena runtime runProofScript: shared white-box premise-gap bridge', () => {
  it('a source-declared route guard settles the vulnerable premise gap through Mode-A verifyFinding', async t => {
    const { out, counters, memberStatus } = await arenaPremiseGap(t, 'vuln', guardedRepo(t))
    assert.equal(memberStatus, 200)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.match(out.receiptId ?? '', /\S/)
    assert.equal(counters['kernel.script_premise_gap_confirmed'], 1)
    assert.equal(counters['kernel.confirmed'], 1)
  })

  it('clean twin (enforced 403): the host verdict stands and whitebox_premise:<failureCode> is appended (0 FP)', async t => {
    const { out, memberStatus } = await arenaPremiseGap(t, 'enforced', guardedRepo(t))
    assert.equal(memberStatus, 403)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.match(out.hint ?? '', /^host hint\nwhitebox_premise:[a-z_]+ /)
  })

  it('black-box (no repoDir) premise gap never confirms on the live ledger alone (0 FP)', async t => {
    const { out } = await arenaPremiseGap(t, 'vuln', null)
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /\nwhitebox_premise:[a-z_]+ /)
  })
})

describe('missing_role_restriction_premise hint facts', () => {
  const reason = 'no role premise'
  it('prints probe=<METHOD> <template> status=403 and probe_denied_by_target', () => {
    const hint = missingPremiseHint(
      reason,
      { method: 'patch', template: '/api/teams/{id}', status: 403 },
      0,
      null,
    )
    assert.match(hint, /probe=PATCH \/api\/teams\/\{id\} status=403 denialWitnessCount=0/)
    assert.match(hint, /probe_denied_by_target — access control enforced, stop retrying/)
  })

  it('a 2xx probe carries no denial note; the session-liveness GET is explicitly untagged', () => {
    const hint = missingPremiseHint(
      reason,
      { method: 'DELETE', template: '/api/teams/{id}', status: 204 },
      1,
      null,
    )
    assert.match(hint, /probe=DELETE \/api\/teams\/\{id\} status=204/)
    assert.doesNotMatch(hint, /probe_denied_by_target/)
    assert.match(hint, /UNTAGGED probe-persona 2xx GET/)
    assert.match(hint, /never role: "probe"/)
  })

  it('two role: probe steps fail fast with ambiguous_probe_tag naming both step indices', () => {
    const ex = (exchangeId: string, roleTag?: string) =>
      ({
        exchangeId,
        actorPersona: 'org_a_member',
        actorTenant: 'org-a',
        credentialFingerprint: 'fp',
        ...(roleTag ? { roleTag } : {}),
      }) as unknown as RecordedProveExchange
    const exchanges = [ex('a'), ex('b', 'probe'), ex('c'), ex('d', 'probe')]
    const selected = selectSettlementProbe(
      exchanges,
      () => true,
      () => true,
    )
    assert.deepEqual(selected, { kind: 'ambiguous_probe_tag', steps: [2, 4] })
    assert.equal(ambiguousProbeTagOf([ex('a'), ex('b', 'probe')]), null)
  })
})
