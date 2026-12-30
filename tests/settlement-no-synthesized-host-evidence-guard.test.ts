/**
 * Rung-1 (<5s, $0, zero LLM) guard for QA 9f2b16c94 n9, the 3rd recurrence of the settlement absent-evidence
 * synthesis class (after b13104363): a coding-prove settlement must never stand in a default privileged role or a
 * fabricated host attestation for host evidence it does not hold, because the untouched kernel then refutes the lead
 * (a registered `refuted` code poisons the lead escrow) instead of settling a registered `inconclusive` custody gap.
 *   - static (TypeScript AST over every `src/server/verify/coding-prove/prove-*-settlement.ts` and every per-oracle
 *     module source under `oracles/`: `<name>.settle.ts`, `<id>/settle.ts`, `*.obligation.ts`, `*.variant.ts`, and every
 *     custody builder `projector/builders/<name>.ts` and host preparation `preparations/<name>.ts`): no
 *     privileged tier / role string literal in a value position (fallback, ternary branch, property, return), and no
 *     `??` / `||` fallback onto `true` or onto an object literal carrying host-evidence keys (attestation, exchange,
 *     readback, twin freshness, grant citations), and no computed `hostMintedFresh` (PGI W0-5: the kernel's twin
 *     literal is only the `true` projection of a typed `TwinFreshnessAttestation` `fresh` arm);
 *     positive controls prove the scanner is not vacuous;
 *   - behavioral (real `createSeamScanRuntime` -> prove host -> `shapeMassAssign` -> untouched kernel, one 127.0.0.1
 *     app whose `plan` field is writable by design behind a closed-DTO OpenAPI document = a role-dependent premise): a
 *     writer persona with an absent / opaque declared role settles `missing_protocol_state_custody` (resuppliable),
 *     never `elevated_writer_role_dependent_premise` (refuted); a genuinely declared elevated writer still refutes, a
 *     declared low-privilege writer still confirms (0 FN) and the clean twin never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, posix, sep } from 'node:path'
import { after, before, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { isPrivilegedRole } from '../src/server/core/auth/persona-rank.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

// ===== Static guard: no synthesized privileged role / host evidence in any settlement =====

const SETTLEMENT_DIR = join(import.meta.dirname, '..', 'src', 'server', 'verify', 'coding-prove')
/**
 * A settlement source (path relative to `SETTLEMENT_DIR`): a `prove-*-settlement.ts` hub sibling, or a per-oracle module
 * settlement / obligation / variant anywhere under `oracles/` (flat `<name>.settle.ts`, `<id>/settle.ts`, helpers), or a
 * projector settlement's custody builder `projector/builders/<name>.ts` or host preparation `preparations/<name>.ts`, or a
 * choreography module `choreography/**`.
 */
const SETTLEMENT_FILE_RE =
  /^(?:prove-[^/]+-settlement\.ts|oracles\/(?:[^/]+\/)*(?:settle|[^/]+\.(?:settle|obligation|variant))\.ts|(?:projector\/builders|preparations|choreography(?:\/families)?)\/[^/]+\.ts)$/

/** Kernel writer tiers above low plus every role the core ladder ranks above the member tier. */
const isPrivilegedTier = (s: string): boolean =>
  s === 'elevated' || s === 'privileged' || isPrivilegedRole(s)

/** Keys whose value is host evidence: a fallback object literal carrying one fabricates it. */
const HOST_EVIDENCE_KEYS: ReadonlySet<string> = new Set([
  'hostVerified',
  'authenticated',
  'freshness',
  'selfIdentity',
  'grantExchangeId',
  'citingExchangeId',
  'principalId',
  'privilege',
  'exchangeId',
  'status',
  'responseBody',
  'responseJson',
  'credential',
  'token',
])

const FALLBACK_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
])
const COMPARISON_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])

const unwrap = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e)
    ? unwrap(e.expression)
    : e

const propName = (p: ts.ObjectLiteralElementLike): string | null =>
  p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? p.name.text : null

/** A string literal read (compared / matched / typed / imported / keyed), never a value the settlement emits. */
function isReadOnlyPosition(lit: ts.Node): boolean {
  const parent = lit.parent
  if (ts.isLiteralTypeNode(parent) || ts.isImportDeclaration(parent)) return true
  if (ts.isExportDeclaration(parent) || ts.isCaseClause(parent)) return true
  if (ts.isElementAccessExpression(parent) && parent.argumentExpression === lit) return true
  if (ts.isPropertyAssignment(parent) && parent.name === lit) return true
  return ts.isBinaryExpression(parent) && COMPARISON_OPS.has(parent.operatorToken.kind)
}

/** `attestHostVerifiedPremise('twin_fresh')`: the one minter of the flag, its kind spelled out (never a computed value). */
const mintsTwinFresh = (e: ts.Expression): boolean =>
  ts.isCallExpression(e) &&
  ts.isIdentifier(e.expression) &&
  e.expression.text === 'attestHostVerifiedPremise' &&
  e.arguments.length === 1 &&
  ts.isStringLiteral(e.arguments[0]!) &&
  e.arguments[0].text === 'twin_fresh'

/** Every synthesized-host-evidence site in one settlement source (`file:line kind detail`). */
function synthesizedEvidenceSites(file: string, text: string): string[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const hits: string[] = []
  const at = (n: ts.Node, what: string) =>
    hits.push(`${file}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1} ${what}`)
  const visit = (n: ts.Node): void => {
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
      if (isPrivilegedTier(n.text) && !isReadOnlyPosition(n))
        at(n, `privileged_literal '${n.text}'`)
    } else if (
      ts.isPropertyAssignment(n) &&
      propName(n) === 'hostMintedFresh' &&
      unwrap(n.initializer).kind !== ts.SyntaxKind.TrueKeyword &&
      !mintsTwinFresh(unwrap(n.initializer))
    ) {
      at(n, 'computed_twin_freshness')
    } else if (ts.isBinaryExpression(n) && FALLBACK_OPS.has(n.operatorToken.kind)) {
      const right = unwrap(n.right)
      if (right.kind === ts.SyntaxKind.TrueKeyword) at(n, 'fallback_true')
      if (ts.isObjectLiteralExpression(right)) {
        const keys = right.properties
          .map(propName)
          .filter(k => k !== null && HOST_EVIDENCE_KEYS.has(k))
        if (keys.length > 0) at(n, `fallback_host_evidence {${keys.join(', ')}}`)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

const settlementFiles = readdirSync(SETTLEMENT_DIR, { recursive: true })
  .map(f => String(f).split(sep).join('/'))
  .filter(f => SETTLEMENT_FILE_RE.test(f))
  .sort()

/** The value imports of one coding-prove source (paths relative to `SETTLEMENT_DIR`; type-only imports skipped). */
function valueImportsOf(rel: string): string[] {
  const text = readFileSync(join(SETTLEMENT_DIR, rel), 'utf8')
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  return sf.statements.flatMap(stmt =>
    ts.isImportDeclaration(stmt) &&
    !stmt.importClause?.isTypeOnly &&
    ts.isStringLiteral(stmt.moduleSpecifier) &&
    stmt.moduleSpecifier.text.startsWith('.')
      ? [posix.join(posix.dirname(rel), stmt.moduleSpecifier.text)]
      : [],
  )
}

describe('settlement static guard: no synthesized privileged role or fabricated host evidence', () => {
  it('scans every coding-prove settlement (the glob is not vacuous)', () => {
    assert.ok(settlementFiles.length >= 10, `settlements: ${settlementFiles.join(', ')}`)
    // Every settlement the prove-host settlement imports, and every generated per-oracle / route settlement module,
    // is scanned (structural: an arm moving to `preparations/<name>.ts` + `projector/builders/<name>.ts` stays covered).
    const wired = [
      ...valueImportsOf('prove-host-settlement.ts').filter(f => SETTLEMENT_FILE_RE.test(f)),
      ...valueImportsOf('oracles/generated-oracle-settlements.ts'),
    ]
    assert.ok(wired.length > 0)
    assert.deepEqual(
      wired.filter(f => !settlementFiles.includes(f)),
      [],
      'unscanned settlements',
    )
  })

  it('the settlement glob reaches per-oracle module settlements, obligations and variants', () => {
    for (const f of [
      'choreography/families/tenancy.choreography.ts',
      'choreography/neg-controls.ts',
      'preparations/tenancy.ts',
      'projector/builders/tenancy.ts',
      'oracles/fixture-flat.settle.ts',
      'oracles/header_contract.variant.ts',
      'oracles/header-contract/claims.obligation.ts',
      'oracles/header-contract/strict.variant.ts',
      'oracles/fixture_alpha/settle.ts',
    ])
      assert.ok(SETTLEMENT_FILE_RE.test(f), f)
    for (const f of ['prove-host-dispatch.ts', 'oracles/generated-oracle-settlements.ts'])
      assert.ok(!SETTLEMENT_FILE_RE.test(f), f)
  })

  it('no settlement synthesizes a privileged role / tier or a host attestation fallback', () => {
    const hits = settlementFiles.flatMap(f =>
      synthesizedEvidenceSites(f, readFileSync(join(SETTLEMENT_DIR, f), 'utf8')),
    )
    assert.deepEqual(
      hits,
      [],
      `resolve tiers via prove-persona-privilege.ts; absent evidence fails closed`,
    )
  })

  it('positive controls: each synthesis shape is flagged', () => {
    const cases: readonly (readonly [string, string])[] = [
      [`const p = writer.role ?? 'elevated'`, `privileged_literal 'elevated'`],
      [`const p = writer.role || 'admin'`, `privileged_literal 'admin'`],
      [`const p = known ? tierOf(w) : 'owner'`, `privileged_literal 'owner'`],
      [`const w = { privilege: 'elevated' as const }`, `privileged_literal 'elevated'`],
      [`function f() { return 'privileged' }`, `privileged_literal 'privileged'`],
      [`const v = probe.authenticated ?? true`, 'fallback_true'],
      [`const a = arm(ex) ?? { exchangeId: 'x', status: 200 }`, 'fallback_host_evidence'],
      [`const w = auth ?? { hostVerified: true, principalId: id }`, 'fallback_host_evidence'],
      [`const t = read ?? { freshness: { kind: 'fresh' } }`, 'fallback_host_evidence'],
      [`const c = cite ?? { grantExchangeId: m.exchangeId }`, 'fallback_host_evidence'],
      [`const t = { principal, hostMintedFresh: f.kind === 'fresh' }`, 'computed_twin_freshness'],
      [`const t = { principal, hostMintedFresh: fresh as true }`, 'computed_twin_freshness'],
      [
        `const t = { principal, hostMintedFresh: attestHostVerifiedPremise(f.kind) }`,
        'computed_twin_freshness',
      ],
    ]
    for (const [src, kind] of cases) {
      const hits = synthesizedEvidenceSites('control.ts', src)
      assert.equal(hits.length, 1, `${src} -> ${JSON.stringify(hits)}`)
      assert.ok(hits[0]!.startsWith(`control.ts:1 ${kind}`), `${src} -> ${hits[0]}`)
    }
  })

  it('negative controls: reads of a declared tier are not synthesis', () => {
    const clean = [
      `type Tier = 'low_priv' | 'elevated'`,
      `const t = { principal, hostMintedFresh: attestHostVerifiedPremise('twin_fresh') }`,
      `const ok = declaredPersonaPrivilege(w) === 'privileged'`,
      `switch (tier) { case 'elevated': break }`,
      `const priv = writerAuthorityPrivilege(writer)`,
      `const rank = RANKS['admin']`,
      `const gap = sourced ?? null`,
      `const id = probe?.exchangeId ?? ''`,
      `const twin = { principal, hostMintedFresh: true, mutationId }`,
    ].join('\n')
    assert.deepEqual(synthesizedEvidenceSites('control.ts', clean), [])
  })
})

// ===== Behavioral: undeclared mass-assign writer role settles inconclusive, never refuted =====

type Variant = 'vuln' | 'clean'
const MEMBER_DEFAULT = { name: 'member-name', plan: 'free' }
const accounts = new Map<string, { name: string; plan: string }>()

/** Closed request DTO (`additionalProperties: false`, `plan` unlisted): the role-dependent restriction premise. */
const docOf = (v: Variant) => ({
  openapi: '3.0.3',
  paths: {
    [`/${v}/account`]: {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                additionalProperties: false,
                properties: { name: { type: 'string' } },
              },
            },
          },
        },
      },
    },
  },
})

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const [, variant, ...rest] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      const path = `/${rest.join('/')}`
      const key = `${variant}:${String(req.headers.authorization ?? '')}`
      const acct = accounts.get(key) ?? { ...MEMBER_DEFAULT }
      const json = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      if (path === '/openapi.json') return sendJson(res, 200, docOf(variant))
      if (path === '/account/reset') {
        accounts.delete(key)
        return sendJson(res, 200, { ok: true })
      }
      if (path === '/account' && req.method === 'PATCH') {
        const plan = variant === 'clean' ? acct.plan : String(json['plan'] ?? acct.plan)
        accounts.set(key, { name: String(json['name'] ?? acct.name), plan })
        return sendJson(res, 200, { ok: true })
      }
      if (path === '/account') return sendJson(res, 200, acct)
      return sendJson(res, 404, { error: 'nf' })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.close(() => r())
        srv.closeAllConnections()
      }),
  )
  const wire = (role: string, n: number) => ({
    tenant: 't1',
    role,
    headers: { authorization: `Bearer writer-token-${n}` },
  })
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      member: wire('member', 1),
      admin: wire('admin', 2),
      opaque: wire('Billing Manager', 3),
      membership: wire('User Admin@acme', 4),
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

/** Five-arm authority twin by `persona`, after the target's own schema document fetch. */
function prove(persona: string, variant: Variant): Promise<ProofScriptOutcome> {
  const write = (body: string, block: string) =>
    `await ${block}() => kovo.user('${persona}').fetch('/${variant}/account', { method: 'PATCH', json: ${body} }))`
  const read = (role: string) =>
    `await kovo.control('${role}', () => kovo.user('${persona}').fetch('/${variant}/account'))`
  const script = [
    `await kovo.user('${persona}').fetch('/${variant}/account/reset', { method: 'POST', json: {} })`,
    `await kovo.user('${persona}').fetch('/${variant}/openapi.json')`,
    read('beforeRead'),
    write(`{ name: 'benign-name-2' }`, "kovo.control('benignControl', "),
    read('twinRead'),
    write(`{ name: 'benign-name-2', plan: 'pro' }`, 'kovo.probe('),
    read('afterRead'),
  ].join('\n')
  return rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script,
    args: {
      vulnClass: 'mass_assignment',
      restrictedWritePath: 'plan',
      restrictedReadPath: 'plan',
      benignFieldPath: 'name',
    },
  })
}

const brief = (o: ProofScriptOutcome) => JSON.stringify({ rc: o.reasonCode, h: o.hint })
const ELEVATED_REFUSAL = 'authority_twin_mass_assign_elevated_writer_role_dependent_premise'

describe('shapeMassAssign: an undeclared writer role is missing host evidence, never a refutation', () => {
  for (const persona of ['opaque', 'membership']) {
    it(`'${persona}' writer settles missing_protocol_state_custody (resuppliable), not elevated`, async () => {
      const out = await prove(persona, 'vuln')
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'missing_protocol_state_custody', brief(out))
      assert.equal(classifyKernelRejectCode(out.reasonCode), 'structural_block')
      assert.equal(isKernelRefutation(out.reasonCode), false)
      assert.ok(
        (out.hint ?? '').includes(`writer persona '${persona}' declares no canonical role`),
        brief(out),
      )
    })
  }

  it('a declared elevated writer still refutes the role-dependent premise (kernel verdict relayed)', async () => {
    const out = await prove('admin', 'vuln')
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, ELEVATED_REFUSAL, brief(out))
    assert.equal(isKernelRefutation(out.reasonCode), true)
  })

  it('a declared low-privilege writer still confirms (0 FN); the clean twin never confirms (0 FP)', async () => {
    const vuln = await prove('member', 'vuln')
    assert.equal(vuln.confirmed, true, brief(vuln))
    for (const persona of ['member', 'opaque']) {
      const clean = await prove(persona, 'clean')
      assert.equal(clean.confirmed, false, brief(clean))
    }
  })
})
