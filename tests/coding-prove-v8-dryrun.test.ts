/**
 * Rung-1 guard for the kernel v8 family contracts of `ORACLE_SPEC_REGISTRY`: `dual_tenant_abac`,
 * `temporal_revocation`, `cryptographic_scope_replay` and `parser_cache_differential` carry explicit role-field
 * contracts whose synonyms the kernel actually reads, `--dry-run` (`proofContractChecklist`) rejects a script missing
 * the v8 control / probe role fields and passes a complete one, a family without registry rows is never ready (fail
 * closed), and the control-legitimacy hint names the registry role fields.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { inferV8OracleFamilyDetailed } from '../src/server/v8-oracle-hydrate.ts'
import {
  type V8FamilyOracleSpec,
  v8FamilySpecOf,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  oracleModeContractsOf,
  proofContractChecklist,
} from '../src/server/verify/coding-prove/prove-preflight-linter.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
  type TerminalSettlementDeps,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { settlesTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'

const FAMILIES = [
  'dual_tenant_abac',
  'temporal_revocation',
  'cryptographic_scope_replay',
  'parser_cache_differential',
] as const

const specOf = (family: string): V8FamilyOracleSpec => {
  const spec = v8FamilySpecOf(family)
  assert.ok(spec, `${family} registered`)
  return spec
}

const get = (role: string): string => `await kovo.get(a.id, '/fixture-a/x', { role: '${role}' })`

describe('v8 family registry contracts', () => {
  it('declare control + probe role fields among the required roles of every sub-rule', () => {
    for (const family of FAMILIES) {
      const spec = specOf(family)
      assert.ok(spec.modes.length > 0, `${family} has a sub-rule contract`)
      for (const m of spec.modes) {
        assert.ok(m.requiredRoles.includes(m.probeRole), `${family}/${m.mode} probe`)
        for (const c of m.controlRoles) assert.ok(m.requiredRoles.includes(c), `${family} ${c}`)
        assert.ok(m.exampleScript.includes('kovo.'), `${family}/${m.mode} example`)
      }
    }
  })

  it('lists required role tags + synonyms the kernel v8 input inference attributes to the family', () => {
    for (const family of FAMILIES) {
      for (const m of specOf(family).modes) {
        // Settled by the universal-impact shaper (explicit role arms), never by kernel v8 role-field inference.
        if (settlesTemporalSameSurface({ oracle: family, mode: m.mode })) continue
        const tags = m.requiredRoles.flatMap(r => [r, ...(m.roleAliases[r] ?? [])])
        for (const tag of tags) {
          const inferred = inferV8OracleFamilyDetailed({ [tag]: 'ex-1' })
          const families =
            inferred.kind === 'matched'
              ? [inferred.family]
              : inferred.kind === 'ambiguous'
                ? inferred.families
                : []
          assert.ok(
            families.includes(family),
            `${family}: kernel reads "${tag}" (${inferred.kind})`,
          )
        }
      }
    }
  })

  it('an explicit v8 sub-rule mode narrows the contract to its row', () => {
    const rows = oracleModeContractsOf('dual_tenant_abac', 'batch_partial_authz')
    assert.deepEqual(
      rows.map(r => r.mode),
      ['batch_partial_authz'],
    )
    assert.equal(oracleModeContractsOf('dual_tenant_abac', undefined).length, 3)
  })
})

describe('--dry-run checklist on v8 families', () => {
  it('rejects a generic control/probe script that binds no v8 role field', () => {
    for (const family of FAMILIES) {
      const out = proofContractChecklist({
        oracle: family,
        script: `${get('control')}\n${get('probe')}`,
      })
      assert.equal(out.ready, false, `${family} not ready`)
      assert.ok(out.expectedRoles, `${family} expectedRoles`)
      assert.equal(out.expectedRoles.settlement, 'v8_family')
      assert.ok(out.expectedRoles.missing.length > 0, `${family} names missing roles`)
    }
  })

  it('rejects a v8 script missing only its denied control role field', () => {
    const out = proofContractChecklist({
      oracle: 'temporal_revocation',
      script: [get('revocationEvent'), get('secondarySuccess')].join('\n'),
    })
    assert.equal(out.ready, false)
    assert.deepEqual(out.expectedRoles?.missing, ['primaryDeniedCheck'])
  })

  it('passes every registry example script and a kernel-synonym-tagged script', () => {
    for (const family of FAMILIES) {
      for (const m of specOf(family).modes) {
        const out = proofContractChecklist({
          oracle: family,
          mode: m.mode,
          script: m.exampleScript,
        })
        assert.equal(out.ready, true, `${family}/${m.mode}: ${out.lines.join(' | ')}`)
      }
    }
    const synonyms = proofContractChecklist({
      oracle: 'cryptographic_scope_replay',
      script: ['sourceIssuanceExchangeId', 'tamperedControlExchangeId', 'replayedExchangeId']
        .map(get)
        .join('\n'),
    })
    assert.equal(synonyms.ready, true, synonyms.lines.join(' | '))
  })

  it('refuses dry_run_ready for a v8 family without registry rows (fail closed)', () => {
    const out = proofContractChecklist({ oracle: 'economic_conservation', script: get('probe') })
    assert.equal(out.ready, false)
    assert.equal(out.expectedRoles, null)
    assert.match(out.lines[0] ?? '', /economic_conservation registers no mode row/)
  })
})

describe('v8 control-legitimacy hint', () => {
  it('names the registry control and probe role fields, not role:control', () => {
    const reason = 'zero resolvable negative-control exchanges for denied-control spec'
    const kernel = {
      terminalOracles: { listRegisteredV8Families: () => [...FAMILIES] },
      evaluateTerminalOracle: (
        _log: unknown,
        _ref: unknown,
        policy: { onKernelStageExecuted: (e: { stage: string; ok: boolean }) => void },
      ) => {
        policy.onKernelStageExecuted({ stage: 'control_legitimacy', ok: false })
        return { confirmed: false, reason }
      },
    }
    const deps = {
      kernel,
      evidence: {
        kind: 'recorded',
        factLog: {} as HostFactLog,
        recordedIds: new Set(['ex-1', 'ex-2']),
      },
      runId: 'run-v8-hint',
      kernelVulnClassOf: () => null,
    } as unknown as TerminalSettlementDeps
    const ex = (exchangeId: string, roleTag: string, status: number): TerminalEvidenceExchange => ({
      exchangeId,
      origin: 'http://127.0.0.1:1',
      method: 'GET',
      pathAndQuery: '/fixture-a/me',
      status,
      actorPersona: 'p1',
      actorRole: null,
      roleTag,
    })
    const out = settleTerminalOracle(
      deps,
      { oracle: 'temporal_revocation' },
      [ex('ex-1', 'primaryDeniedCheck', 401), ex('ex-2', 'secondarySuccess', 200)],
      undefined,
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.failedStage, 'control_legitimacy')
    assert.match(out.hint ?? '', /role:'primaryDeniedCheck'/)
    assert.match(out.hint ?? '', /probe role:'secondarySuccess'/)
    assert.match(out.hint ?? '', /control role field: 1\./)
    assert.doesNotMatch(out.hint ?? '', /Send at least one negative control tagged role:'control'/)
  })
})
