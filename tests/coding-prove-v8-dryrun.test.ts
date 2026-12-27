/**
 * Rung-1 guard for the kernel v8 family contracts of `ORACLE_SPEC_REGISTRY`: `dual_tenant_abac`,
 * `temporal_revocation`, `cryptographic_scope_replay` and `parser_cache_differential` carry explicit role-field
 * contracts whose synonyms the kernel actually reads, the host `--dry-run` lists each family's registry mode contracts
 * verbatim (never a script scan), a family without registry rows is never ready (fail closed), and the
 * control-legitimacy hint names the registry role fields.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { inferV8OracleFamilyDetailed } from '../src/server/v8-oracle-hydrate.ts'
import {
  type V8FamilyOracleSpec,
  v8FamilySpecOf,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { oracleModeContractsOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
  type TerminalSettlementDeps,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { settlesTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'
import { dryRunContract } from './helpers/example-contract-check.ts'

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

/** The three arms of a scope replay, by the role names a script binds. */
const SCOPE_REPLAY_ROLES = [
  'sourceValidIssuance',
  'tamperedSignatureControl',
  'replayedAcceptance',
] as const

const get = (role: string): string => {
  const block =
    role === 'control' || role === 'probe' ? `kovo.${role}(` : `kovo.control('${role}', `
  return `await ${block}() => kovo.user('alice').fetch('/fixture-a/x'))`
}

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

describe('--dry-run registry contract on v8 families', () => {
  it('lists every registry mode contract of the family verbatim, whatever the script binds', async () => {
    for (const family of FAMILIES) {
      const out = await dryRunContract({
        oracle: family,
        script: `${get('control')}\n${get('probe')}`,
      })
      assert.equal(out.ready, true, `${family}: ${out.lines.join(' | ')}`)
      assert.equal(out.expectedRoles, null, 'a dry run never scans the script for roles')
      for (const m of specOf(family).modes)
        assert.ok(
          out.lines.some(l => l.startsWith(`mode ${m.mode} (`)),
          `${family}/${m.mode}: ${out.lines.join(' | ')}`,
        )
    }
  })

  it('passes every registry example script and a script binding every required role by name', async () => {
    for (const family of FAMILIES) {
      for (const m of specOf(family).modes) {
        const out = await dryRunContract({
          oracle: family,
          mode: m.mode,
          script: m.exampleScript,
        })
        assert.equal(out.ready, true, `${family}/${m.mode}: ${out.lines.join(' | ')}`)
      }
    }
    const named = await dryRunContract({
      oracle: 'cryptographic_scope_replay',
      script: SCOPE_REPLAY_ROLES.map(get).join('\n'),
    })
    assert.equal(named.ready, true, named.lines.join(' | '))
  })

  it('refuses each kernel request field (`<role>ExchangeId`) as a kovo.control slot, naming it', async () => {
    const fields = ['sourceIssuanceExchangeId', 'tamperedControlExchangeId', 'replayedExchangeId']
    for (const field of fields)
      await assert.rejects(
        dryRunContract({ oracle: 'cryptographic_scope_replay', script: get(field) }),
        (err: Error) =>
          err.message.includes('sandbox_api_misuse') &&
          err.message.includes(`got "${field}"; values: `),
        field,
      )
  })
})

describe('v8 control-legitimacy hint', () => {
  it('relays the kernel reason verbatim, with no control-slot recipe', () => {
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
    assert.equal(out.hint, reason)
  })
})
