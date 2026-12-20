/**
 * pmr-8ca3b12e5308: a tag-free `kovo.diff` `protocol_state` round's host legs (`prove-protocol-state-diff-synthesis.ts`)
 * go through the ONE negative-control planner (family `protocol_state_diff`, arm `host_role_leg`), armed only for a
 * registry host role (`hostRoles`), and the dry run's auto-armer gate line agrees with the checklist's `host [...]`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { hostAnonControlGateOf } from '../src/server/verify/coding-prove/auto-armer/plan.ts'
import { autoArmerPreflightLines } from '../src/server/verify/coding-prove/auto-armer/preflight.ts'
import { ANY_ANON_CONTROL } from '../src/server/verify/coding-prove/prove-arm-plan.ts'
import { planNegControls } from '../src/server/verify/coding-prove/prove-neg-control-planner.ts'
import { oracleModeContractsOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const DIFF_CALLS = [
  ['protocol_state', 'csrf_bypass'],
  ['protocol_state', 'step_up_bypass'],
  ['protocol_state', 'jwt_oauth_bypass'],
  ['credential_redemption', undefined],
] as const

const anchor = { exchangeId: 'p', seq: 1, actorPersona: 'a' } as RecordedProveExchange

const sources = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap(d => {
    const path = join(dir, d.name)
    if (d.isDirectory()) return d.name === 'node_modules' ? [] : sources(path)
    return d.name.endsWith('.ts') ? [path] : []
  })

/** Production files importing any of `names` (by imported binding). */
function importersOf(names: readonly string[]): string[] {
  return ['src', 'worker']
    .flatMap(sources)
    .filter(path => {
      const sf = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest)
      return sf.statements.some(
        st =>
          ts.isImportDeclaration(st) &&
          st.importClause?.namedBindings !== undefined &&
          ts.isNamedImports(st.importClause.namedBindings) &&
          st.importClause.namedBindings.elements.some(e =>
            names.includes((e.propertyName ?? e.name).text),
          ),
      )
    })
    .map(path => relative('.', path).split(sep).join('/'))
}

describe('protocol_state kovo.diff host legs: one planner path', () => {
  test('only the planner sends a role-bound anonymous control (no bypassing sender)', () => {
    assert.deepEqual(importersOf(['sendRoleAnonControl']), [
      'src/server/verify/coding-prove/prove-neg-control-planner.ts',
    ])
    const synthesis = importersOf(['prepareExchange', 'dispatchPreparedExchange']).filter(p =>
      p.endsWith('prove-protocol-state-diff-synthesis.ts'),
    )
    assert.deepEqual(synthesis, [], 'the diff synthesis never sends a host leg on its own')
  })

  test('the planner arms a host role leg iff the mode contract declares it a host role', () => {
    for (const [oracle, mode] of DIFF_CALLS) {
      for (const contract of oracleModeContractsOf(oracle, mode)) {
        for (const role of contract.requiredRoles) {
          const arms = planNegControls({
            family: 'protocol_state_diff',
            contract,
            role,
            send: { kind: 'anon_replay', anchor, plan: ANY_ANON_CONTROL },
          })
          const armed = contract.hostRoles.includes(role)
          assert.equal(arms.length, armed ? 1 : 0, `${contract.mode} ${role}`)
          if (armed) assert.equal(arms[0]!.kind, 'host_role_leg')
        }
      }
    }
  })

  test('the dry-run gate line advertises the same host roles the checklist and planner arm', () => {
    for (const [oracle, mode] of DIFF_CALLS) {
      const contracts = oracleModeContractsOf(oracle, mode).filter(m => m.requiresAnonControl)
      const roles = [...new Set(contracts.flatMap(m => m.hostRoles))]
      assert.ok(roles.length > 0, `${oracle} ${mode ?? ''}`)
      const gate = hostAnonControlGateOf({ oracle, mode })
      assert.equal(gate.kind, 'host_role_legs', `${oracle} ${mode ?? ''}`)
      if (gate.kind === 'host_role_legs') assert.deepEqual(gate.roles, roles)
      const [line] = autoArmerPreflightLines({ oracle, mode }, () => {})
      assert.doesNotMatch(line!, /no host anonymous control/, `${oracle} ${mode ?? ''}`)
      assert.match(line!, new RegExp(`host role legs \\[${roles.join(', ')}\\] armed`))
      // The same-operation anon replay stays unarmed: the role legs are the only anonymous sends.
      const replay = planNegControls({
        family: 'anon_replay',
        call: { oracle, mode },
        probe: anchor,
        plan: ANY_ANON_CONTROL,
      })
      assert.deepEqual(replay, [])
    }
  })
})
