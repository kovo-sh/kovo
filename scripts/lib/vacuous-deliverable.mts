/** The brief lint's one look at the base checkout: does a Design-Jam `## Deliverable Check` already pass there? */
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import {
  type DeliverableManifest,
  designJamAuthority,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'
import { type DesignJamGateFinding, finding } from './design-jam-brief-gates.mts'
import type { PoolOpAnswer } from './pool-op.mts'
import { packJson, unpackJson } from './pool-op-wire.mts'

const RULES_ASK = fileURLToPath(new URL('./deliverable-rules-ask.mts', import.meta.url))

/** Does every static rule of `manifest` hold on `repo`, or why nobody could tell (deliverable-rules-ask.mts). */
function staticRulesHold(manifest: DeliverableManifest, repo: string): PoolOpAnswer<boolean> {
  const r = spawnSync(process.execPath, [RULES_ASK, packJson({ repo, manifest })], {
    encoding: 'utf8',
  })
  if (r.status === 0) return unpackJson(r.stdout.trim()) as PoolOpAnswer<boolean>
  const why = (r.stderr || r.error?.message || 'no output').trim().split('\n').slice(-3).join(' | ')
  return { kind: 'no_verdict', cause: 'fault', reason: `exit=${r.status ?? 'none'} ${why}` }
}

/**
 * `DELIVERABLE_VACUOUS_ON_BASE`: a Design-Jam brief whose `## Deliverable Check` already passes on `repoRoot` (the
 * base checkout) as a whole: every `must_exist` AND `must_not_exist` rule holds there, so the manifest pins nothing
 * the stream ships. Synchronous (the dispatch lint is). `exit_commands` are never run at lint time: a manifest that
 * carries any is left to them (a behavioral pin the static rules cannot see). Null when the brief is not a jam brief
 * or its manifest is absent/invalid (the schema findings own those).
 */
export function vacuousDeliverableFinding(
  brief: string,
  repoRoot: string,
): DesignJamGateFinding | null {
  if (designJamAuthority(brief) === null) return null
  const parsed = parseDeliverableCheck(brief)
  if (parsed.kind !== 'present' || parsed.manifest.exit_commands.length > 0) return null
  const holds = staticRulesHold(parsed.manifest, repoRoot)
  if (holds.kind === 'no_verdict')
    return {
      ...finding(
        'DELIVERABLE_BASE_NO_VERDICT',
        parsed.line,
        `the rules were not read on ${repoRoot}: ${holds.reason}`,
        'nothing in the brief: lint it again once a pool node answers',
      ),
      rationale:
        'An infrastructure fault, not a fault of the brief: this host cannot parse the base checkout itself, and an ' +
        'unread manifest is never taken as one that pins something.',
    }
  if (!holds.value) return null
  const { must_exist, must_not_exist } = parsed.manifest
  return {
    ...finding(
      'DELIVERABLE_VACUOUS_ON_BASE',
      parsed.line,
      `all ${must_exist.length} must_exist and ${must_not_exist.length} must_not_exist rule(s) already pass on ${repoRoot}`,
      'a must_exist rule for a file/export/production_caller this stream adds, or a must_not_exist rule for a ' +
        'symbol/file this stream deletes (fails on base)',
    ),
    rationale:
      'A Deliverable Check that already passes on the base checkout cannot tell a finished stream from an empty one.',
  }
}
