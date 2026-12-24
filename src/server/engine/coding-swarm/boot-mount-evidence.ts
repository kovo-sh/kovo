/**
 * The run's pre-Turn-0 mount-prefix evidence (`SwarmRouteLedger.probeMountSpecs` `extra`): every host-attested wire fact
 * that already exists before the Root's first LLM call, so a context-mounted served spec (`/app-ctx/v3/api-docs`) is
 * probed even when no persona auth pathname and no `GET /` landing exist (a Basic-Auth target whose root is a `404`).
 * Pure projection of host facts: no regex, no framework vocabulary.
 */
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import type { MountPrefixEvidence } from '../../core/url/mount-prefix.ts'
import { opPathsOf } from './route-mount-prefix.ts'

/**
 * The boot evidence sources: the operator target URL, the Phase-0 vault frames, the floor's live `2xx` ops, and the
 * health pathname a host health check saw the target origin answer on (`originBootFactsOf`; `null`: none recorded).
 */
export interface BootMountEvidenceInput {
  readonly target: string
  readonly vault: Pick<KovoScanRuntime['vault'], 'listTemplates' | 'listConcreteGets'>
  readonly ok2xxOps: Iterable<string>
  readonly healthPath: string | null
}

/**
 * `live_shape` evidence: the floor's `2xx` op paths, the vault's `captured` templates (a declared or placeholder row is
 * no wire fact: a mount-less spec would outvote the real mount), and the vault-attested concrete `2xx`
 * GETs on the target's origin (`pathAndQuery`); plus the target URL's own pathname (`target_path`) when it is not `/`,
 * and the recorded health pathname (`health_path`) when it is not `/`.
 */
export function bootMountEvidenceOf(i: BootMountEvidenceInput): MountPrefixEvidence[] {
  const target = new URL(i.target)
  const live = [
    ...opPathsOf(i.ok2xxOps),
    ...i.vault.listTemplates().flatMap(t => (t.provenance === 'captured' ? [t.pathTemplate] : [])),
    ...i.vault
      .listConcreteGets()
      .filter(g => g.origin === target.origin)
      .map(g => g.pathAndQuery),
  ]
  return [
    ...[...new Set(live)].map(path => ({ kind: 'live_shape' as const, path })),
    ...(target.pathname === '/' ? [] : [{ kind: 'target_path' as const, path: target.pathname }]),
    ...(i.healthPath === null || i.healthPath === '/'
      ? []
      : [{ kind: 'health_path' as const, path: i.healthPath }]),
  ]
}
