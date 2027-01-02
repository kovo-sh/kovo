/** Type surface for `pool-artifact-pull.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { SshExec } from './pool-node-probe.mts'
import type { ExecCmd } from './pool-remote-run.mts'
export interface PullArtifact {
  readonly remoteRel: string
  readonly localPath: string
}
export interface PulledArtifact extends PullArtifact {
  readonly status: string
  readonly sha256: string | null
}
export declare function parsePullArtifact(
  spec: unknown,
  opts?: { readonly cwd?: string },
): PullArtifact
export declare function buildArtifactStageScript(
  artifacts: readonly PullArtifact[] | null | undefined,
): string[]
export declare function pullRemoteArtifacts(
  run: {
    readonly host: string
    readonly remoteTmp: string
    readonly artifacts: readonly PullArtifact[]
    readonly connectSec: string
  },
  deps: {
    readonly sshProbe: SshExec
    readonly execCmd: ExecCmd
    readonly scpBin: string
    readonly sshTimeoutMs: number
    readonly env: NodeJS.ProcessEnv
  },
): Promise<PulledArtifact[]>
export declare function artifactExit(
  exitCode: number,
  results: readonly PulledArtifact[] | null | undefined,
): {
  readonly exitCode: number
  readonly failed: readonly PulledArtifact[]
  readonly reason?: string
}
