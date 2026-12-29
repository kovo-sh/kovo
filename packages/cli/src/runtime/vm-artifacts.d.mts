import type * as fs from 'node:fs/promises'

/** The part of `vm-artifacts.mjs` the server reads: which pinned snapshot-host bundle a CPU has, and whether it is intact. */
export interface SnapshotHostPins {
  readonly qemuVersion: string
  readonly image: { readonly file: string; readonly sha256: string }
}

export const SNAPSHOT_HOST_MANIFESTS: Readonly<Record<'x86_64' | 'aarch64', SnapshotHostPins>>

/** `process.arch` as the artifacts spell it; `null` for a CPU nothing is pinned for. */
export function vmArch(nodeArch: string): 'x86_64' | 'aarch64' | null

/** The CPU whose pinned snapshot-host bundle a host runs, or why it runs none (macOS, Apple Silicon included). */
export type SnapshotHostTarget =
  | { readonly kind: 'pinned'; readonly arch: 'x86_64' | 'aarch64' }
  | {
      readonly kind: 'unsupported'
      readonly gap: { readonly reason: string; readonly detail: string }
    }

export function snapshotHostTarget(platform: string, nodeArch: string): SnapshotHostTarget

/** Why the unpacked QEMU and socat bundle under `kovoHome` differs from its pins; empty when every byte matches. */
export function snapshotBundleGaps(
  ctx: { readonly fs: typeof fs },
  opts: { readonly kovoHome: string },
): Promise<readonly { readonly reason: string; readonly detail: string }[]>
