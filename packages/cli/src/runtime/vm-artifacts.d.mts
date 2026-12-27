/** The part of `vm-artifacts.mjs` the server reads: which pinned snapshot-host bundle and guest image a CPU has. */
export interface SnapshotHostPins {
  readonly qemuVersion: string
  readonly image: { readonly file: string; readonly sha256: string }
}

export const SNAPSHOT_HOST_MANIFESTS: Readonly<Record<'x86_64' | 'aarch64', SnapshotHostPins>>

/** `process.arch` as the artifacts spell it; `null` for a CPU nothing is pinned for. */
export function vmArch(nodeArch: string): 'x86_64' | 'aarch64' | null
