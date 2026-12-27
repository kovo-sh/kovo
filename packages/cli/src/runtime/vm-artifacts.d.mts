/** The part of `vm-artifacts.mjs` the server reads: which pinned snapshot-host bundle and guest image a CPU has. */
export interface SnapshotHostPins {
  readonly qemuVersion: string
  readonly image: { readonly file: string; readonly sha256: string }
}

export const SNAPSHOT_HOST_MANIFESTS: Readonly<Record<'x86_64' | 'aarch64', SnapshotHostPins>>
