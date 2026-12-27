/**
 * Which container engine a command or a container id belongs to (`layer: core`, pure types): the host's own, or the one
 * running inside one guest VM clone. Container ids, networks and DB executors of one engine name nothing in another, so
 * whatever carries them carries its endpoint: a guest one never type-checks where the host's is required.
 */
export type EngineEndpoint =
  | { readonly kind: 'host' }
  | {
      readonly kind: 'guest'
      /** The VM clone whose engine this is. */
      readonly cloneId: string
      /** The host-side socket path the guest engine's API is forwarded on. */
      readonly engineSocketPath: string
    }

export type HostEngineEndpoint = Extract<EngineEndpoint, { readonly kind: 'host' }>
