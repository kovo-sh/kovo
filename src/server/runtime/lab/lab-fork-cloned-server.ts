/**
 * Engine-agnostic per-fork cloned database servers on per-fork `--internal` networks (`layer: runtime`, shared by
 * `lab-fork-coordinator.ts` through `lab-fork-pg-route.ts`). A fork never shares a network, a
 * server, a role or a socket with a live database server: it runs on its own bridge, where its own server answers every
 * name the live one answers, so no DNS spelling, IP format, config file or role change can reach the live one. Each
 * engine plugs in one {@link ClonedServerAdapter} (`lab-fork-pg-server.ts`: PostgreSQL) for what only it knows: its
 * own attested settings, its `S_0` dump + restore, its server command and its readiness probe.
 *
 *   - {@link inspectClonedServerSpec}: the live server as the engine and the server attest it: image, its mounts and
 *     image `VOLUME`s, the data directory owner (`uid:gid`, never root), and every DNS name it (and each host-known
 *     front of it, a booted lab's `kovo-db-tap`) answers on the live network; the adapter adds the server's own facts.
 *   - {@link freezeServerS0}: once per live server per run, the adapter's staged dump restored into a labelled `S_0`
 *     data volume by a `--rm --network none` init container on the server's own image.
 *   - {@link startForkIsolation}: a fresh `kovo-lab-forknet-<hex>` `--internal` bridge (`inhibit_ipv4`: no gateway
 *     address, so no host service answers on it) and, per server, a volume clone of `S_0` served by a hardened
 *     container ONLY on that bridge (non-root, `--cap-drop ALL`, `no-new-privileges`, `--read-only`) answering every
 *     attested live name with `--network-alias`; a booted lab's fork gets its own `kovo-net-sinkhole` there, and every
 *     attested bridgeable live peer (never a live server or a front of one) is dual-homed onto it
 *     (`lab-fork-pg-bridge.ts`).
 *   - Every container and volume is named in the run's write-ahead record before it is created; the bridge carries the
 *     run's `dev.kovo.lab` / `dev.kovo.run` labels from its atomic creation (`ContainerSupervisor.recover` reaps it by
 *     label). {@link stopForkIsolation} reaps every resource the ledger holds, whatever step failed.
 *
 * This path only re-exports; the code lives beside it, one module per responsibility:
 * `lab-fork-cloned-server-contracts.ts`, `-inspect.ts` (the live server's attested facts), `-s0.ts` (the frozen copy) and
 * `-isolation.ts` (a fork's bridge, clones, ledger and reap). None of them imports this file.
 */
export {
  clonedServerAdapterFor,
  forkVolumeIo,
  hostForkIo,
  isClonedServerEngine,
} from './lab-fork-cloned-server-contracts.ts'
export type {
  ClonedServerAdapter,
  ClonedServerBase,
  ClonedServerEngineFacts,
  ClonedServerLive,
  ClonedServerS0,
  ClonedServerS0Restore,
  ClonedServerSpec,
  ForkIo,
  ForkSupervisor,
} from './lab-fork-cloned-server-contracts.ts'
export {
  assertPlainPath,
  attestedNames,
  endpointOn,
  inspectClonedServerSpec,
} from './lab-fork-cloned-server-inspect.ts'
export { dropServerS0, freezeServerS0 } from './lab-fork-cloned-server-s0.ts'
export {
  relayImageOf,
  startForkIsolation,
  stopForkIsolation,
} from './lab-fork-cloned-server-isolation.ts'
export type {
  ForkIsolation,
  ForkLedger,
  LabForkRelayImage,
  StartedForkIsolation,
} from './lab-fork-cloned-server-isolation.ts'
