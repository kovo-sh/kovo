/**
 * `/kovo-ptc` container mount point. The host dir backing it is allocated and permission-normalized by
 * `allocatePtcHostDir` (`../sandbox/mount-manifest.ts`).
 *
 * The Programmatic Tool Calling runtime (host RPC server, `ptcExec` session op, worker client SDK, and the
 * bridge `op: 'ptc'` runner) is retired; only the mount-point constant survives until the mount itself is
 * removed from the mount manifest and warm pool.
 */
export const PTC_CONTAINER_DIR = '/kovo-ptc'
