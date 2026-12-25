/** The portability plans relay-container tests launch under, from the production classifier's own plan builder. */
import { workerPortabilityPlan } from '../../src/server/runtime/sandbox/container-runtime-profile.ts'

const linux = { selinux: false, vmBacked: false }

/** Rootful Docker: no user-namespace remap, `docker` CLI. */
export const ROOTFUL_DOCKER_PLAN = workerPortabilityPlan(
  { ...linux, engine: 'docker', rootless: false },
  false,
)
/** Rootless Podman: `--userns keep-id`, `podman` CLI. */
export const ROOTLESS_PODMAN_PLAN = workerPortabilityPlan(
  { ...linux, engine: 'podman', rootless: true },
  false,
)
/** Rootless Podman on an SELinux host: keep-id plus `relabel=private` binds. */
export const ROOTLESS_PODMAN_SELINUX_PLAN = workerPortabilityPlan(
  { engine: 'podman', rootless: true, selinux: true, vmBacked: false },
  false,
)
/** Rootless Docker: no safe mapping onto an owner-only dir. */
export const ROOTLESS_DOCKER_PLAN = workerPortabilityPlan(
  { ...linux, engine: 'docker', rootless: true },
  false,
)
