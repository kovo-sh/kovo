/**
 * Rung 1 (real engine) for the forks of a PostgreSQL 16 app (12: `ffr-warm-resets-pg12-docker.test.ts`): the REAL
 * coordinator freezes a live server and forks its app, once on containers alone and once on clones of the run's VM
 * template. Both start from exactly the same databases, share nothing, and leave nothing (`helpers/fork-real-db-lab.ts`).
 *
 * Gate: runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it (never pulled). The clone
 * cases run wherever `~/.kovo` makes this a cloning host; with `KOVO_REQUIRE_KVM_TESTS=1` too they provision one and
 * FAIL without it.
 * A fork-runtime diff runs it before landing (merge-stream.sh `run_docker_fidelity`), on a node that holds these images:
 * @landing-docker-images postgres:16-alpine node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerForkIsolationSuite } from './helpers/fork-real-db-lab.ts'
import { postgresFlavor } from './helpers/fork-real-pg-flavor.ts'

registerForkIsolationSuite(postgresFlavor('postgres:16-alpine'))
