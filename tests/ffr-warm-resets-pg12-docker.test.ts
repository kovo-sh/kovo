/**
 * Rung 1 (real engine): `ffr-warm-resets-pg-docker.test.ts` with PostgreSQL 12, which starts and stops its server in
 * another way. Gate and containment are the same.
 *
 * @landing-docker-images postgres:12-alpine node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerForkIsolationSuite } from './helpers/fork-real-db-lab.ts'
import { postgresFlavor } from './helpers/fork-real-pg-flavor.ts'

registerForkIsolationSuite(postgresFlavor('postgres:12-alpine'))
