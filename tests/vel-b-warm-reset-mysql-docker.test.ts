/**
 * The forks of an app on MySQL, on containers and on VM clones. Gate and app: `helpers/vel-b-mysql-family.ts`.
 *
 * @landing-docker-images mysql:8.0 node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerMysqlFamilyForkSuite } from './helpers/vel-b-mysql-family.ts'

registerMysqlFamilyForkSuite('mysql', 'mysql:8.0')
