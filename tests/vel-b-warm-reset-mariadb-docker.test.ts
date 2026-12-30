/**
 * The forks of an app on MariaDB, on containers and on VM clones. Gate and app: `helpers/vel-b-mysql-family.ts`.
 *
 * @landing-docker-images mariadb:11.4 node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerMysqlFamilyForkSuite } from './helpers/vel-b-mysql-family.ts'

registerMysqlFamilyForkSuite('mariadb', 'mariadb:11.4')
