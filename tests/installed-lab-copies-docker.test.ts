/**
 * Orders at once overspend a wallet of the racy shop on Postgres, and that is confirmed on private copies; its repaired twin never is.
 * The lab itself takes no order.
 * The cases: `helpers/installed-lab-copies-cases.ts`.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine mysql:8.4.2
 */
import { installedLab, orders } from './helpers/installed-lab-copies-cases.ts'

installedLab('postgres', () => orders('postgres'))
