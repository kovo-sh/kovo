/**
 * Which boot serves which round of a lab with PostgreSQL, also with the external services in a container beside the app.
 * Gate and lab: `helpers/lab-vm-wiring.ts`.
 *
 * @landing-docker-images postgres:16-alpine node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerVmSidecarSuite, registerVmWiringSuite } from './helpers/lab-vm-wiring.ts'

registerVmWiringSuite('postgres')
registerVmSidecarSuite()
