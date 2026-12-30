/**
 * Which boot serves which round of a lab with MySQL. Gate and lab: `helpers/lab-vm-wiring.ts`.
 *
 * @landing-docker-images mysql:8.0 node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerVmWiringSuite } from './helpers/lab-vm-wiring.ts'

registerVmWiringSuite('mysql')
