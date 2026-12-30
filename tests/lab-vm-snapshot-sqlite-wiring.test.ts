/**
 * Which boot serves which round of a lab with a SQLite file. Gate and lab: `helpers/lab-vm-wiring.ts`.
 *
 * @landing-docker-images python:3.12-alpine node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerVmWiringSuite } from './helpers/lab-vm-wiring.ts'

registerVmWiringSuite('sqlite')
