/**
 * When the gate dies in the middle of a proof, nothing false comes out and the lab is frozen again.
 * The cases: `helpers/installed-lab-copies-cases.ts`.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine mysql:8.4.2
 */
import { gateDies, installedLab } from './helpers/installed-lab-copies-cases.ts'

installedLab('a lost gate', gateDies)
