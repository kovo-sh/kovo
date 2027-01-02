/**
 * When the server dies, the next one that starts has its copies removed, and those of a server that runs on stay.
 * The cases: `helpers/installed-lab-copies-cases.ts`.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine mysql:8.4.2
 */
import { installedLab, serverDies } from './helpers/installed-lab-copies-cases.ts'

installedLab('a lost server', serverDies)
