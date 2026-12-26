/** Part 3 of the loopback chaos scenarios (`loopback-scenarios.test.ts`): its round-robin slice of `scenarios/*.ts`. */
import { defineLoopbackScenarioPart } from './sim-loopback-suite.ts'

await defineLoopbackScenarioPart(import.meta.url)
