// The build phase of `kovo lab boot`: the base images, the build folders, Kovo's sealed builder, then every built service,
// and for a build that failed, why.
import { join } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { baseImagesLabel, stageBaseImages } from './lab-base-images.mjs'
import { buildkitErrors, diagnoseRegistryFault } from './lab-boot-diagnostics.mjs'
import { failed, ownBuildFailed } from './lab-boot-result.mjs'
import { stageBuildFolders } from './lab-build-folder.mjs'
import { buildReach, settleBuildHosts } from './lab-build-hosts.mjs'
import { buildLabel, buildSubject, labModelValues, valueMask, withBuildHeartbeat } from './lab-build-progress.mjs'
import { BUILDKIT_IMAGE, buildDownloads, diagnoseBuilder, startLabBuild, stopLabBuild } from './lab-build.mjs'
import { FILES_HERE, filesInDistro } from './lab-client-files.mjs'
import { diagnoseBuildBlocks } from './lab-egress.mjs'
import { kovoEmulateBuild } from './lab-emulate-layer.mjs'
import { LAB_BOOT_WAIT_MS } from './lab-engine.mjs'
import { labBuildOverride } from './lab-image-names.mjs'
import { buildFailureLog, output } from './lab-network.mjs'
import { getOwnImage } from './lab-own-images.mjs'

/**
 * @typedef {import('./lab-boot-result.mjs').BuildHostsReport} BuildHostsReport
 * @typedef {import('./lab-boot-result.mjs').EgressReport} EgressReport
 * @typedef {import('./lab-boot-result.mjs').LabBootInput} LabBootInput
 * @typedef {import('./lab-boot-result.mjs').LabBootFailure} LabBootFailure
 * @typedef {import('./lab-boot-result.mjs').LabCtx} LabCtx
 * @typedef {import('./lab-boot-result.mjs').LabProgress} LabProgress
 * @typedef {{
 *   files: Extract<import('./lab-files.mjs').LabFiles, { kind: 'written' }>,
 *   source: Exclude<import('./setup-windows.mjs').LabSource, { kind: 'blocked' }>,
 *   lab: import('./lab-egress.mjs').LabCompose, model: any,
 *   baseImages: Exclude<ReturnType<typeof import('./lab-base-images.mjs').planBaseImages>, { kind: 'refused' | 'platform_needed' }>,
 *   builds: string[], names: ReturnType<typeof import('./lab-image-names.mjs').labImageNames>, sidecars: string[],
 *   externalServices: import('./lab-boot-result.mjs').ExternalService[], faked: Set<string>,
 *   fakedHosts: Awaited<ReturnType<typeof import('./lab-vendors.mjs').fakedVendorHosts>>,
 *   net: Parameters<typeof startLabBuild>[2]['net'], composeVersion: string,
 *   stage: (label: string) => LabProgress, onDownload: import('./lab-own-images.mjs').OnDownload,
 *   outOfMemory: (what: string, texts: string[], boot: import('./lab-boot-diagnostics.mjs').BootStops | null) =>
 *     ReturnType<typeof import('./lab-boot-diagnostics.mjs').diagnoseOutOfMemory>,
 * }} LabBuildPlan what the boot settled before it builds: `builds` are the services to build, `sidecars` those that are
 *   Kovo's fake vendors, `faked` the hosts of `fakedHosts`, `net` the subnet of the build network,
 *   `composeVersion` as Compose prints it; `stage` publishes the
 *   next stage of the boot, `onDownload` a download within the stage that runs, and `outOfMemory` says whether the
 *   sandbox ran out of memory
 */

/**
 * Build every service of the lab that has a build.
 * @param {LabCtx} ctx @param {LabBootInput} input @param {LabBuildPlan} plan
 * @param {import('./lab-boot-result.mjs').LabBootSecrets} secrets
 * @param {import('./lab-boot-result.mjs').BootSink} egress filled with the base images' registries, the build gate's report
 *   and the build hosts, also when a build failed
 * @returns {Promise<{ kind: 'built' } | LabBootFailure>}
 */
export async function buildLab(ctx, input, plan, secrets, egress) {
  const { engine } = input
  const { files, source, lab, model, baseImages, builds, names, sidecars, externalServices, faked, fakedHosts, net } = plan
  const { composeVersion, stage, onDownload, outOfMemory } = plan
  const { repoDir, shown, project, git, prepared } = files
  const labRoot = source.path
  const clientFiles = source.kind === 'distro' ? filesInDistro(ctx) : FILES_HERE
  const pulled = await stageBaseImages(engine, { home: input.home, project, plan: baseImages, files: clientFiles },
    missing => stage(baseImagesLabel(baseImages.refs, missing)),
    ref => onDownload(`pulling the base image ${ref}: the connection failed, trying again`, null),
  )
  if (pulled.kind === 'failed') {
    const services = [{ name: 'base images', healthy: false, logTail: pulled.logTail }]
    if (pulled.fixBy === 'this_computer') return failed('build', pulled.fixBy, services, pulled.reason)
    const fault = diagnoseRegistryFault('Pulling the base images', pulled.logTail.join('\n'))
    if (fault.kind === 'network') return failed('build', 'network', services, fault.hint)
    return failed('build', pulled.fixBy, services, pulled.reason)
  }
  egress.registries = baseImages.registries
  const dir = join(pulled.dir, 'dockerfiles')
  const engineDir = clientFiles.seen(dir)
  const folders = await stageBuildFolders(model, { root: labRoot, hostRoot: repoDir, shown, git, dir, engineDir })
  if (folders.kind === 'failed') {
    await clientFiles.clear(pulled.dir)
    return failed('build', folders.fixBy, [], redactText(folders.reason))
  }
  if (Object.keys(folders.dockerfiles).length > 0) {
    const given = await clientFiles.give(dir)
    if (given.kind === 'failed') {
      await clientFiles.clear(pulled.dir)
      return failed('build', 'kovo', [], redactText(`Kovo could not copy the lab's Dockerfiles into its sandbox: ${given.reason}`))
    }
  }
  if (builds.length > 0) {
    // `docker buildx create` would download it itself, without a word.
    const image = await getOwnImage(engine, BUILDKIT_IMAGE, "Kovo's image builder", onDownload)
    if (image.kind === 'failed') {
      await clientFiles.clear(pulled.dir)
      return failed('build', image.fixBy, [], image.reason)
    }
  }
  const reach = buildReach(prepared.buildHosts, input.learnBuildHosts)
  const gate = builds.length === 0 ? null : await startLabBuild(ctx, engine, {
    project, externalServices, reach, fakedHosts: [...faked], net, composeVersion, files: clientFiles,
    // From here on, with every image on this computer: a long download uses up none of the gate's time to start.
    deadline: ctx.now() + LAB_BOOT_WAIT_MS,
  })
  if (gate?.kind === 'failed') {
    await clientFiles.clear(pulled.dir)
    const logs = gate.logTail.length === 0 ? [] : [{ name: 'kovo-builder', healthy: false, logTail: gate.logTail }]
    return failed('build', gate.fixBy, logs, gate.reason)
  }
  // The base images' layouts as named build contexts (`lab-base-images.mjs`), the Dockerfiles with their ignore files and the
  // lab's own names for what is built (`lab-image-names.mjs`), on stdin like the `up` override.
  const buildInput = Buffer.from(labBuildOverride(pulled.override, model, names, folders.dockerfiles))
  let ended = /** @type {{ report: EgressReport, hosts: BuildHostsReport } | null} */ (null)
  /** Remove the builder and its gate and settle the build hosts, once. @param {boolean} completed every image was built */
  const endBuild = async completed => {
    if (gate === null || ended !== null) return ended
    const report = await stopLabBuild(engine, gate)
    const hosts = settleBuildHosts(repoDir, reach, { allow: gate.gate.allow, reached: report.reached, completed })
    egress.reports.push(report)
    egress.buildHosts = hosts
    return (ended = { report, hosts })
  }
  const given = [...secrets.lab, ...secrets.clerk].map(s => s.value)
  const mask = valueMask([...labModelValues(model), ...given, ...(gate === null ? [] : [gate.gate.proxy])])
  const readDownloads = gate === null ? null : buildDownloads(engine, gate)
  try {
    for (const name of builds) {
      const subject = buildSubject(model, name, labRoot)
      const base = stage(buildLabel(subject))
      const flags = [...(gate?.buildArgs ?? []), name]
      const emulated = sidecars.includes(name)
      const heartbeat = { report: input.onProgress, base, emulate: emulated, now: ctx.now, subject, mask, readDownloads }
      const built = await withBuildHeartbeat(heartbeat, onLine =>
        lab(['-f', '-', 'build', ...flags], { input: buildInput, onLine }),
      )
      if (built.code !== 0) {
        const services = [{ name, healthy: false, logTail: buildFailureLog(output(built)) }]
        const oom = await outOfMemory(`Building ${name}`, [output(built)], null)
        if (oom.kind === 'out_of_memory') return failed('build', oom.fixBy, services, oom.hint)
        const builder = gate === null ? null : await diagnoseBuilder(engine, gate, name, built)
        if (builder?.kind === 'builder_failed')
          return failed('build', 'kovo', [...services, { name: 'kovo-builder', healthy: false, logTail: builder.logTail }], builder.reason)
        // A download the gate blocked is not the lab file's fault: read what it blocked first.
        const end = await endBuild(false)
        const buildHosts = end?.hosts.kind === 'learned' ? end.hosts.hosts : reach.hosts
        const own = kovoEmulateBuild(model.services[name])
        // The gate's report covers every build of this boot: Kovo's own image counts only the hosts its own log names.
        const attempts = (end?.report.attempts ?? []).filter(a => !own || output(built).includes(a.host))
        const blocks = end === null
          ? null
          : diagnoseBuildBlocks({ ...end.report, attempts }, { service: name, log: output(built), faked: fakedHosts, buildHosts })
        if (blocks !== null && blocks.kind !== 'none')
          return failed('build', blocks.kind === 'build_hosts_blocked' ? 'build_hosts' : 'compose_file', services, blocks.hint)
        const fault = diagnoseRegistryFault(`Building ${name}`, buildkitErrors(output(built)))
        if (fault.kind === 'network') return failed('build', 'network', services, fault.hint)
        if (own) return ownBuildFailed(ctx, name, services)
        // A path the build put together itself (`$DIR/build.sh`) is one that Kovo could not see.
        const unseen = folders.dockerfiles[name] !== undefined && output(built).includes('.kovo/')
          ? ' If the log misses a file in .kovo/: an image gets only those whose path (`.kovo/<file>`) the Dockerfile, the lab ' +
            "file or the app's code names, and never Kovo's own (`.env`, `lab.json`, the lab file)."
          : ''
        const hint = `Building ${name} failed. Fix ${shown} (or the Dockerfile it builds) using the log tail, then retry.${unseen}`
        return failed('build', 'compose_file', services, hint)
      }
    }
    await endBuild(true)
  } finally {
    await endBuild(false)
    await clientFiles.clear(pulled.dir)
  }
  return { kind: 'built' }
}
