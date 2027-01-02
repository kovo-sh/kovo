// The wall between containers and the machine their Docker engine runs in. A lab network has no way out, but Docker still
// lets every container reach the engine's machine on the network's gateway address (`10.x.y.1`): the ssh port of Kovo's VM,
// or on Windows whatever the user's other WSL distros listen on. An app under test has no business there, so new connections
// from container networks to that machine are dropped. Name lookups (port 53) stay open, and so do answers to connections the
// machine itself opened (published ports). Kovo's egress gate and DNS are containers on the lab's own networks: that traffic
// never reaches the machine, so the wall does not see it.
//
// Docker never touches the INPUT chain, so the rules outlast a restart of Docker. What puts them back after a restart of the
// machine, before Docker starts any container:
//   Kovo VM, Colima VM   a boot service in the guest ({@link guestWallCommand}: OpenRC on Alpine, systemd on Ubuntu)
//   WSL distro           the CLI, which is the only thing that starts dockerd there (`windows-engine.mjs`)
//   rootless Docker      the program RootlessKit runs as dockerd ({@link walledDockerd}), in the network the engine makes
const CHAIN = 'KOVO-LABS'
const NFT_TABLE = 'kovo_labs'
const GUEST_SCRIPT = '/usr/local/sbin/kovo-lab-wall'
const GUEST_SERVICE = 'kovo-lab-wall'

/**
 * @typedef {'machine' | 'labs'} WallScope
 *   `machine`: Kovo owns the whole machine (or network namespace), so everything that does not come from its own network
 *   devices comes from a container. By exclusion, because a lab file may name its bridge as it likes.
 *   `labs`: WSL distros share one network, so only what comes from a Docker bridge with a lab address (`lab-dns.mjs` puts
 *   every lab network in 10.0.0.0/8) is Kovo's to drop: the user's own Docker or Kubernetes in another distro keeps working.
 *   A container's IPv6 address does not tell whose it is, so IPv6 is dropped from every Docker bridge.
 */

/** Which packets enter the chain. @param {WallScope} scope @param {'iptables' | 'ip6tables'} tool */
function match(scope, tool) {
  switch (scope) {
    case 'machine':
      return ''
    case 'labs':
      return tool === 'iptables' ? '-i br-+ -s 10.0.0.0/8 ' : '-i br-+ '
    default:
      throw new Error(`unknown wall scope: ${JSON.stringify(/** @type {never} */ (scope))}`)
  }
}

/** Without network devices of its own to spare, the wall would lock Kovo out of its VM: then it fails instead. */
const OWN_DEVICES = `up=
for nic in /sys/class/net/*; do if [ -e "$nic/device" ]; then up="$up \${nic##*/}"; fi; done
while read -r dev to _; do
  case "$to $up " in "00000000 "*" $dev "*) ;; "00000000 "*) up="$up $dev" ;; esac
done </proc/net/route
if [ -z "$up" ]; then echo 'kovo-lab-wall: found no network device' >&2; exit 1; fi
up="lo$up"`

/** nft alone: a rootless engine on a computer without iptables. */
const NFT_WALL = `devices=
for dev in $up; do devices="$devices\\"$dev\\", "; done
nft -f - <<KOVO_NFT
table inet ${NFT_TABLE}
delete table inet ${NFT_TABLE}
table inet ${NFT_TABLE} {
  chain input {
    type filter hook input priority -10; policy accept;
    iifname { $devices } accept
    ct state established,related accept
    udp dport 53 accept
    tcp dport 53 accept
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
    drop
  }
}
KOVO_NFT`

/**
 * Root shell script that puts up the wall, or puts it up again: each rule set is replaced in one step, so there is no moment
 * without it. It fails when it cannot. @param {WallScope} scope
 */
export function labWallScript(scope) {
  const whole = scope === 'machine'
  const wall = `wall() {
  tool=$1
  from=$2
  {
    echo '*filter'
    echo ':${CHAIN} - [0:0]'
    for dev in $up; do echo "-A ${CHAIN} -i $dev -j RETURN"; done
    echo '-A ${CHAIN} -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN'
    echo '-A ${CHAIN} -p udp --dport 53 -j RETURN'
    echo '-A ${CHAIN} -p tcp --dport 53 -j RETURN'
    if [ "$tool" = ip6tables ]; then
      for type in 135 136; do echo "-A ${CHAIN} -p ipv6-icmp --icmpv6-type $type -j RETURN"; done
    fi
    echo '-A ${CHAIN} -j DROP'
    echo COMMIT
  } | "$tool-restore" -w --noflush
  # $from is several words.
  # shellcheck disable=SC2086
  "$tool" -w -C INPUT $from-j ${CHAIN} 2>/dev/null || "$tool" -w -I INPUT 1 $from-j ${CHAIN}
}`
  const tables = `wall iptables '${match(scope, 'iptables')}'
if [ -e /proc/net/if_inet6 ]; then wall ip6tables '${match(scope, 'ip6tables')}'; fi`
  const put = whole ? `if command -v iptables >/dev/null; then\n${tables}\nelse\n${NFT_WALL}\nfi` : tables
  return ['#!/bin/sh', '# Kovo: containers cannot reach the machine they run on.', 'set -eu', 'PATH="$PATH:/usr/sbin:/sbin"',
    whole ? OWN_DEVICES : 'up=', wall, put, ''].join('\n')
}

const OPENRC_SERVICE = `#!/sbin/openrc-run
description="Kovo: containers cannot reach this machine"
depend() {
  after modules networking
  before docker
}
start() {
  ebegin "Closing this machine to containers"
  ${GUEST_SCRIPT}
  eend $?
}`

const SYSTEMD_SERVICE = `[Unit]
Description=Kovo: containers cannot reach this machine
After=network.target
Before=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${GUEST_SCRIPT}
[Install]
WantedBy=multi-user.target docker.service`

/** Shell lines that write a file whole. @param {string} path @param {string} mode @param {string} text */
export const writeFile = (path, mode, text) =>
  [`cat > ${path}.new <<'KOVO_EOF'`, text.trimEnd(), 'KOVO_EOF', `chmod ${mode} ${path}.new`, `mv -f ${path}.new ${path}`]

/** Root script for a VM Kovo owns: put up the wall now, and before Docker at every later start of the VM. */
export function guestWallScript() {
  return [
    'set -eu',
    'mkdir -p /usr/local/sbin',
    ...writeFile(GUEST_SCRIPT, '0755', labWallScript('machine')),
    'if command -v rc-update >/dev/null; then',
    ...writeFile(`/etc/init.d/${GUEST_SERVICE}`, '0755', OPENRC_SERVICE),
    `rc-update add ${GUEST_SERVICE} default >/dev/null`,
    'else',
    ...writeFile(`/etc/systemd/system/${GUEST_SERVICE}.service`, '0644', SYSTEMD_SERVICE),
    'systemctl daemon-reload',
    `systemctl enable --quiet ${GUEST_SERVICE}.service`,
    'fi',
    GUEST_SCRIPT,
  ].join('\n')
}

/** A script as one command line that no ssh / limactl quoting layer can change. @param {string} script */
export const asCommand = script => `echo ${Buffer.from(script).toString('base64')} | base64 -d | sh`

/** {@link guestWallScript} as a command line. */
export const guestWallCommand = () => asCommand(guestWallScript())

/**
 * The program dockerd-rootless.sh starts as `$DOCKERD`: the wall, then the real dockerd. The containers' network is a
 * namespace of its own that RootlessKit made before (`$ROOTLESSKIT_STATE_DIR/netns`), and nothing but Docker listens in it.
 * So a computer where the wall cannot be put up still gets its engine, and the engine's log says why.
 * @param {string} wall the quoted path of {@link labWallScript}'s `machine` script @param {string} dockerd that of the real one
 */
export function walledDockerd(wall, dockerd) {
  return `#!/bin/sh
# Kovo: starts dockerd after closing the network of its containers to connections from them.
netns=/proc/self/ns/net
if [ -e "\${ROOTLESSKIT_STATE_DIR:-}/netns" ]; then netns=$ROOTLESSKIT_STATE_DIR/netns; fi
nsenter -n"$netns" sh ${wall} || echo 'kovo-lab-wall: containers can still reach the network of this engine' >&2
exec ${dockerd} "$@"
`
}
