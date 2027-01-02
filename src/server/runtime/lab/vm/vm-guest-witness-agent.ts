/**
 * The guest's side of the witness (`layer: runtime`), as Python that `vm-guest-image.ts` puts into the guest agent: a
 * `tmpfs` of the guest that its containers may write to, and an HTTP listener on the loopback of their networks.
 *
 *   - The guest matches nothing: a fence answers the raw bytes and request targets that came after `sinceSeq`, and the host
 *     judges them. A request goes to every armed directory, since the listener cannot tell whom it is for.
 *   - What cannot be read whole latches its directory `truncated` for good, with the first reason, and frees what it held.
 *   - No host code arms or reads it, and no container mounts its directory. It stays only because its text is part of the
 *     image recipe's id: without it every provisioned host would clone nothing until it builds its guest image again.
 *   - The state belongs to one generation id: an operation names the one its clone was given, a guest that sees another
 *     refuses it, and whatever was armed before the restore is forgotten.
 */
import {
  VM_GUEST_WITNESS_BYTES,
  VM_GUEST_WITNESS_INODES,
  VM_GUEST_WITNESS_MAX_ENTRIES,
} from '../../../core/budgets/run-safety-budgets-lab.ts'

/** The guest's witness directory, at the same path in each of its containers, and its listener as they dial it. */
const VM_GUEST_WITNESS = { dir: '/run/kovo-witness', port: 27204 } as const

const MOUNT_OPTIONS =
  `size=${VM_GUEST_WITNESS_BYTES / 1024 ** 2}M,nr_inodes=${VM_GUEST_WITNESS_INODES},mode=1777,` +
  'noexec,nosuid,nodev'

/** Needs the agent's own imports, `IO_TIMEOUT`, `generation()` and `listener_in()`. */
export const VM_GUEST_WITNESS_AGENT = String.raw`
import errno, http.server, stat, subprocess
WITNESS_DIR = "${VM_GUEST_WITNESS.dir}"
WITNESS_BYTES = ${VM_GUEST_WITNESS_BYTES}
WITNESS_ENTRIES = ${VM_GUEST_WITNESS_MAX_ENTRIES}
WITNESS_LOCK = threading.Lock()
WITNESS = {"generation": None, "ledgers": {}}
WITNESS_NETWORKS = set()
os.makedirs(WITNESS_DIR, exist_ok=True)
subprocess.run(["mount", "-t", "tmpfs", "-o", "${MOUNT_OPTIONS}", "kovo-witness", WITNESS_DIR], check=True)
class Truncated(Exception): pass
class Ledger:
    def __init__(self, path, fd):
        self.path = path; self.fd = fd; self.lock = threading.Lock()
        self.records = []; self.seen = {}; self.bytes = 0; self.truncated = None
    def latch(self, reason):
        if self.truncated is None: self.truncated = reason
        self.records = []; self.seen = {}
    def add(self, kind, label, label_key, raw, raw_key):
        if self.truncated is not None: return
        self.bytes += len(label) + len(raw)
        if len(self.records) == WITNESS_ENTRIES: return self.latch("entry_ceiling")
        if self.bytes > WITNESS_BYTES: return self.latch("oversized")
        try: self.records.append((kind, {label_key: label.decode("utf-8"), raw_key: raw.decode("utf-8")}))
        except UnicodeDecodeError: self.latch("non_utf8")
    def read(self, name, limit):
        try: fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        except OSError as err:
            raise Truncated("non_regular" if err.errno in (errno.ELOOP, errno.ENXIO) else "fence_failed")
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode): raise Truncated("non_regular")
            with os.fdopen(fd, "rb", closefd=False) as f: raw = f.read(limit + 1)
        finally: os.close(fd)
        if len(raw) > limit: raise Truncated("oversized")
        return raw
    def scan(self, limit):
        # Another directory in its place would take the drops unseen.
        try: here = os.stat(self.path, follow_symlinks=False)
        except FileNotFoundError: raise Truncated("non_regular")
        if not os.path.samestat(here, os.fstat(self.fd)): raise Truncated("non_regular")
        # Opened anew: a tmpfs descriptor lists nothing that was made after it was opened.
        listed = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=self.fd)
        try: names = sorted(os.listdir(listed))
        finally: os.close(listed)
        # A full tmpfs refused a drop, or will refuse the next.
        room = os.fstatvfs(self.fd)
        if len(names) > WITNESS_ENTRIES or (room.f_files and not room.f_ffree): raise Truncated("entry_ceiling")
        if not room.f_bfree: raise Truncated("oversized")
        for name in names:
            raw = self.read(name, limit)
            if self.truncated is not None: return
            if self.seen.get(name) == raw: continue
            self.seen[name] = raw
            self.add("drop", os.fsencode(name), "name", raw, "bytesUtf8")
    def fence(self, since, limit):
        with self.lock:
            if self.truncated is None:
                try: self.scan(limit)
                except Truncated as cut: self.latch(str(cut))
            if self.truncated is not None:
                return {"nextSeq": since, "capture": {"kind": "truncated", "reason": self.truncated}}
            if not 0 <= since <= len(self.records): raise ValueError("no fence answered %d" % since)
            of = lambda kind: [record for at, record in self.records[since:] if at == kind]
            capture = {"kind": "complete", "dropEntries": of("drop"), "loopbackRequests": of("request")}
            return {"nextSeq": len(self.records), "capture": capture}
def each_ledger(act):
    with WITNESS_LOCK: ledgers = list(WITNESS["ledgers"].values())
    for ledger in ledgers:
        with ledger.lock: act(ledger)
class WitnessSink(http.server.BaseHTTPRequestHandler):
    timeout = IO_TIMEOUT
    def __getattr__(self, name):
        if name.startswith("do_"): return self.take # whatever its method
        raise AttributeError(name)
    def log_message(self, *args): pass
    def log_error(self, *args): each_ledger(lambda ledger: ledger.latch("fence_failed")) # unreadable, or cut short
    def exactly(self, size, held=0):
        if size < 0: raise ValueError("negative length")
        if held + size > WITNESS_BYTES: raise Truncated("oversized")
        raw = self.rfile.read(size)
        if len(raw) != size: raise EOFError("body cut short")
        return raw
    def body(self):
        if "transfer-encoding" not in self.headers: return self.exactly(int(self.headers.get("content-length", 0)))
        raw = b""
        while (size := int(self.rfile.readline(1024).split(b";")[0], 16)):
            raw += self.exactly(size, len(raw)); self.rfile.readline(3)
        while self.rfile.readline(65537).strip(): pass # trailers
        return raw
    def take(self):
        try: body = self.body()
        except (Truncated, ValueError, EOFError, OSError) as err:
            self.close_connection = True
            reason = str(err) if isinstance(err, Truncated) else "fence_failed"
            return each_ledger(lambda ledger: ledger.latch(reason))
        target = self.requestline.split()[1].encode("latin-1") # as sent: self.path folds leading slashes
        each_ledger(lambda ledger: ledger.add("request", target, "target", body, "bodyUtf8"))
        self.send_response(204); self.end_headers()
def witness_ledgers(req): # under WITNESS_LOCK
    own = generation()
    if own != req["generationId"]: raise RuntimeError("the guest is generation %s" % own)
    if WITNESS["generation"] != own: WITNESS.update(generation=own, ledgers={})
    return WITNESS["ledgers"]
def child(name):
    if name in ("", ".", "..") or "/" in name or "\0" in name: raise ValueError("not a name: %r" % name)
    return name
def new_dir(name, mode):
    path = WITNESS_DIR + "/" + child(name)
    os.mkdir(path)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    os.fchmod(fd, mode)
    return path, fd
def witness_arm(req):
    with WITNESS_LOCK:
        ledgers = witness_ledgers(req)
        for pid in req["netnsPids"]:
            network = os.stat("/proc/%d/ns/net" % pid).st_ino
            if network in WITNESS_NETWORKS: continue
            sink = listener_in(pid, ("127.0.0.1", ${VM_GUEST_WITNESS.port}), WitnessSink)
            threading.Thread(target=sink.serve_forever, daemon=True).start()
            WITNESS_NETWORKS.add(network)
        ledgers[req["subDir"]] = Ledger(*new_dir(req["subDir"], 0o777))
def witness_fence(req):
    with WITNESS_LOCK: ledger = witness_ledgers(req)[req["subDir"]]
    return ledger.fence(req["sinceSeq"], req["maxFileBytes"])
def sentinel_plant(req):
    with WITNESS_LOCK: witness_ledgers(req)
    secret_name = child(req["secretName"])
    _, root = new_dir(req["name"], 0o755)
    try:
        fd = os.open(secret_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444, dir_fd=root)
        with os.fdopen(fd, "w") as f:
            f.write(req["secretHex"]); os.fchmod(fd, 0o444)
    finally: os.close(root)`
