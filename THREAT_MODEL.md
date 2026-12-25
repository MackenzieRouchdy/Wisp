# Threat model (experimental)

The runtime executes commands on the host Linux kernel with rootless namespaces,
a read-only base plus disposable overlay, cgroup resource limits, capability
removal, no_new_privs, Landlock filesystem restrictions, seccomp, and a disconnected
network namespace. The parent supervisor remains outside the sandbox's cgroup.
It rejects unavailable required controls rather than running a weaker fallback.

## Intended boundary

A workload may attempt to read host files/processes, modify forbidden paths,
regain privileges, use blocked kernel interfaces, exhaust memory/PIDs/CPU, retain
descendants, or reach host/network services. The controls are intended to contain
those behaviors under the documented policy. `SECURITY_TESTS.md` records the
specific cases tested; passing them is not an exhaustive security argument.

The caller, wisp and its dependencies, unpacked base rootfs, host kernel and
administrator, and delegation setup are trusted. A rootfs produced by
`--export-rootfs` is written by a workload: it becomes trusted only because the
caller chooses to pass it as `--rootfs`, and it is only as trustworthy as the
run that produced it (use a narrow `--net-allow` for setup runs). Image
layers given to `wisp import` are untrusted input to the importer, which runs
as the caller on the host unless `--sandbox` is given: it checks every blob's digest, never
writes through a symlink or links outside the output, refuses absolute and `..`
paths, drops device nodes and FIFOs, strips set-id bits and enforces size and
entry limits. The digest checks show that the layers match the image's own
manifest and config, not that the image is safe: an imported rootfs is trusted
only because the caller passes it as `--rootfs`, like any other base. The base must not contain
secrets and must not be modified concurrently. No protection is claimed against
another hostile host process running as the same user. The runtime must not be
used as a privileged setuid wisp. The caller controls arguments, writable
path grants, and standard streams; intentional I/O through a supplied pipe/file
is authorized access. Socket/directory stdio is rejected and other inherited
file descriptors are closed.

## Limits and exclusions

- The workload shares the host kernel. Kernel zero-days and other kernel bugs
  capable of bypassing these mechanisms require a stronger boundary such as a
  VM; namespaces and filters do not provide that guarantee.
- The seccomp profile is a selected syscall denylist. It is not exhaustive and
  requires review as kernels and workloads evolve. Alternative syscall ABIs are
  rejected. ARM64 and x86-64 have runtime test
  coverage on virtual machines; bare metal has not been tested.
- Landlock handles filesystem operations through ABI 5. It does not make every
  metadata operation immutable. Rootfs files are readable; extra `--writable`
  grants intentionally broaden write access. Overlay changes are discarded
  unless explicitly exported with `--export SANDBOX:HOST`. Export runs only
  after the cgroup is confirmed empty (`populated 0`), walks `upper/` with
  `O_NOFOLLOW` directory descriptors, skips overlay whiteouts, rejects special
  files and escaping/looping symlink chains, sanitizes permissions, and enforces
  `--max-export-bytes` and `--max-export-files`. Live host bind mounts are not
  implemented.
- Networking defaults to deny-only (`--net deny`). Opt-in `--net proxy`
  requires explicit `--net-allow` rules, mediates HTTP/HTTPS/SOCKS5 traffic
  from the host supervisor over a loopback listener passed via `SCM_RIGHTS`,
  resolves DNS on the host, blocks loopback/private/link-local/metadata IPs by
  default (unless `--net-allow-private` is set), and enforces byte/connection
  caps. HTTPS tunnels are not MITM-inspected, so filtering is at domain+port
  granularity. Direct IP/UDP bypasses remain blocked by the isolated network
  namespace, and host networking (`--net host`) is not implemented.
  Namespace isolation does not prohibit data flow through caller-supplied stdio.
- Memory/swap/PID/CPU limits and scratch disk byte/inode limits cover the child
  group, including setup. All sandbox writes go to an in-namespace `tmpfs`
  (`size=`, `nr_inodes=`, verified via `fstatfs`) backing the overlay upper/work
  layers, so workload writes cannot fill host `/tmp` and are also charged
  against `memory.max`. Parent memory/CPU, host-staged `--input` storage, global
  kernel memory outside cgroup accounting, all I/O pressure, and side channels
  are not comprehensively bounded.
- Catchable interruption (INT/TERM/HUP) uses parent cleanup. If the parent is
  SIGKILLed, its helper's parent-death chain stops descendants on the tested host;
  the setup child verifies that protection, and PID 1 stays a trusted init that
  never execs, so the workload cannot remove it. The helper runs in its own
  session, so the workload cannot signal the supervisor or caller through a
  shared process group.
  Each supervisor writes an `O_CLOEXEC`, `flock`-locked state record in a
  private `0700` state directory before creating backing storage or cgroups, so
  `wisp --recover` can reclaim orphaned cgroups and backing directories once the
  kernel releases the lock on supervisor death (skipping live runs, verifying
  cgroup emptiness first, and validating recorded paths). Unkillable kernel tasks
  or host failures before running `wisp --recover` can still leave artifacts.
- By default `wisp import` parses gzip, tar and JSON with Wisp's own code on
  the host, outside any sandbox, so a bug there is a host-side bug. With
  `--sandbox` that parsing runs in a `--net deny` Wisp sandbox; the host only
  copies the image in, collects the output with the `--export-rootfs`
  sanitizer and validates two small JSON files it then rewrites, so a
  compromised importer can only produce a bad rootfs (which the image author
  could do anyway). Either way, import only images from sources you trust
  enough to run. Images are read from disk only.
- There is no image registry/build service, OCI lifecycle conformance claim,
  broad image compatibility matrix, or production security review. Published
  performance results come from virtual machines only; bare metal has not been
  measured.

Keep hostile experiments on dedicated test machines until the remaining review,
portability testing, and adversarial coverage support a stronger claim.
