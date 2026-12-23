# Security policy

Wisp is a sandbox, so a way out of it is the most serious kind of bug it can
have. Please report one privately so it can be fixed before it is public.

## Reporting a vulnerability

Use GitHub's private reporting: open the repository's **Security** tab and
choose **Report a vulnerability**
(<https://github.com/MackenzieRouchdy/Wisp/security/advisories/new>). Please do
not open a public issue, pull request or discussion for a vulnerability.

A useful report says:

- the Wisp version (`wisp --version` once released builds carry it, or the
  release tag / commit) and the host kernel version and distribution;
- the exact command line, and the rootfs or image used;
- what the workload could do that it should not, and how you checked it;
- a proof of concept, if you have one.

You will get an acknowledgement within 7 days. Once the issue is understood,
a fix is prepared in a private fork, a patched release is published, and a
GitHub security advisory credits you unless you ask not to be named.

## What counts

In scope: anything in which code running inside a Wisp sandbox, or a hostile
image given to `wisp import`, can

- read, write or execute host files outside what the flags allow;
- signal, trace or outlive host processes other than its own;
- gain capabilities, a different UID, or more privileges than it started with;
- reach a network the policy denies, or get past `--net-allow` or the private
  address blocking;
- escape or silently exceed a configured memory, CPU, task, disk, inode,
  timeout or export limit;
- make Wisp follow a link or write outside the output during `--export`,
  `--export-rootfs` or `wisp import`;
- make Wisp skip a required protection while reporting success (Wisp is meant
  to fail closed).

Out of scope, as described in [THREAT_MODEL.md](THREAT_MODEL.md): Linux kernel
bugs themselves (report those to the kernel), a host that is already
compromised, a base rootfs that was untrusted when it was passed as `--rootfs`,
and side channels such as timing. If you are not sure, report it anyway.

## Supported versions

Wisp is pre-1.0 and experimental. Only the latest release gets security
fixes; upgrade to it before reporting.
