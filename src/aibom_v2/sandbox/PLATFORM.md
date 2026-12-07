# Platform retry without Layer P

The owner's 2026-10-06 decision permits one retry when the repository's only
failure is a missing linux/arm64 artifact of a pinned dependency. This mode is
explicit: the harness does not diagnose that failure or launch automatic retries.
The study retry uses **A-NH**: Layer N oracle, K capture and H Python hooks.
The interface also accepts A-N for software comparison. Every condition with P
is refused before container creation.

```sh
python -m aibom_v2.sandbox.harness run --recipe <recipe> --condition A-NH \
  --platform linux/amd64 --out <new-run-directory>
```

Only the repository's `build` and `run` containers get `--platform linux/amd64`
and the locked `aibom-scenario-base:py<minor>-amd64` image. The sidecar, capture,
network holder, fetch, environment probe, bootstrap installer, snapshots,
inventory, export and all other runtime helpers retain the native image and
arguments. Bootstrap installation copies files into site-packages; it never
executes an amd64 virtual environment from a native helper.

The holder owns a Linux kernel network namespace. Both native capture and the
amd64 repository phases join it using the existing `--network container:<holder>`
path. The CPU architecture selects userspace instructions, not a different
kernel or namespace: emulation uses the same VM kernel. Unit tests pin that
shared network argument and image selection. The deferred Docker escape test
compares `/proc/self/ns/net` inode identities from an amd64 build phase, the
native holder and native capture; a Hub request then exercises the shared path.
Cross-architecture operation has not been tested in this implementation session.

Preflight remains native. In this mode it uses the production plain launcher
and checks runner UID, zero effective/permitted capabilities, no-new-privileges,
seccomp filter mode, and root ownership/mode and denied access to `/trace/p`.
It skips only P's syscall acceptance, tracer, ptrace and trace-output checks,
recording `preflight.layer_p_checks.status: skipped` and
`reason: Layer P is absent`. Without `--platform`, every condition retains its
original preflight, including its strace checks.

`trace/run.json` and `manifest.json` record `platform: linux/amd64` and
`platform_retry: true`; reporting must identify these rows as platform retries
and retain their A-NH condition. Native records do not gain these fields.
The run records both native and amd64 image IDs and the full image lock.
Network requests and identities (N), packets/TLS keys (K), and instrumented
Python spans (H under A-NH) are measured. **There is no Layer P: no strace
file-open L5 evidence and no process tree.** An amd64-emulated strace produces
undecodable `syscall_0x…` entries and is therefore not used. The calibration
in `experiments/EXP-2026-003/analysis/calibration_measures.md` found equal N L3
sets for A-N and A-NH on all 20 calibration repositories; that does not establish
P coverage or validate cross-architecture execution.

## Deferred image builds and checks

The requested amd64 images and four new Docker cases remain deferred. Final
unit verification hides Docker from discovery, mocks missing-image lookups and
blocks Docker subprocesses. An earlier broad-suite invocation inadvertently
included existing Docker-dependent trace tests in files without a Docker suffix
or marker. A copied-tree baseline also collected sandbox Docker tests because
its absolute paths bypassed the ignore glob; test containers ran and some
teardowns failed. That run was stopped. Docker daemon leftovers could not be
verified within the no-Docker constraint. Filename exclusion alone is insufficient
to prohibit Docker use.
The three approved recipes specify 3.12 (HengHugoZhao/ProbMoE) and 3.9
(MIT-MI/MEM1 and thuml/Time-Series-Library). When builds are authorized later,
only those two amd64 variants are needed:

```sh
python -m aibom_v2.sandbox.harness build-images --scenario-only \
  --platform linux/amd64 --python 3.9 --python 3.12
```

The same Dockerfile and digest-pinned build path resolve the linux/amd64 child
manifest of **each** base (Python/Debian and uv), use `--platform linux/amd64`,
and lock separate suffixed tags with `platform: linux/amd64`. Native lock entries
are preserved verbatim. No fabricated image IDs/digests are added before a build.
Explicit Python versions and `--scenario-only` are required; tool-node builds
are refused in this mode. The build-time tool-version inspection uses the new
image's platform; it is not a helper in a study run. The existing Python 3.8
context also supports separate amd64 builds, but is not needed by these recipes.

`tests/sandbox/test_platform_docker.py` contains deferred tests parametrized for
3.9 and 3.12: network/local privilege/environment/filesystem escape checks
without the tracer attacks or P evidence checks, and a minimal A-NH Hub request.
They require already locked native and amd64 images and never build implicitly.
Do not collect this module during non-Docker verification: the shared test
collection hook probes Docker when Docker-marked tests are collected.
