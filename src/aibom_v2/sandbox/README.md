# Sandbox of the EXP-2026-003 instrument

Runs the documented command of an untrusted repository in a container whose
only way out is a sidecar (DNS resolver, packet filter, and either a recording
proxy or an SNI-checking pass-through), with a second sidecar capturing
packets. Design: `experiments/EXP-2026-003/design.md` ("Sandbox", "Trust model
of the observation layers", "Further rules from the security review").

    cd src
    uv run --isolated --no-project --with pyyaml python -m aibom_v2.sandbox.harness build-images
    uv run --isolated --no-project --with pyyaml python -m aibom_v2.sandbox.harness escape-tests
    uv run --isolated --no-project --with pyyaml python -m aibom_v2.sandbox.harness run \
        --recipe <recipe.yaml> --condition P-xoff --out ../data/v2/sandbox_runs/<run_id>/
    uv run --isolated --no-project --with pyyaml python -m aibom_v2.sandbox.harness clean

Tests: `uv run --isolated --no-project --with pytest --with pyyaml pytest src/tests/sandbox -q`
(from the project root; the `docker`-marked ones need Docker and network).

**Study runs and software tests are kept apart, and the output path does not decide which is which.** A study run
is admitted through a registry: a JSON file per experiment that lists the SHA-256 of each recipe file admitted for
study runs, with its kind (`experiments/EXP-2026-003/study_recipes.json`: `calibration`, `diagnostic`, later `pilot`;
`experiments/EXP-2026-002/tool_recipes/REGISTRY.json`: `tool`). `run` and `tool-run` take `--study <registry>`:
the recipe file's hash must be listed there with a kind the command runs, or the run is refused before anything
starts. An admitted run is written under `data/v2/sandbox_runs/<run_id>/` (scenario) or `data/v2/tool_runs/<run_id>/`
(tool); its `run.json` carries `study: {registry, registry_sha256, recipe_sha256, kind}` and `software_test: false`.
Without `--study` a run is a software test (`software_test: true`, `study: null`), it goes under
`data/v2/sandbox_selftest/<run_id>/`, and the harness refuses to write it under either study directory. The escape
suite and every test of this package are software tests. Every run keeps a copy of its recipe file
(`recipe.yaml` or `recipe.json`) and `manifest.json: recipe` holds its sha256. A recipe that is edited has a new hash
and must be listed again.

`harness.assert_study_run(run_dir)` raises unless the run is under `sandbox_runs`, is a scenario run with a `study`
block, the recipe hash in its manifest equals the block's and is in the registry file as read at that moment with
the same kind, and at least one provenance object was verified against the frozen tree, all of them ok. Whatever
feeds a reported number reads runs through it; the returned record says `admitted_by: "study_registry"`. Scenario
runs made before this marker existed (2026-10-02) have no block and no recipe hash in their manifest; they are
admitted by the registry's `legacy` rule only (`admitted_by: "recipe_hash_legacy"`): started before
`legacy.started_before_utc`, and the recipe that `run.json` recorded hashes (canonical JSON) to a `content_sha256`
listed in the registry. `harness.assert_tool_run(run_dir)` is the same guard for tool runs, without a legacy rule.

## Files

| File | Role |
|---|---|
| `harness.py` | `Sandbox` (bring-up, verified creation, phases, teardown), `execute` (one recipe, one condition), `clean`, CLI |
| `recipe.py` | recipe format and validation; the seven conditions |
| `tool_recipe.py`, `toolrun.py` | tool recipe format and validation; `execute_tool` (one third-party tool on one frozen repository), the observation summary |
| `escape.py` | escape-test suite: checks, control run, evidence, report |
| `images.py` | builds the images from digest-pinned bases; `images/images.lock.json`; build/run lock |
| `dockerutil.py` | `docker` wrapper with a minimal client environment; labels |
| `images/sidecar/` | `entrypoint.sh` (packet filter → resolver → proxy or pass-through), `resolver.py`, `dnspolicy.py`, `snigate.py`, `nftset_helper.py`, `supervise.py` |
| `images/capture/` | `tcpdump` only |
| `images/tool-node/` | the scenario base plus Node.js and npm, for tools distributed through npm |
| `images/scenario-base/` | Python, `strace`, `git` (hooks off), `ca-certificates`, `curl`, `uv`; user `runner` (10001) |
| `payloads/` | scripts run inside containers: `preflight.sh`, `preflight_tracee.sh`, `fetch_repo.py`, `check_provenance.py`, `copy_repo.py`, `diff_repo.py`, `install_bootstrap.py`, `inventory_envs.py`, `export_trace.py`, `tool_fetch.py` (registry artifact of a tool, hashed), `verify_install.py` (installed tool against the fetched artefact), `snapshot_env.py` (hashes of the installed environment), `probe.py` (escape-test payload) |
| `seccomp/` | Moby's default seccomp profile for Docker 28.0.4, vendored, with `seccomp.lock.json` (source URL, sha256) |

## Scenario base images

One image per Python minor version: 3.9–3.14 retain `images/scenario-base/` and the official
`python:<minor>-slim-trixie` base. Python 3.8 uses `images/scenario-base-py38/`, a digest-pinned
`debian:trixie-slim` base and uv-managed CPython 3.8.20 (python-build-standalone build 20241002).
All images have `strace`, `git`, `ca-certificates`, `curl` from Debian and
`uv` copied from the pinned `ghcr.io/astral-sh/uv` image; user `runner` (10001); setuid and setgid bits stripped. A
recipe's `python` field selects the image. Built with
`harness build-images --scenario-only --python 3.12 --python 3.10 --python 3.9`; digests, image ids and tool
versions are in `images/images.lock.json` (`tools`).

Python 3.8 is supported by recipe validation and the image build/test matrix; its built image, interpreter
source and tool versions are recorded in the lock. Python 3.6 and 3.7 remain
unsupported because Layer H requires `sys.addaudithook`. See [PY38.md](PY38.md) for interpreter compatibility
tests and Docker verification.

| Tag | Python | Debian | strace | git | curl | uv | pip |
|---|---|---|---|---|---|---|---|
| `aibom-scenario-base:py3.12` | 3.12.15 | 13.7 | 6.13 | 2.47.3 | 8.14.1 | 0.12.22 | 25.0.1 |
| `aibom-scenario-base:py3.11` | 3.11.17 | 13.7 | 6.13 | 2.47.3 | 8.14.1 | 0.12.22 | 24.0 |
| `aibom-scenario-base:py3.10` | 3.10.22 | 13.7 | 6.13 | 2.47.3 | 8.14.1 | 0.12.22 | 23.0.1 |
| `aibom-scenario-base:py3.8` | 3.8.20 | 13.7 | 6.13 | 2.47.3 | 8.14.1 | 0.12.22 | 24.1.2 |
| `aibom-scenario-base:py3.9` | 3.9.25 | 13.1 | 6.13 | 2.47.3 | 8.14.1 | 0.12.22 | 23.0.1 |

The tools the harness adds are the same version in all five. Two things differ and come from the bases: `pip` (the
one each upstream image ships, or the standalone 3.8 distribution ships), and the Debian point release of the 3.9 base (13.1 against 13.7): Python 3.9 is past
its end of life, its image is no longer rebuilt, so its base packages are older than the others'. The packages the
Dockerfile installs come from the current Debian repository in every image. `tests/sandbox/test_images_docker.py`
checks each image for the user, the absence of setuid, setgid and file-capability binaries, the tool versions, the
Python version, `Seccomp: 2` under the vendored profile and the preflight.

## Objects of one run

Everything is named `aibom-<kind>-<run_id>` and labelled with the run id, the harness pid and a per-process nonce.
The harness **refuses to start if any container, network or volume with a name of this run or its label exists**, and
after creating each object it inspects it: a volume must be the tmpfs volume with exactly the requested options and
this process's nonce; a network must have the requested driver, `internal` flag and subnet and no member; a container
must have the locked image id, `--cap-drop ALL` plus exactly the capabilities asked for, no-new-privileges, the
seccomp profile, a read-only root, no published port, no device, and no mount other than this run's volumes, files
under the run directory and the read-only harness sources (so an image's own `VOLUME` cannot bring an anonymous,
unbounded volume along).

- `aibom-ext-<run>`: ordinary bridge, IPv6 off. Member: the sidecar.
- `aibom-int-<run>`: `--internal`, IPv6 off, a random /29 of 10.213.0.0/16. Members: sidecar (`.2`), scenario (`.3`).
  Proxy conditions: bridge with `gateway_mode_ipv4=isolated`. No-proxy conditions: macvlan (see "No-proxy path").
- `aibom-sidecar-<run>`, `aibom-capture-<run>`, `aibom-scenario-<run>` (an idle holder of the network namespace and
  of the volumes), and one fresh container per phase, joined to the holder's namespace.
- Six tmpfs volumes, each with `size=`, most with `nr_inodes=`:

| Volume | Mounted at | Owner, mode | Written by |
|---|---|---|---|
| `aibom-src-<run>` | `/src` (read-only after the fetch) | runner, 0755 | the fetch |
| `aibom-repo-<run>` | `/work/repo` | runner, 0755 | build and scenario (the working copy) |
| `aibom-env-<run>` | `/work/env` | runner, 0755 | build and scenario (`HOME` is here) |
| `aibom-hf-<run>` | `/work/hf` | runner, 0755 | scenario (`HF_HOME`) |
| `aibom-tracehk-<run>` | `/trace` | runner, 0755 | the observed code: `h/` events, `k/build.sslkeys.log`, `k/run.sslkeys.log` (`k/sslkeys.log` in the legacy layout) |
| `aibom-tracep-<run>` | `/trace/p` | root, 0700 | the tracer (`strace`) only |

## Phases of `run`

validate the recipe → networks, sidecar, (proxy) per-run CA, volumes, holder, (no-proxy) default route →
**preflight** → **fetch** → **provenance** → **copy** → **envprobe** → *empty build key log, build capture starts*
(recipes with setup) → **build** → *quiescence proof, build capture stops* → **install-bootstrap** (H conditions) →
**snapshot-before** → *empty run key log, quiescence proof, run capture starts* → **run** → *run capture stops* →
**snapshot-after** → **inventory** → **diff** → teardown (dump the packet filter, stop the sidecar, export the two
trace volumes, remove everything, verify) → `trace/run.json`, `manifest.json`. The two captures are described under "Capture sidecar".

**A full store censors the run (SCHEMA.md A14, its addendum and revision).** Every writable store, the `/tmp` of the
build and of the scenario phase included, is created with its recipe size plus headroom: max(128 MiB, 10 %) of bytes
and max(2048, 5 %) of inodes (`store_limits`: soft, headroom, hard). The recipe size is the soft limit; the memory
rule and the VM budget use the hard size. The `/tmp` of these two phases is a per-run store (`/phase-tmp/build`,
`/phase-tmp/run` in the holder), emptied when its phase ends; the other phases keep a fresh tmpfs of their own.
During the build and scenario phases (also in tool runs) the free bytes and inodes of every writable store are read
every 0.25 s (achieved 0.25–0.26 s) by one `docker exec` in the holder (the image's interpreter, isolated mode, a
fixed loop, stamped with the VM's clock), and once more after the phase. The phase starts only after the first
reading. A reading whose used bytes or inodes exceed a soft limit stops the phase and censors the run:
`censoring.censor_reason: "store_limit"`, `censored_at_utc` that reading's time, `phase`, `store`, `store_exhausted`
(`bytes` or `inodes`); in the build the scenario is not started. A writer can meet ENOSPC only after the whole
headroom (a Python loop wrote 96 MiB in 0.012 s into a 16 MiB store: censored, no ENOSPC).
`phases[].stores_min_free`: the limits per store, the minimum free and maximum used bytes and inodes, the largest
drop in free bytes between two readings, the first reading over the soft limit, the number of readings, the interval
achieved (the post-phase reading excluded), `problem`. Loss of coverage (no first reading, malformed output, the
loop ended or exited badly, more than 2 s without a reading) is an `instrument_failure` (`store_sampler_failed`); a
post-phase reading over a soft limit without a VM-clock time is one too.

**Loopback is not sent to the proxy.** Wherever the harness sets the proxy variables (every proxy condition, build
and scenario, the fetch helpers, and tool runs), it also sets `NO_PROXY` and `no_proxy` to `localhost,127.0.0.1,::1`, nothing else; a
recipe cannot set them. The no-proxy conditions set no proxy variable at all; there, loopback never leaves the
container either.

**Harness source.** At bring-up the whole `src/aibom_v2/` tree (every package, no caches, no links) is copied to
`<run>/sandbox/source/aibom_v2` and hashed; every container mounts that copy (payloads, bootstrap, the proxy addon's
package), never the live tree, and the copy is removed at teardown. `run.json: harness_source` holds the sha256 of
every file, a combined digest, the file count and size (about 1.1 MB). The run is refused if the harness's own
modules changed on disk after the process imported them, or if the tree changed while it was copied.

**Two clocks.** `phases[].started_utc` and `ended_utc` are on the host's clock; Layer N, DNS, the SNI gate and
the packets are stamped by the Docker VM. Every phase therefore also carries `observer_started_utc` and
`observer_ended_utc`: the sidecar's clock, read by `docker exec` just before the phase container is started and
just after it has exited or been killed, so that this window is never narrower than the phase. A read is used only
if it answered within 0.5 s (`OBSERVER_READ_BOUND_S`), so the window is at most that much wider; it is tried up to
three times, and every attempt is recorded with its latency (`phases[].observer_reads`). Without a usable reading
both times are null and `observer_clock.notes` says so; nothing is estimated. For `build` and `run` that is an
`instrument_failure` (`observer_window_unusable`); for the other phases it is recorded only. `host_minus_observer_clock_s` is
measured once at bring-up (the host's time at the middle of the read, minus the sidecar's answer), with
`observer_clock.read_latency_s` next to it. `capture_boundary` holds what the boundary procedure saw.

**Memory limit of a phase (SCHEMA.md A13 rules 1 to 5).** tmpfs pages are charged to the memory cgroup of the
container that writes them, so a fixed limit of `limits.memory_mb` would also be the most a phase can write into
its stores. Before each phase the harness therefore reads the free bytes of every per-run store the phase mounts
writable (`statvfs` through `docker exec` in the holder, the image's interpreter in isolated mode; no code of the
repository is involved) and sets the container's `--memory` = `--memory-swap` to

    limits.memory_mb + limits.tmp_mb (the fresh /tmp) + free bytes of those stores + margin
    margin = 16 MiB + (free bytes of those stores + tmp_mb) / 400 + (free inodes of those stores + store_inodes) x 1024 B

`limits.memory_mb` is what processes keep when the writable stores are full; they may use more while the stores are
not. `run.json` records `phases[].memory_limit_bytes` and `phases[].memory_limit_components` (`memory_mb`, `tmp`,
`margin`, `margin_parts`, `tmp_inodes`, `stores: {target: {free_bytes, free_inodes}}`, `calculated_bytes`, `basis`). The optional `limits.memory_total_mb` is
the hard limit of the **scenario phase** and replaces the calculated one there (`basis: "memory_total_mb"`); every
other phase keeps the calculated limit. A phase killed for memory is `killed: "oom"`, as before. The rule is in
`Sandbox.run_phase` and so applies to tool runs as well. The margin's coefficients come from a measurement recorded
next to them in `harness.py`: a container is charged 2.05 MB + 0.00227 N above the N bytes it writes to tmpfs, and
about 950 bytes per file it creates, which the free bytes of a store do not show; each coefficient is rounded up.
Every store, and `/tmp`, therefore has a finite inode limit: `limits.store_inodes` (default 200,000; bounds 4,096
to 4,000,000) for `/work/env`, `/work/hf`, `/work/repo` and `/tmp`; 200,000 for `/src`, 16,384 for `/trace`, 65,536
for `/trace/p`. A default PyTorch + transformers install by pip takes 35,359 inodes and the `node_modules` of
react-scripts 5.0.1 takes 42,495. A store that runs out of bytes or inodes makes the writing command fail with
ENOSPC; the phase then ends as the command decides (`build_failed`, `scenario_failed`), and
`phases[].stores_exhausted` names the store and what ran out (`stores_after`: free bytes and inodes afterwards).


- **fetch** (finding 4). No `git` runs on the host. Inside a container (runner, no capability, network through the
  sidecar): `git init`, `git fetch --depth 1 --no-tags --no-recurse-submodules origin <sha>`, then a checkout with
  hooks off, the LFS filter neutralised, no credential helper, no submodules, into `/src` (byte and inode bounded).
  Before the checkout the script lists configured filter drivers and the filters the commit's `.gitattributes` name,
  and refuses if any driver has a command. A remote that refuses the exact commit gives outcome `fetch_failed`; there
  is no fallback to a clone.
- **provenance** (finding 12). Each provenance object is checked against `/src`: plain relative path, no symbolic
  link on the way, regular file, line range inside the file, text of those lines equal to the quote after whitespace
  normalisation. A mismatch gives outcome `refused`; nothing of the recipe runs. `inferred: true` items are exempt
  and listed in `run.json` (`inferred_items`).
- **copy** and **diff** (finding 11). `/src` is copied to `/work/repo` without following links (links are recreated
  as links; a FIFO, socket or device refuses the run). Build and scenario use `/work/repo` as working directory and
  `AIBOM_REPO_ROOT`. Afterwards an lstat-based comparison lists created, modified and deleted paths, with size and
  sha256 for regular files up to 64 MB each and 2 GB in total, into `manifest.json` (`working_copy_diff`).
- **envprobe** (finding 16). A process started through the same launcher as the scenario, with the run phase's
  variables, prints `/proc/self/environ`; the result is recorded (`tracee_environment`) and must equal what the
  harness set, or the run is an instrument failure. It is a rehearsal immediately before the build, not a read of the
  scenario process itself.
- **inventory** (finding 16). Package lists are read from `*.dist-info/METADATA` and `*.egg-info/PKG-INFO` by the
  image's interpreter; no interpreter of an environment is executed.

Outcomes (`run.json` `outcome`): `completed` (exit 0), `scenario_failed` (other exit status, including an
out-of-memory kill), `timeout`, `censored` (download budget or capture cap), `build_failed`, `fetch_failed`,
`refused` (recipe, provenance, calibration, special file in the tree), `instrument_failure`, `harness_error`.
`instrument_failure` covers: a failed preflight, a dead sidecar or capture, a child environment that is not the one
set, and, decided after teardown from what is on disk (`instrument_failure_reason`, all of them in
`instrument_failure_reasons`): `writer_failure_marker` (`h/FAILED.<pid>`); `internal_error` or `sink_failure` (the
proxy went fail-closed: a `policy_block` record with that reason, or its announcement `aibom recorder is failing
closed (<reason>)` in the sidecar's container log, which is the only trace when the sink itself failed;
`proxy_fatal_unknown` if the reason does not parse); `flow_log_corrupt` (a record of `n/flows.jsonl` that names a
fatal reason and is not JSON, or a last line without its newline); `sidecar_log_missing` (proxy conditions: the
container log could not be collected; it is saved to `logs/sidecar.log` before the sidecar is removed, under an 8
MiB cap that keeps head, tail and every fatal-state line, as `run.json` `sidecar_log` records); `tracer_volume_full`;
`capture_dropped`
(the capture reports packets dropped by the kernel; the count stays in `run.json` `capture`). These override the
scenario's own result, exit status zero included.

**`outcome` is what the harness itself can observe; it is not validity.** A `completed` run carries
`validity: "pending_merge"` (every other outcome: `null`). Final validity is the merger's `run_valid`: the merger
decides Hub bypass attempts (SCHEMA.md A3: a Hub name that was resolved with no completed flow), a failed handshake
in a process that touched the Hub, and catalogue misses. The harness does not parse flows for that. Both observation containers are checked while a phase
runs, again when it ends, and once more before teardown. Exit status of the harness: 0, except 1 for `refused`, 2
for `instrument_failure` and `harness_error`, 3 for a failed teardown.

Run directory:

    <out>/trace/h, n, k, p        SCHEMA.md layout. n/ is written by the sidecar and k/build.pcap, k/run.pcap by the
                                  capture sidecar, on the host, out of the scenario's reach; h/, k/*.sslkeys.log and p/ are
                                  exported from the two trace volumes at teardown
    <out>/trace/n/pktfilter.json  counters and blocked-destination sets of the packet filter (not in SCHEMA.md)
    <out>/trace/n/sni_gate.jsonl  no-proxy conditions: forwarded and refused connections of the pass-through
    <out>/trace/run.json          recipe, condition, images, limits, phases with their container snapshots, outcome,
                                  validity, software_test
    <out>/manifest.json           sha256 and size of every file, package inventory, working-copy diff
    <out>/logs/                   stdout/stderr of each phase (8 MiB cap each), sidecar and capture logs
    <out>/sandbox/                allow-list, resolv.conf, CA bundle and certificate, gitconfig handed to containers

The repository's files never reach the host.

## Tool runs (`tool-run`, EXP-2026-002)

A second kind of recipe runs a third-party AIBOM generator against a frozen repository. The tool is untrusted code
and gets the same container restrictions as a scenario; what differs is what is mounted and what is recorded.

```
uv run --isolated --no-project --python 3.11 --with pyyaml python -m aibom_v2.sandbox.harness build-images --scenario-only --tool-node
uv run ... python -m aibom_v2.sandbox.harness tool-run --recipe ../experiments/EXP-2026-002/tool_recipes/<tool>_<configuration>.yaml \
    --study ../experiments/EXP-2026-002/tool_recipes/REGISTRY.json --out ../data/v2/tool_runs/<run_id>
```

Recipe (`tool_recipe.py`, `schema: 1`, `kind: tool_run`; every other key is refused):

| key | content |
|---|---|
| `tool` | `name`, `version` (quoted, exact), `configuration` (short id), `distribution` (the name the installed distribution declares; required for git and url sources, else the registry name), `source`: `{pypi, version}`, `{npm, version}` (optional `sha256`), `{git, commit}` (40 hex) or `{url, sha256}` for a release binary |
| `runtime` | `{python: "3.8"…"3.12"}` (a scenario image) or `{node: "<exact version>"}` (must equal the Node version locked for `aibom-tool-node:node24`) |
| `tool_install` | how the tool itself is installed: the documented line it stands for (`provenance` or `inferred: true`, `adapted`), `args` (extra options of the generated command; pypi and npm), `command` (git sources only: the documented command on the fetched tree, with `{source}`) |
| `install` | further build-phase steps, each with `provenance` or `inferred: true` and `adapted`; may use `{artifact}` (the fetched file) and `{source}` (the fetched tree) |
| `target` | `repository`, `sha`: the frozen repository to scan |
| `run` | `entry_point` and one command that starts with `{entry}` and names `{target}` (`/work/target`) and `{out}` (`/work/out`) |
| `outputs` | files under `{out}` to export, each `{path, max_mb}`; they decide the outcome |
| `environment`, `allow_hosts`, `limits` | as in a scenario recipe: exact host names only, no credential, no harness-owned or loader variable; limits `env_mb`, `target_mb`, `tool_mb`, `out_mb` instead of `hf_mb`, `src_mb`, `repo_mb` |

`provenance` is `{repository, commit, file, line_start, line_end, quote}` or `{url, quote}`. It is checked by the
harness, inside the sandbox, when it points into the tool's own source at the pinned commit (a `git` source); for a
registry source the tree is not fetched and `run.json` lists those items under `provenance_not_checked`.

**The installed tool is the fetched artefact.** The harness never installs the tool by name. It generates the
install of the tool itself from what `tool_fetch.py` fetched and hashed:

| source | generated install | entry point (`{entry}`) |
|---|---|---|
| `pypi` | `python3 -m venv /work/env/venv`; `/work/env/venv/bin/python -m pip install [args] /work/env/dist/<wheel or sdist>` (dependencies from the index) | `{console_script: name}` → `/work/env/venv/bin/<name>` |
| `npm` | `npm install --prefix /work/env/npm [args] /work/env/dist/<tarball>` | `{bin: name}` → `/work/env/npm/node_modules/.bin/<name>` |
| `git` | `tool_install.command` with `{source}` = `/work/tool`, the copy of the tree fetched at the verified commit; none if the tool runs from its tree | `{console_script: name}`, or `{python_module: m, path: dir, interpreter}` → `PYTHONPATH=/work/tool/<dir> <interpreter> -m m` |
| `url` | none: the fetched file is `{artifact}`; an `install` step unpacks it | `{file: path}` → `/work/env/<path>` |

`args` are options of the form `--name` or `--name=value`; those that change where the tool comes from or goes to
(`--index-url`, `--find-links`, `--prefix`, `--registry`, `--target`, …) are refused. The loader refuses an
`install` or `tool_install` command that names the tool's package (registry name or `distribution`; `-`, `_`, `.`
alike) without `{artifact}` or `{source}`.

After the build phase and before the run phase, `verify_install.py` (no network, everything read-only, nothing of
the tool imported or executed) checks and records in `run.json: tool.install_verification`:

- the artefact still has the hash recorded when it was fetched;
- name and version: from the wheel's METADATA, the tarball's `package.json`, the installed distribution of a git
  tool, or the tree's `pyproject.toml`; equal to the recipe's `distribution` and `version`;
- files: every file of the wheel present where pip puts it with the same content (pip's own RECORD aside; a script
  is compared after its `#!python` line), and pip's `direct_url.json` names the fetched file and its hash; every
  file of the npm tarball present in `node_modules/<name>` with the same content; every file of the fetched git
  tree (`.git` aside) present in `/work/tool` with the same content, with a hash over that tree
  (`tool.source_hash.tree_sha256`); files an install added to the tree are counted, not refused;
- the entry point: a console script of that distribution in the environment's `bin` that calls its entry-point
  target; a link in `node_modules/.bin` that resolves to the package's bin file; a module file of the verified tree
  (refused if the target's top level has a module of that name, because `python -m` looks in the working
  directory first); a file that is the artefact or a member of the archive.

A mismatch is `refused` and nothing of the tool runs on the target. An sdist has no file list to compare: name,
version and `direct_url.json` are checked and the record says so.

Phases:

| phase | user, capabilities | network | mounts | what it does |
|---|---|---|---|---|
| `preflight` | as for a scenario | none | | tracer/tracee arrangement works |
| `fetch-target` | runner, none | sidecar | `/src` rw | the target at the exact commit (`fetch_repo.py`) |
| `copy-target` | runner, none | none | `/src` ro, `/work/target` rw | writable copy |
| `fetch-tool` | runner, none | sidecar | `git`: `/tool-src` rw. Registry or URL: `/work/env` rw | `git`: the tool's tree at its commit. `pypi`: `pip download --no-deps`; `npm`: `npm pack`; `url`: `curl`. Nothing is installed; exactly one artefact, its sha256 recorded and compared with the pin if the recipe has one |
| `provenance`, `copy-tool` | runner, none | none | `/tool-src` ro, `/work/tool` rw | `git` sources only: quotes checked against the tool's tree, tree copied |
| `build` | runner under the root keeper (`plain`) | sidecar | `/work/env` rw, `/work/tool` rw | the generated install of the tool, then the recipe's `install` steps; the target is not mounted |
| `inventory` | runner, none | none | read-only | installed Python distributions and `node_modules` packages, **before the tool runs** (`manifest.json: environments`) |
| `verify-install` | runner, none | none | `/work/env`, `/work/target`, `/tool-src`, `/work/tool`, all ro | the check above |
| `snapshot-before` | runner, none | none | `/work/env`, `/work/tool` ro | hashes of the environment (below) |
| `run` | runner under root `strace` | sidecar | `/work/env` rw, `/work/target` rw, `/work/out` rw, `/work/tool` ro, `/trace/p` (root, 0700) | the tool. No Layer H, no helper script of ours, no `/src`, no housekeeping volume |
| `snapshot-after`, `diff` | runner, none | none | read-only | the same hashes after the run; what the tool changed in the target (`manifest.json: target_diff`) |
| export | | | | `/work/out`: only the declared outputs, regular files, each within its cap (`out/`); then the trace volumes as for a scenario |

**Environment snapshot** (`snapshot_env.py`; `manifest.json: environment_snapshots.before_run`, `.after_run`): a
sha256 for every installed distribution over its installed regular files (path and content: a Python distribution
owns the files its RECORD lists, a Node package the files of its directory), the platform tags of each wheel
(`WHEEL: Tag`; `os`/`cpu` of a Node package), one hash per directory for files no distribution owns, and one hash
for the whole tree. `run.json: env_changed_during_run` lists the distributions and directories whose hash changed,
appeared or went between the two snapshots. The tool's dependencies are resolved by its installer at build time and
are not pinned by the recipe; the inventory and the snapshot taken before the run are what identifies the
environment. Scenario runs record the same two snapshots of `/work/env`; no outcome depends on them.

`run.json` of a tool run: `kind: "tool_run"`, `study`, `software_test`, `tool` (`name`, `version`, `configuration`,
`distribution`, `source`, `source_hash`: `{git_commit, tree_sha256}` or `{sha256: {file: hash}}`,
`install_commands`, `install_verification`), `target` (`repository`, `sha`, `head`), `outcome`, `exit_code`,
`wall_time_s` (the run phase), `provenance_check`, `provenance_not_checked`, `inferred_items`, `adapted_items`,
`outputs` (bytes per declared file; the state of each declared output; what the export refused),
`output_problems`, `env_changed_during_run`, `observations`, and the same `phases`, `allow_list`, `images`,
`capture`, `censoring` blocks as a scenario run. There is no `validity`: no merge step follows.

| outcome | meaning |
|---|---|
| `completed` | the tool exited 0 **and** every declared output was exported exactly once, as a regular file, within its own cap |
| `output_missing` | the tool exited 0 and a declared output is absent or not a regular file (link, FIFO, sparse); `output_problems` lists every offending path with its state; `exit_code` stays recorded |
| `output_over_cap` | the tool exited 0 and the only offending outputs are over their `max_mb` |
| `tool_failed` | the tool exited non-zero (`exit_code`) |
| `build_failed` | an install command failed, or the tool's artifact or source could not be fetched (`build_failure`) |
| `fetch_failed` | the target could not be fetched |
| `timeout`, `censored` | wall-clock limit; download budget, or the capture at its cap (also when reached while draining after the run) |
| `refused` | recipe refused or not admitted by the registry, provenance not found in the tool's tree, artifact hash differs from the pin, the installed tool is not the fetched artefact, Node version differs from the lock |
| `instrument_failure`, `harness_error` | as for a scenario |

`observations` is a summary written from the layers after teardown (`observations.json` has the lists): files and
directories the tool opened under `/work/target` and opens that failed (Layer P: the path `strace -y` resolved for
the returned descriptor), every `connect()` to an IP address (Layer P), and the hosts of the run phase with their
request and refusal counts (Layer N, flows and DNS queries between two readings of the sidecar's own clock taken
around the run phase). `strace_lines_read` says whether Layer P recorded anything at all. The raw records stay in
`trace/`.

Where runs go: study tool runs (`--study experiments/EXP-2026-002/tool_recipes/REGISTRY.json`) under
`data/v2/tool_runs/<run_id>/`, everything else under `data/v2/sandbox_selftest/`. `harness.assert_tool_run(run_dir)`
accepts a run only under `tool_runs`, with `kind: "tool_run"`, admitted through the registry as described at the
top, the target's `head` equal to the recipe's `sha`, and a complete verification record (`ok`, no mismatch, files
compared, the artefact's hash or the tree hash, the entry point).

The image `aibom-tool-node:node24` is the Python 3.11 scenario base plus `node` and `npm` copied from
`node:24-trixie-slim`; both bases are pinned by digest in `images.lock.json`, which also records the Node and npm
versions. Python stays in it because the harness's helper scripts run on it. `registry.npmjs.org` is not on the
built-in allow-list: a recipe that installs from npm names it in `allow_hosts`.

## Who runs as what (findings 2, 3, 14)

The untrusted process tree always runs as `runner` (10001) with empty effective and permitted capability sets,
`NoNewPrivs: 1` and `Seccomp: 2`. What differs between phases is who starts it:

| Launcher | Phases | Container user, capabilities | Chain |
|---|---|---|---|
| none | fetch, provenance, copy, install-bootstrap, inventory, diff, export of `/trace` | runner, none | the script itself |
| `plain` | envprobe, build, run without Layer P | root; `SETUID`, `SETGID` | `timeout` (PID 1) → `sh` → `setpriv` → `env -i` → command as runner |
| `strace` | run with Layer P | root; `SETUID`, `SETGID`, `SYS_PTRACE`, `DAC_READ_SEARCH` | `timeout` (PID 1) → `strace -u runner` → `env -i` → command as runner |
| `root` | preflight | root; same four | `timeout` (PID 1) → trusted script |
| `reader` | export of `/trace/p` | root, none | the export script |

- `SETUID`, `SETGID`: to start the command as another user (`strace -u`, `setpriv`). `SYS_PTRACE`: without it
  `PTRACE_SEIZE` of a process of another uid is refused. `DAC_READ_SEARCH`: `strace -y` resolves a descriptor by
  reading `/proc/<pid>/fd`, a directory only its owner may search; without it only `AT_FDCWD` is annotated and
  descriptor-relative opens stay unresolved. The preflight checks all of this with the production command line.
- The change of uid from 0 to 10001 clears the effective, permitted and ambient sets of the child. Its bounding set
  still names the container's capabilities; under no-new-privileges, with no setuid or file-capability binary in the
  image, nothing can turn that into a capability.
- **Recipe variables reach the child only.** Nothing is passed to the container with `-e` in these phases; the
  variables are the arguments of `env -i`, executed by the child after the change of uid. The tracer and PID 1 keep
  the image's environment. Commands and wrappers are started by absolute path. Validation refuses loader,
  shell-start-up and command-resolution variables in recipes (`LD_*`, `PATH`, `PYTHONPATH`, `BASH_ENV`, `ENV`,
  `GCONV_PATH`, `GIT_*` and the like).
- **Layer P is out of the tracee's reach.** `/trace/p` is root's, mode 0700, on its own volume: the observed code
  cannot list, read, write, truncate, rename or delete the tracer's files, and filling its own `/trace` cannot cause
  `ENOSPC` for the tracer. Layer H events and the TLS key log are written by the observed code itself and can be
  forged or deleted by it; they are never the oracle.
- **Time limit inside the container.** PID 1 is `timeout --signal=TERM --kill-after=5 <limit>`, running as root: the
  observed code can neither signal nor outlive it, and the limit holds while the harness process is stopped. The
  harness's own timer (limit + 30 s) is the second line. In the `plain` chain the direct child of `timeout` is a root
  shell, because root without `CAP_KILL` cannot signal a process of another uid.

Other restrictions, every scenario-type container: `--read-only`, `--pids-limit`, `--memory` = `--memory-swap`,
`--cpus`, `--log-driver none`, tmpfs `/tmp` with `size=`, no published port, no `--add-host`, no Docker socket, no
host path except the read-only harness scripts and (proxy conditions) three read-only files from `<out>/sandbox/`.

**Seccomp.** This daemon reports `seccomp,profile=unconfined`: a container started without an option has no filter.
Every container the harness starts gets Moby's default profile explicitly
(`https://raw.githubusercontent.com/moby/moby/v28.0.4/profiles/seccomp/default.json`; source and sha256 in
`seccomp/seccomp.lock.json`, checked before each run). The preflight aborts unless the traced process reports
`Seccomp: 2`.

**strace.** `/usr/bin/strace -ff -v -y -s 65535 -ttt -e trace=<list> -o /trace/p/strace.raw -u runner`. The preflight
asks the installed strace which of the registered names it accepts, proves the arrangement with exactly that command
line, and `run.json` (`preflight.strace_argv`) records it.

## Storage and the host's disk (findings 5, 6)

All storage the untrusted code can write is tmpfs with `size=`: writing past a limit gives `ENOSPC`. tmpfs is memory
of the Docker VM, so before a run the harness requires the capacities of all stores and the kernel memory their data
and their inode limits can cost, one phase (`memory_mb`, `tmp_mb` with its overhead, the constant of the margin;
`memory_total_mb` instead when it is larger), the sidecar, one capture container, the holder (64 MB), one harness
helper (export or default route, 256 MB; never two at a time) and 1 GB of reserve to fit in the VM's memory, and
refuses otherwise (A13 rule 4 and third addendum). A disk-backed bounded volume has not been set up
on this machine (see `deviations.md`).

What can reach the host is bounded and checked against free space before the run (`run.json` `host_output_bound`;
the run is refused unless worst case + 5 GB is free):

- packet capture: `RLIMIT_FSIZE` on the capture container (`limits.pcap_mb`). At the cap the file stops growing; the
  harness notices by size, kills the phase and records `censored` / `capture_limit`;
- sidecar files (`flows.jsonl`, `dns.jsonl`, `sni_gate.jsonl`): `RLIMIT_FSIZE` 256 MiB each;
- trace export: streamed straight from the container into the run directory (no intermediate copy). The sending
  script skips links, FIFOs, devices and **sparse files** (allocated blocks against length); the receiving side counts
  the bytes that actually arrive and stops at the size of the volume, per file and in total; nothing is written over
  an existing file, and from the observed code's volume only `h/` and `k/` are accepted;
- phase logs: 8 MiB per stream.

## Sidecar

Starts as root with `NET_ADMIN`, `SETUID`, `SETGID` and nothing else; read-only root filesystem; no-new-privileges.
The entry point loads the nftables rule set, then starts, each under its own uid:

| Process | uid | Capabilities |
|---|---|---|
| `nftset_helper.py` | 10010 | `NET_ADMIN` (ambient) |
| `resolver.py` | 10011 | none |
| `mitmdump` (proxy conditions) | 10012 | none |
| `snigate.py` (no-proxy conditions) | 10014 | none |
| `supervise.py` (PID 1 after the final `exec`) | 10013 | none |

`NET_BIND_SERVICE` is not needed (Docker sets `ip_unprivileged_port_start=0`). If any process exits, PID 1 exits, the
container stops, and the harness records an instrument failure.

**Allow-list (finding 8).** Built into the harness: exact names `huggingface.co`, `hf.co`,
`datasets-server.huggingface.co`, `cdn-lfs.hf.co`,
`cdn-lfs-us-1.hf.co`, `cdn-lfs-eu-1.hf.co`, `cdn-lfs.huggingface.co`, `cdn-lfs-us-1.huggingface.co`,
`cdn-lfs-eu-1.huggingface.co`, `pypi.org`, `files.pythonhosted.org`, `github.com`, `codeload.github.com`,
`raw.githubusercontent.com`; suffixes `cdn.hf.co` and `xethub.hf.co` only (the Hub's regional payload hosts). A recipe
adds exact names and nothing else; a `suffix` key in a recipe is refused. A label under an exact name
(`anything.pypi.org`) is NXDOMAIN and is not forwarded. There is one list (`harness.BUILTIN_ALLOW_NAMES`,
`BUILTIN_ALLOW_SUFFIXES`); the harness writes it, with the recipe's exact names, to the one file that the proxy
addon, the resolver and the SNI pass-through all read.

| Built-in host | Match | Why |
|---|---|---|
| `huggingface.co`, `hf.co` | exact | the Hub |
| `datasets-server.huggingface.co` | exact | the Hub's dataset viewer API, operated by the Hub. The `datasets` library (5.0.1) calls it during `load_dataset("nyu-mll/glue", "sst2")`; calibration run `data/v2/sandbox_runs/cal-shaing-pxoff-1002t132623` was refused there (`not_allow_listed`) and was invalid for that reason. `x.datasets-server.huggingface.co` stays refused |
| `cdn-lfs.hf.co`, `cdn-lfs-us-1.hf.co`, `cdn-lfs-eu-1.hf.co`, and the same three under `huggingface.co` | exact | the Hub's LFS payload hosts |
| `cdn.hf.co`, `xethub.hf.co` | suffix | the Hub's regional payload and Xet hosts (`us.aws.cdn.hf.co`, `cas-bridge.xethub.hf.co`, ...) |
| `pypi.org`, `files.pythonhosted.org` | exact | the Python package index and its files |
| `github.com`, `codeload.github.com`, `raw.githubusercontent.com` | exact | fetch, archives, raw content |

**Resolver (finding 7).** Only type A queries for an allow-listed name go upstream (Docker's resolver, 127.0.0.11).
The answer given to the client contains only A records owned by the queried name: a CNAME chain is followed inside
the resolver and never passed through; an upstream answer with a record that is not on that chain, a record of
another type, or a non-global address is refused. Addresses enter the nftables set with the answer's TTL clamped to
[60 s, 3600 s], plus 30 s of grace, and leave it when that expires. Other query types get an empty answer; every
other name gets NXDOMAIN. Token bucket per client (20/s, burst 100), `REFUSED` beyond it, one `dns_rate_limited`
event per second; the packet filter drops UDP port 53 above 100 packets/s. Every processed query is a `dns_query`
event in `n/dns.jsonl` with four keys beyond SCHEMA.md: `rcode`, `outcome`, `proto`, `ttl`. The sidecar's own
`/etc/resolv.conf` points at this resolver, so the proxy's and the pass-through's lookups follow the same rules.

**Packet filter** (`table inet aibom`, policy drop on input, forward, output; IPv6 dropped and counted):

- input from the internal interface: from the scenario address only, to port 53, and to the proxy port (proxy
  conditions) or, only for connections that were redirected, to the pass-through ports (no-proxy conditions);
- output on the external interface: new TCP to ports 80 and 443 of addresses in the set, nothing else;
- forward: nothing, in every condition;
- refused packets are counted per chain and their destination, protocol and port are kept in `blocked_in`,
  `blocked_fwd`, `blocked_out`, dumped to `n/pktfilter.json` at teardown. Refused TCP is answered with a reset;
- download budget: the helper reads the byte counter of the external interface once a second and, past the budget,
  makes the filter drop everything inbound (the kernel has no nftables quota module). In proxy conditions the addon's
  own budget comes first (it refuses new requests; a response in flight completes) and the packet budget (110% + 64
  MiB) is the hard backstop.

**Proxy.** `mitmdump --mode regular` on the internal address, `confdir` on a tmpfs owned by uid 10012 (the CA key
exists only there), `-s aibom_v2/trace/proxy/addon.py`. Environment: `AIBOM_RUN_ID`, `AIBOM_TRACE_DIR`,
`AIBOM_ALLOWLIST`, `AIBOM_HOST_ADDRESSES`, `AIBOM_MAX_TOTAL_BYTES`, `AIBOM_MAX_REQUESTS_PER_MINUTE`,
`AIBOM_MAX_CONCURRENT_FLOWS` (the last two from `limits`).

## Capture sidecar (finding 15; SCHEMA.md A13 rules 6 to 9)

`tcpdump -Z aibom-cap -p -B <limits.capture_buffer_kib> -s 0 -i eth0 -w /trace/k/<file>` in the scenario's
network namespace. The kernel buffer defaults to 262144 KiB: with libpcap's default buffer a 440 MB download lost
packets. The container's memory limit is the buffer plus 256 MB (768 MB by default) and is part of the memory check
before a run; one capture container exists at a time, under the same name. The container starts with `NET_RAW`,
`SETUID`, `SETGID`; tcpdump opens the interface, then drops to uid 10020 before it opens the output file. The
running process has no capability.

**Scenario runs capture per phase.**

| capture | file, key log | covers | cap | at the cap, on kernel drops, on unread packets |
|---|---|---|---|---|
| build | `trace/k/build.pcap`, `trace/k/build.sslkeys.log` | the build phase (all setup commands); absent when the recipe has no setup | `limits.build_pcap_mb` (256; 16 to 8192) | expected loss states: recorded in `capture.build.loss_states` (`reached_cap`, `kernel_drop`, `capture_unprocessed`); the build is not stopped, the run is neither censored nor invalid |
| run | `trace/k/run.pcap`, `trace/k/run.sslkeys.log` | the scenario phase | `limits.pcap_mb` | as always: cap → `censored` / `capture_limit`; kernel drop → `instrument_failure` / `capture_dropped`; unread packets → `capture_unprocessed` |

The phases before the build (fetch and the helpers) are not captured and write no key log; Layer N records them.
Unexpected death of the build capture, an empty or missing `build.pcap`, a file that is not a pcap or is cut off
below its cap, and missing final statistics are instrument failures (`build_capture_died`, `build_capture_missing`,
`build_capture_corrupt`, `build_capture_statistics_missing`).

Before each captured phase the harness creates its key log empty (`build.sslkeys.log`, `run.sslkeys.log`; whatever
was at that path is removed first), so a phase without TLS still has the per-phase layout. The run capture is
drained and stopped as soon as the scenario container has exited (`stop_reason: "scenario_exited"`); the helpers
after it are not in `run.pcap`. The scenario capture is at least as strict as the build capture: its death, a
missing, empty or corrupt file and missing final statistics are instrument failures (`run_capture_died`,
`run_capture_missing`, `run_capture_corrupt`, `run_capture_statistics_missing`), and so is a scenario phase that
started without a capture record (`run_capture_record_missing`).

Quiescence (A13 rule 7, third addendum) is proven twice: before the build capture is stopped (when the build
container has exited and `docker inspect` no longer finds it), and before the run capture is started, in every run
with or without setup. The proof: over a quiet interval of 2 s (`QUIET_S`), no TCP socket in the sidecar other than
listening or TIME-WAIT, at the start and at the end, in either direction (towards the scenario and upstream, every
process; `ss -tna` by `docker exec`); the packet counters of the scenario's `eth0`, the interface the capture reads,
unchanged (read in the holder; they see DNS and anything else that has no socket); and, while a capture runs, its
own received-by-filter counter unchanged (tcpdump reports it on SIGUSR1 and goes on). Every connection of the
scenario's namespace and every upstream connection made for it ends in a socket of the sidecar; nothing is
forwarded. The proof is repeated for at most 20 s (`BOUNDARY_WAIT_S`). `boundary_clean` starts false and becomes
true only when every proof of the run held, the build container was confirmed gone and the build capture was alive
until it was stopped; otherwise the run goes on with `boundary_clean: false`. Only helpers without network run
between the captures (`install-bootstrap`, `snapshot-before`).

`run.json: capture` of a scenario run is exactly `{layout: "per_phase", build, run, boundary_clean}` (`build` is
null for a recipe without setup, `run` is null when the scenario was never started). `run.json: capture_boundary`
holds the proofs (`before_build_capture_stop`, `before_run_capture_start`: `quiescent`, `waited_s`, the attempts
with the sockets and counters they saw) and `build_container_removed`. Each
capture: `file`, `started_utc`, `stopped_utc`, `observer_started_utc`, `observer_stopped_utc` (the sidecar's clock,
the one the packet times are on), `phase` (name, start, end), `first_packet_utc`, `last_packet_utc`, `packets`,
`truncated_tail` (from the record headers of the file), `pcap_cap_bytes`, `pcap_bytes`, `captured`, `received`,
`dropped_by_kernel`, `unprocessed_at_stop`, `reached_cap`, `drain_wait_s`, `stop_reason` (`boundary`,
`scenario_exited`, `teardown`, `died`), `container` (name, id, image, removed), `loss_states`, `problems`, `log`. The pipeline reads
`reached_cap` (boolean), `dropped_by_kernel`, `unprocessed_at_stop`, `pcap_bytes`, `pcap_cap_bytes` (integers) and
`stop_reason` (string) by these names and compares `pcap_bytes` with the file; a counter tcpdump did not print is
null (and the run an instrument failure), never a guessed zero.

**Tool runs, the escape suite and runs made before A13 have one capture** (`capture.pcap`, `sslkeys.log`,
`capture` as a flat record without `layout`): `Sandbox(capture_layout="legacy")`, the default.

Before a capture is stopped the harness waits until the pcap has stopped growing (`drain_wait_s`): writing
to the host is slower than a fast download, and packets tcpdump has not yet read when it gets SIGTERM are lost. If
any were still unread in the scenario's (or the legacy) capture (`unprocessed_at_stop > 0`), the run is an
`instrument_failure`, reason `capture_unprocessed`.

Two more ways for that capture to be incomplete, reported apart. **Packets dropped by the kernel**
(`dropped_by_kernel > 0`): outcome `instrument_failure`, reason `capture_dropped`. **The pcap reached its
cap** (`reached_cap: true`): the capture has nothing after that point; a phase that is running is killed,
and the run is `censored` with `censoring.censor_reason: "capture_limit"`. The cap can also be reached after the
last phase, while tcpdump writes out its buffer before it is stopped: finalisation reads `reached_cap` and
censors the run then too (`censoring.detected: "at_teardown"`, `censoring.outcome_before`), for scenario runs and
tool runs alike. The pcap holds every byte of the download plus packet
and TCP/TLS overhead and the requests, so `limits.pcap_mb` must be larger than what the scenario phase downloads
for the budget to be the limit that bites: at least the budget plus about 10%. The defaults are 2048 MB for a 1 GB
budget. The host-space check before a run counts both caps.

## No-proxy path (R-xoff, R-xon; calibration recipes only) (finding 9)

The harness refuses these conditions unless the recipe says `calibration: true`.

No TLS interception and no proxy configuration in the client. The internal network is `--internal` macvlan (a dummy
parent: no uplink, no host address); a one-shot helper (`NET_ADMIN`, in the scenario's network namespace, before any
untrusted code) points the scenario's default route at the sidecar. In the sidecar:

- connections from the scenario to port 443 or 80 **of an address in the allow set** are redirected (nftables) to
  `snigate.py`; everything else is refused by the packet filter as in the proxy conditions; nothing is forwarded;
- port 443: the pass-through reads the ClientHello without answering it and forwards only if it carries exactly one
  SNI host name, that name is allow-listed, and there is no Encrypted Client Hello extension. No SNI, ECH, or not
  TLS: reset. Port 80: the `Host` of the first request must be allow-listed;
- the upstream address is resolved by the pass-through from that name, whatever address the client dialled: the
  destination is bound to the name;
- bytes are relayed unchanged; forwarded and refused connections are logged in `n/sni_gate.jsonl`.

**What cannot be closed without interception.** Inside TLS the client can send a `Host` (or HTTP/2 `:authority`)
other than its SNI. Towards a front end that serves several tenants (the Hub, PyPI and GitHub are all behind CDNs)
this can reach another site served by the same front end as an allow-listed name. On port 80 only the first request
of a connection is checked. That is why these conditions run only on the calibration set, whose loading code was
read line by line.

## Teardown (finding 10)

SIGINT and SIGTERM are blocked for the whole teardown and delivered when it ends. Every step runs whatever the
previous one did (`BaseException` is caught per step); removal is retried and then verified by label; failures are
printed, recorded in `run.json` and raised (`TeardownError`, exit 3). `execute` keeps the signals blocked until
`run.json` and `manifest.json` are written.

## Integration points

| Component | How the harness uses it |
|---|---|
| `trace/proxy/addon.py` | `mitmdump -s`, environment as listed above |
| `trace/bootstrap/` | one function, `Sandbox.install_bootstrap`, which runs `payloads/install_bootstrap.py`: `aibom_bootstrap.install.install_into(<site-packages>)` for every `site-packages` under `/work/env` and `/work/repo` and for the user site of the image's interpreter. No `PYTHONPATH`. The run phase gets `AIBOM_RUN_ID`, `AIBOM_TRACE_DIR=/trace`, `AIBOM_REPO_ROOT=/work/repo`, `AIBOM_CONDITION`, `AIBOM_TRACE_HEADER` |
| `procparse.py`, `kdecode.py`, `merge.py` | not called by the harness; they read `<out>/trace/` afterwards |

`run` refuses a condition whose components are missing unless `--allow-missing-components` is given.
