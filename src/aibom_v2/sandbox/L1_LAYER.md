# L1 class 5: documented system packages

A recipe opts in with `level: L1`. `level: L0` and recipes without a level
cannot contain `system_packages`, including an empty list. Each package needs
exactly these fields (versions must be quoted exact Debian versions):

```yaml
level: L1
system_packages:
  - name: libsndfile1
    version: "1.2.2-2+b1"  # illustrative; availability must be checked before preparation
    inferred: true
    l1_class: 5
    documented_at:
      file: README.md
      line_start: 3
      line_end: 4
      quote: "install libsndfile1"
```

The documentation must name the package. The researcher selects an exact
version and reports it as an inferred class 5 fix. `documented_at` is included
in the existing frozen-tree provenance check before repository setup executes.
Unknown fields, duplicate package names, architecture-qualified names, apt
patterns, version ranges and shell syntax are refused. No new recipe fields
are serialized for existing unmarked recipes, preserving their content hashes.

Image preparation is explicit and **needs Docker**; do not run it during live
study batches or a non-Docker implementation task:

```sh
python -m aibom_v2.sandbox.harness build-l1-layer --recipe <L1-recipe>
# For an approved amd64 retry, append: --platform linux/amd64
```

Preparation takes the exclusive image-lock lease. It uses the recipe's locked
`aibom-scenario-base:py<minor>` image, or its separately locked `-amd64` variant.
The derived Dockerfile uses the builder-supported local scenario-base tag.
Its image ID must equal the locked scenario-base ID before and after the build,
with both checks and the build covered by the exclusive lease. It retains the instrumentation,
Python installation and configuration already present in that scenario base.
The local base tag must still match the lock. No registry lookup changes the
base during layer preparation.

The layer switches to root only for image preparation and runs
`apt-get install -y --no-install-recommends <name>=<version> ...`, requesting
exactly the sorted package list. Before installation, apt's available records
must contain each literal Package/Version pair; successful pattern matching
or a substitute package never satisfies this check. After installation, dpkg's
database must contain exactly one installed record with each requested name
and version. Apt may install required dependencies; these
transitive dependencies are not additional researcher-selected fixes and are
not independently version pinned. If an exact requested version is unavailable,
preparation fails; no substitute version is selected. Apt lists are removed,
setuid/setgid bits are stripped as in the base image, sudo is refused, and the
Dockerfile restores `USER runner`. Other image configuration is inherited.

A deterministic tag identifies each Python/platform/package set. Documentary
citations and package ordering do not change the tag. The resulting lock entry
contains `kind: l1-system-packages`, `l1_class: 5`, `python`, `platform` (null for
native), `base_tag`, `base_digest`, sorted `system_packages: [{name, version}]`,
the resulting `id`, and `built_utc`. Existing lock entries remain unchanged.
Rebuilding a scenario base makes its older L1 layers stale and they must be
prepared again. Missing or stale layers are refused before container creation;
a recipe run never implicitly builds an image.

Only that recipe's `build` and `run` phases select `scenario_l1`. Infrastructure,
fetch, preflight, probes, bootstrap installation, inventory and snapshots use
the existing scenario base. The full lock and selected image IDs are recorded
by the existing run manifest. Runtime users, launchers, capabilities, seccomp,
mounts and network arguments remain unchanged; with an amd64 layer only those
two repository phases get the existing platform flag. With no packages, the
existing native and amd64 image paths and container arguments are unchanged.

## Verification deferred: needs Docker

- Prepare native and approved amd64 layers and confirm pinned apt versions and
  the resulting image IDs in the lock. Verify dependency availability on Trixie.
- Compare image configuration, installed packages and stripped privilege bits;
  verify runner UID, capabilities, no-new-privileges and seccomp at runtime.
- Exercise a minimal L1 build/run and confirm helpers retain base images, then
  exercise the documented package use and frozen-tree citation checks.
- Run authorized layer escape/security and amd64 integration checks after live
  study batches finish. No image has been built or tested for this change.
