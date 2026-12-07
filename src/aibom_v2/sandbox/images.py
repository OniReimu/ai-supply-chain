"""Build the three sandbox images from bases pinned by digest; maintain ``images/images.lock.json``.

The digest of every base is resolved from its registry when the image is
built and passed to the Dockerfile as ``repo@sha256:...``. The lock records the
base reference, the resolved digest, the id of the image that was built and
the UTC time. The harness starts containers by image id taken from the lock
and refuses to run if the local tag no longer points at that id.
"""

from __future__ import annotations

import fcntl
import hashlib
import tempfile
import json
import re
from pathlib import Path

from .dockerutil import docker, utc_now
from .recipe import Recipe, SystemPackage, PACKAGE_NAME_RE, PACKAGE_VERSION_RE

IMAGES_DIR = Path(__file__).resolve().parent / "images"
LOCK_PATH = IMAGES_DIR / "images.lock.json"

SIDECAR_BASE = "mitmproxy/mitmproxy:12.2.3"
CAPTURE_BASE = "debian:trixie-slim"
UV_IMAGE = "ghcr.io/astral-sh/uv:0.12.22"
SIDECAR_TAG = "aibom-sidecar:v1"
CAPTURE_TAG = "aibom-capture:v1"
PYTHON_VERSION_RE = re.compile(r"^3\.([89]|1[0-4])$")
DEFAULT_PYTHON = "3.11"
SUPPORTED_PYTHONS = ("3.8", "3.9", "3.10", "3.11", "3.12")  # scenario image build/test matrix; each must be built and locked before use
_SECCOMP_DIR = IMAGES_DIR.parent / "seccomp"
NODE_IMAGE = "node:24-trixie-slim"  # for tools distributed through npm (cdxgen 13 needs Node >= 24)
TOOL_NODE_TAG = "aibom-tool-node:node24"


PLATFORM = "linux/amd64"


def validate_platform(platform: str | None) -> None:
    if platform not in (None, PLATFORM):
        raise ValueError(f"unsupported scenario platform: {platform!r}")


def scenario_tag(python: str, platform: str | None = None) -> str:
    if not PYTHON_VERSION_RE.match(python):
        raise ValueError(f"unsupported python version: {python!r}")
    validate_platform(platform)
    return f"aibom-scenario-base:py{python}" + ("-amd64" if platform else "")


def scenario_base(python: str) -> str:
    scenario_tag(python)
    # The EOL interpreter comes from uv; Debian tools still come from Trixie.
    if python == "3.8":
        return CAPTURE_BASE
    return f"python:{python}-slim-trixie"


def resolve_digest(ref: str, platform: str | None = None) -> str:
    validate_platform(platform)
    if platform:
        raw = json.loads(docker("buildx", "imagetools", "inspect", ref, "--raw").stdout)
        matches = [m["digest"] for m in raw.get("manifests", [])
                   if m.get("platform", {}).get("os") == "linux" and m.get("platform", {}).get("architecture") == "amd64"]
        if len(matches) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", matches[0]):
            raise RuntimeError(f"no unique linux/amd64 manifest for {ref}")
        return matches[0]
    out = docker("buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}").stdout
    digest = json.loads(out)["digest"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise RuntimeError(f"unexpected digest for {ref}: {digest!r}")
    return digest


def _pinned(ref: str, digest: str) -> str:
    return f"{ref.rsplit(':', 1)[0]}@{digest}"


def _build(tag: str, context: Path, build_args: dict[str, str], platform: str | None = None) -> str:
    args = ["build", "--tag", tag]
    if platform:
        args += ["--platform", platform]
    for key, value in build_args.items():
        args += ["--build-arg", f"{key}={value}"]
    docker(*args, str(context), timeout=1800)
    return docker("image", "inspect", tag, "--format", "{{.Id}}").stdout.strip()


def load_lock() -> dict:
    if not LOCK_PATH.exists():
        raise FileNotFoundError(f"{LOCK_PATH} not found; run: python -m aibom_v2.sandbox.harness build-images")
    return json.loads(LOCK_PATH.read_text(encoding="utf-8"))


def lock_shared():
    """Shared advisory lock held by a sandbox from bring-up to teardown: a build waits, a run never sees half a build."""
    load_lock()
    fh = open(LOCK_PATH, "r", encoding="utf-8")
    fcntl.flock(fh, fcntl.LOCK_SH)
    return fh


def tool_versions(image_id: str, platform: str | None = None) -> dict[str, str]:
    """Versions of the tools in a scenario image, asked of the image itself (no network, no capability)."""
    profile = _SECCOMP_DIR / json.loads((_SECCOMP_DIR / "seccomp.lock.json").read_text(encoding="utf-8"))["file"]
    script = (
        'echo "python=$(/usr/local/bin/python3 -c \'import platform; print(platform.python_version())\')"; '
        'echo "strace=$(/usr/bin/strace -V | head -n1 | sed \'s/.*version //\')"; echo "git=$(/usr/bin/git --version | cut -d\' \' -f3)"; '
        'echo "curl=$(/usr/bin/curl --version | head -n1 | cut -d\' \' -f2)"; echo "uv=$(/usr/local/bin/uv --version | cut -d\' \' -f2)"; '
        'echo "pip=$(/usr/local/bin/python3 -m pip --version | cut -d\' \' -f2)"; echo "debian=$(cat /etc/debian_version)"; '
        'if [ -x /usr/local/bin/node ]; then echo "node=$(/usr/local/bin/node --version | sed s/^v//)"; echo "npm=$(HOME=/tmp /usr/local/bin/npm --version)"; fi'
    )
    out = docker(
        "run", "--rm", *(["--platform", platform] if platform else []), "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--security-opt", f"seccomp={profile}", "--tmpfs", "/tmp:rw,size=8m", "--entrypoint", "/bin/sh", image_id, "-c", script,
    ).stdout  # fmt: skip
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def build_images(python_versions: list[str], scenario_only: bool = False, tool_node: bool = False,
                 platform: str | None = None) -> dict:
    """Build and lock. ``scenario_only`` leaves the sidecar and capture images and their lock entries untouched;
    ``tool_node`` also builds the Node image for npm-distributed tools."""
    validate_platform(platform)
    if platform and (not scenario_only or tool_node or not python_versions):
        raise ValueError("amd64 builds require --scenario-only and explicit --python versions, without --tool-node")
    LOCK_PATH.touch()
    with open(LOCK_PATH, "r+", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)  # no sandbox is up while tags and lock entries change
        text = fh.read()
        lock = json.loads(text) if text.strip() else {"images": {}}
        plan: list[tuple[str, Path, dict[str, str]]] = [] if scenario_only else [
            (SIDECAR_TAG, IMAGES_DIR / "sidecar", {"BASE": SIDECAR_BASE}),
            (CAPTURE_TAG, IMAGES_DIR / "capture", {"BASE": CAPTURE_BASE}),
        ]  # fmt: skip
        for python in python_versions:
            context = IMAGES_DIR / ("scenario-base-py38" if python == "3.8" else "scenario-base")
            plan.append((scenario_tag(python, platform), context, {"BASE": scenario_base(python), "UV_IMAGE": UV_IMAGE}))
        if tool_node:
            plan.append((TOOL_NODE_TAG, IMAGES_DIR / "tool-node",
                         {"BASE": scenario_base(DEFAULT_PYTHON), "UV_IMAGE": UV_IMAGE, "NODE_IMAGE": NODE_IMAGE}))  # fmt: skip
        for tag, context, bases in plan:
            resolved = {arg: {"ref": ref, "digest": (resolve_digest(ref, platform) if platform else resolve_digest(ref))} for arg, ref in bases.items()}
            resolved_utc = utc_now()
            build_args = {arg: _pinned(v["ref"], v["digest"]) for arg, v in resolved.items()}
            managed_python = None
            if tag == scenario_tag("3.8", platform):
                managed_python = json.loads((context / "python-source.json").read_text(encoding="utf-8"))
                build_args["PYTHON_VERSION"] = managed_python["version"]
            image_id = _build(tag, context, build_args, platform) if platform else _build(tag, context, build_args)
            lock["images"][tag] = {"id": image_id, "bases": resolved, "digests_resolved_utc": resolved_utc, "built_utc": utc_now()}
            if platform:
                lock["images"][tag]["platform"] = platform
            if managed_python is not None:
                lock["images"][tag]["managed_python"] = managed_python
        for tag, entry in lock["images"].items():  # what each scenario image actually contains
            if platform and tag not in {item[0] for item in plan}:
                continue  # platform builds never alter native lock entries
            if tag.startswith(("aibom-scenario-base:", "aibom-tool-node:")) and "tools" not in entry:
                entry["tools"] = (tool_versions(entry["id"], entry["platform"]) if entry.get("platform")
                                  else tool_versions(entry["id"]))
        lock["written_utc"] = utc_now()
        fh.seek(0)
        fh.truncate()
        fh.write(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    return lock


def locked_image_id(tag: str, lock: dict | None = None) -> str:
    """Image id from the lock, after checking that the local tag still is that image."""
    entry = (lock or load_lock())["images"].get(tag)
    if entry is None:
        raise RuntimeError(f"{tag} is not in {LOCK_PATH.name}; build it first")
    local = docker("image", "inspect", tag, "--format", "{{.Id}}", check=False)
    if local.returncode != 0 or local.stdout.strip() != entry["id"]:
        raise RuntimeError(f"local image {tag} does not match {LOCK_PATH.name} ({entry['id']}); rebuild")
    return entry["id"]


def package_set(packages: tuple[SystemPackage, ...]) -> list[dict[str, str]]:
    """Canonical explicit apt requests; documentary metadata does not affect image identity."""
    result = sorted(({"name": p.name, "version": p.version} for p in packages), key=lambda p: p["name"])
    if (not result or len({p["name"] for p in result}) != len(result)
            or any(not PACKAGE_NAME_RE.fullmatch(p["name"]) or not PACKAGE_VERSION_RE.fullmatch(p["version"])
                   for p in result)):
        raise ValueError("layer requires unique Debian packages with exact versions")
    return result


def l1_layer_tag(python: str, packages: tuple[SystemPackage, ...], platform: str | None = None) -> str:
    base_tag = scenario_tag(python, platform)
    identity = json.dumps(package_set(packages), sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(identity.encode()).hexdigest()
    return base_tag.replace("aibom-scenario-base:", "aibom-scenario-l1:") + "-" + digest


def l1_layer_metadata(python: str, packages: tuple[SystemPackage, ...], lock: dict,
                      platform: str | None = None) -> dict:
    base_tag = scenario_tag(python, platform)
    base = lock["images"].get(base_tag)
    if base is None or not re.fullmatch(r"sha256:[0-9a-f]{64}", base.get("id", "")):
        raise RuntimeError(f"{base_tag} needs a locked scenario-base image digest")
    if base.get("platform") != platform:
        raise RuntimeError(f"{base_tag} platform does not match {platform!r}")
    return {"kind": "l1-system-packages", "l1_class": 5, "python": python, "platform": platform,
            "base_tag": base_tag, "base_digest": base["id"], "system_packages": package_set(packages)}


def l1_dockerfile(base_tag: str, packages: tuple[SystemPackage, ...]) -> str:
    """Inherit the scenario base configuration and restore its runner user after apt."""
    if not re.fullmatch(r"aibom-scenario-base:py3\.(?:8|9|1[0-4])(?:-amd64)?", base_tag):
        raise ValueError("FROM requires a verified local scenario-base tag")
    pins = " ".join(p["name"] + "=" + p["version"] for p in package_set(packages))
    return (
        f"FROM {base_tag}\n"
        "USER root\n"
        "COPY install_l1_packages.py /tmp/install_l1_packages.py\n"
        "RUN apt-get update \\\n"
        f" && /usr/local/bin/python3 /tmp/install_l1_packages.py {pins} \\\n"
        " && rm /tmp/install_l1_packages.py \\\n"
        " && rm -rf /var/lib/apt/lists/* \\\n"
        " && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \\\n"
        " && ! command -v sudo\n"
        "USER runner\n"
    )


def validate_l1_layer(python: str, packages: tuple[SystemPackage, ...], lock: dict,
                      platform: str | None = None) -> str:
    """Refuse missing layers or a layer tied to an earlier base lock."""
    tag = l1_layer_tag(python, packages, platform)
    metadata = l1_layer_metadata(python, packages, lock, platform)
    entry = lock["images"].get(tag, {})
    if any(entry.get(k) != v for k, v in metadata.items()):
        raise RuntimeError(f"{tag} missing or stale; build the L1 layer first")
    return tag


def build_l1_layer(recipe: Recipe, platform: str | None = None) -> dict:
    """Explicit image preparation only; execute() never builds implicitly."""
    if recipe.level != "L1" or not recipe.system_packages:
        raise ValueError("build-l1-layer requires an L1 recipe with system_packages")
    validate_platform(platform)
    with open(LOCK_PATH, "r+", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        lock = json.load(fh)
        metadata = l1_layer_metadata(recipe.python, recipe.system_packages, lock, platform)
        locked_image_id(metadata["base_tag"], lock)
        tag = l1_layer_tag(recipe.python, recipe.system_packages, platform)
        with tempfile.TemporaryDirectory(prefix="aibom-l1-layer-") as directory:
            context = Path(directory)
            # Docker's default BuildKit builder can resolve this local tag, unlike
            # FROM sha256:<image-id>. The exclusive lease covers both checks/build.
            (context / "Dockerfile").write_text(l1_dockerfile(metadata["base_tag"], recipe.system_packages), encoding="utf-8")
            (context / "install_l1_packages.py").write_bytes(
                (IMAGES_DIR.parent / "payloads" / "install_l1_packages.py").read_bytes())
            image_id = _build(tag, context, {}, platform) if platform else _build(tag, context, {})
            locked_image_id(metadata["base_tag"], lock)
        lock["images"][tag] = {**metadata, "id": image_id, "built_utc": utc_now()}
        lock["written_utc"] = utc_now()
        fh.seek(0)
        fh.truncate()
        fh.write(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    return lock
