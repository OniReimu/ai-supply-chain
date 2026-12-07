# aibom-scenario-base: the image both phases (build, run) of a scenario start from.
ARG BASE
ARG UV_IMAGE
FROM ${UV_IMAGE} AS uv
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace git ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /uvx /usr/local/bin/
COPY gitconfig /etc/gitconfig
# runner (10001) is the user every untrusted process runs as. No sudo; no setuid/setgid file on the root filesystem.
# The mount points carry the owner and mode their volumes must have: Docker copies them onto an empty volume at first
# mount. /trace/p belongs to root, mode 0700: Layer P output, written by the tracer, out of the tracee's reach.
RUN groupadd --gid 10001 runner \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /work/env/home --shell /bin/bash runner \
 && mkdir -p /work/env /work/hf /work/repo /src /trace/p /opt/aibom \
 && chown runner:runner /work/env /work/hf /work/repo /src /trace && chmod 0755 /work/env /work/hf /work/repo /src /trace \
 && chown root:root /trace/p && chmod 0700 /trace/p \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
 && ! command -v sudo
USER runner
WORKDIR /work/repo
