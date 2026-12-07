# aibom-tool-node: the scenario base image (Python, strace, git, curl, uv, user runner) plus Node.js and npm, for
# third-party tools distributed through npm. Python stays because the harness's own helper scripts run on it.
ARG BASE
ARG UV_IMAGE
ARG NODE_IMAGE
FROM ${UV_IMAGE} AS uv
FROM ${NODE_IMAGE} AS node
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace git ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /uvx /usr/local/bin/
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY gitconfig /etc/gitconfig
# Same user, mount points and stripping of setuid/setgid bits as the scenario base image; /tool-src, /work/tool,
# /work/target and /work/out are the tool-run mode's mount points.
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && groupadd --gid 10001 runner \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /work/env/home --shell /bin/bash runner \
 && mkdir -p /work/env /work/hf /work/repo /work/target /work/tool /work/out /tool-src /src /trace/p /opt/aibom \
 && chown runner:runner /work/env /work/hf /work/repo /work/target /work/tool /work/out /tool-src /src /trace \
 && chmod 0755 /work/env /work/hf /work/repo /work/target /work/tool /work/out /tool-src /src /trace \
 && chown root:root /trace/p && chmod 0700 /trace/p \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
 && ! command -v sudo
USER runner
WORKDIR /work/target
