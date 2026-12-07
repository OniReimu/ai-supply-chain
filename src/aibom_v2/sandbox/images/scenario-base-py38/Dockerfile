# Python 3.8 only: the other minors retain scenario-base/Dockerfile byte for byte.
ARG BASE
ARG UV_IMAGE
FROM ${UV_IMAGE} AS uv
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace git ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /uvx /usr/local/bin/
# uv's pinned download table selects PBS 3.8.20+20241002 (python-source.json).
ARG PYTHON_VERSION
# Match the official Python images' command lookup and UTF-8 locale. Without LANG,
# CPython 3.8 coerces the C locale by adding LC_CTYPE to env -i tracees.
ENV PYTHON_VERSION=${PYTHON_VERSION} \
    UV_PYTHON_INSTALL_DIR=/opt/python \
    PATH=/usr/local/bin:$PATH \
    LANG=C.UTF-8
RUN uv python install --no-progress "${PYTHON_VERSION}" \
 && ln -s /opt/python/cpython-${PYTHON_VERSION}-linux-$(uname -m)-gnu/bin/python3.8 /usr/local/bin/python3 \
 && ln -s python3 /usr/local/bin/python \
 && ln -s python3 /usr/local/bin/python3.8 \
 && rm /opt/python/cpython-${PYTHON_VERSION}-linux-$(uname -m)-gnu/lib/python3.8/EXTERNALLY-MANAGED \
 && /usr/local/bin/python3 -m ensurepip --default-pip \
 && printf '#!/bin/sh\nexec /usr/local/bin/python3 -m pip "$@"\n' > /usr/local/bin/pip \
 && chmod 0755 /usr/local/bin/pip \
 && ln -s pip /usr/local/bin/pip3 \
 && ln -s pip /usr/local/bin/pip3.8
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
