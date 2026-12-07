# aibom-sidecar: packet filter (nftables), allow-list DNS resolver, recording proxy (mitmdump) or SNI pass-through.
# BASE is passed as repo@sha256:... by images.py (digest resolved at build time, written to images.lock.json).
ARG BASE
FROM ${BASE}

USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables iproute2 util-linux \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /opt/aibom-sidecar/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /opt/aibom-sidecar/requirements.txt

# One uid per long-lived process; none of them is root.
RUN groupadd --gid 10010 aibom-nft  && useradd --uid 10010 --gid 10010 --no-create-home --shell /usr/sbin/nologin aibom-nft \
 && groupadd --gid 10011 aibom-dns  && useradd --uid 10011 --gid 10011 --no-create-home --shell /usr/sbin/nologin aibom-dns \
 && groupadd --gid 10012 aibom-proxy && useradd --uid 10012 --gid 10012 --no-create-home --shell /usr/sbin/nologin aibom-proxy \
 && groupadd --gid 10013 aibom-sup  && useradd --uid 10013 --gid 10013 --no-create-home --shell /usr/sbin/nologin aibom-sup \
 && groupadd --gid 10014 aibom-gate && useradd --uid 10014 --gid 10014 --no-create-home --shell /usr/sbin/nologin aibom-gate \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} +

COPY entrypoint.sh resolver.py dnspolicy.py snigate.py nftset_helper.py supervise.py /opt/aibom-sidecar/
RUN chmod 0555 /opt/aibom-sidecar/entrypoint.sh

ENTRYPOINT ["/opt/aibom-sidecar/entrypoint.sh"]
