# aibom-capture: tcpdump only. Joins the scenario container's network namespace.
ARG BASE
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10020 aibom-cap && useradd --uid 10020 --gid 10020 --no-create-home --shell /usr/sbin/nologin aibom-cap \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} +
# Starts as root with NET_RAW, SETUID, SETGID; opens the interface, then drops to aibom-cap (-Z) before it opens the
# output file. From then on the process is uid 10020 with no capability.
# -p: no promiscuous mode (so NET_ADMIN is not needed); -B: 64 MiB kernel buffer, so a fast download is not dropped
# while the pcap is written to the host. Output is block-buffered: the harness stops the container with SIGTERM, on
# which tcpdump flushes, closes the file and prints its captured/dropped counts.
ENTRYPOINT ["tcpdump", "-Z", "aibom-cap", "-p", "-B", "65536", "-n", "-s", "0", "-i", "eth0", "-w", "/trace/k/capture.pcap"]
