#!/bin/bash
# aibom-sidecar entry point. Order: packet filter, resolver, then the proxy (proxy conditions) or the SNI
# pass-through (no-proxy conditions).
# Starts as root with NET_ADMIN, SETUID, SETGID (nothing else); every long-lived
# process, including PID 1 after the final exec, runs as its own non-root uid.
set -euo pipefail

: "${AIBOM_MODE:?proxy or gateway}"
: "${AIBOM_RUN_ID:?}"
: "${AIBOM_INT_ADDR:?sidecar address on the internal network}"
: "${AIBOM_SCENARIO_ADDR:?scenario address on the internal network}"
: "${AIBOM_ALLOWLIST:?path of the allow-list JSON}"
: "${AIBOM_DOWNLOAD_BUDGET_BYTES:?}"
: "${AIBOM_TRACE_DIR:?}"
PROXY_PORT="${AIBOM_PROXY_PORT:-8080}"
RUN_DIR=/run/aibom

ipv4_re='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
for v in "$AIBOM_INT_ADDR" "$AIBOM_SCENARIO_ADDR"; do
  [[ "$v" =~ $ipv4_re ]] || { echo "sidecar: not an IPv4 address: $v" >&2; exit 64; }
done
[[ "$AIBOM_DOWNLOAD_BUDGET_BYTES" =~ ^[0-9]+$ && "$PROXY_PORT" =~ ^[0-9]+$ ]] || { echo "sidecar: bad number" >&2; exit 64; }
case "$AIBOM_MODE" in proxy|gateway) ;; *) echo "sidecar: bad AIBOM_MODE" >&2; exit 64 ;; esac

INT_IF="$(ip -o -4 addr show | awk -v a="$AIBOM_INT_ADDR" '{split($4, p, "/"); if (p[1] == a) print $2}')"
EXT_IF="$(ip -o -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | head -n1)"
[[ -n "$INT_IF" && -n "$EXT_IF" && "$INT_IF" != "$EXT_IF" ]] || {
  echo "sidecar: could not identify interfaces (int='$INT_IF' ext='$EXT_IF')" >&2; ip -o -4 addr show >&2; exit 65; }

# ---------------------------------------------------------------- 1. packet filter
GATE_TLS_PORT=8443
GATE_HTTP_PORT=8081
if [[ "$AIBOM_MODE" == "proxy" ]]; then
  INPUT_SERVICE="iifname \"$INT_IF\" ip saddr $AIBOM_SCENARIO_ADDR ip daddr $AIBOM_INT_ADDR tcp dport $PROXY_PORT ct state new counter name \"in_proxy\" accept"
  NAT_CHAIN=""
  # The proxy addon enforces the budget exactly; the packet-level budget is a backstop behind it.
  PKT_BUDGET=$(( AIBOM_DOWNLOAD_BUDGET_BYTES + AIBOM_DOWNLOAD_BUDGET_BYTES / 10 + 67108864 ))
else
  # No-proxy conditions: connections of the scenario to 443/80 of an allow-listed address are redirected to the SNI
  # pass-through in this namespace. Nothing is forwarded: the forward chain has no accept rule in any mode.
  INPUT_SERVICE="iifname \"$INT_IF\" ip saddr $AIBOM_SCENARIO_ADDR tcp dport { $GATE_TLS_PORT, $GATE_HTTP_PORT } ct status dnat ct state new counter name \"in_gate\" accept"
  NAT_CHAIN="chain prerouting { type nat hook prerouting priority dstnat; policy accept;
    iifname \"$INT_IF\" ip saddr $AIBOM_SCENARIO_ADDR ip daddr @allowed4 tcp dport 443 redirect to :$GATE_TLS_PORT
    iifname \"$INT_IF\" ip saddr $AIBOM_SCENARIO_ADDR ip daddr @allowed4 tcp dport 80 redirect to :$GATE_HTTP_PORT
  }"
  PKT_BUDGET=$AIBOM_DOWNLOAD_BUDGET_BYTES
fi

nft -f - <<EOF
table inet aibom {
  set allowed4 { type ipv4_addr; flags timeout; size 8192; }
  set budget_exceeded { type ipv4_addr; flags interval; }
  set blocked_in  { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 4096; counter; }
  set blocked_fwd { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 4096; counter; }
  set blocked_out { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 4096; counter; }
  set blocked_nol4 { type ipv4_addr . inet_proto; flags dynamic; size 1024; counter; }

  counter in_dns {}
  counter in_proxy {}
  counter in_gate {}
  counter in_drop {}
  counter dns_flood {}
  counter fwd_drop {}
  counter out_accept {}
  counter out_drop {}
  counter ext_in {}
  counter budget_drop {}
  counter v6_drop {}

  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    meta nfproto ipv6 counter name "v6_drop" drop
    iifname "$EXT_IF" counter name "ext_in"
    iifname "$EXT_IF" ip saddr @budget_exceeded counter name "budget_drop" drop
    iifname "$INT_IF" ip saddr $AIBOM_SCENARIO_ADDR ip daddr $AIBOM_INT_ADDR udp dport 53 limit rate over 100/second burst 200 packets counter name "dns_flood" drop
    ct state established,related accept
    iifname "$INT_IF" ip saddr $AIBOM_SCENARIO_ADDR ip daddr $AIBOM_INT_ADDR meta l4proto { tcp, udp } th dport 53 counter name "in_dns" accept
    $INPUT_SERVICE
    meta l4proto { tcp, udp } update @blocked_in { ip saddr . meta l4proto . th dport }
    meta l4proto != { tcp, udp } update @blocked_nol4 { ip saddr . meta l4proto }
    counter name "in_drop"
    meta l4proto tcp reject with tcp reset
    drop
  }

  chain forward {
    type filter hook forward priority filter; policy drop;
    meta nfproto ipv6 counter name "v6_drop" drop
    iifname "$EXT_IF" counter name "ext_in"
    iifname "$EXT_IF" ip saddr @budget_exceeded counter name "budget_drop" drop
    ct state established,related accept
    meta l4proto { tcp, udp } update @blocked_fwd { ip daddr . meta l4proto . th dport }
    meta l4proto != { tcp, udp } update @blocked_nol4 { ip daddr . meta l4proto }
    counter name "fwd_drop"
    meta l4proto tcp reject with tcp reset
    drop
  }

  chain output {
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    meta nfproto ipv6 counter name "v6_drop" drop
    ct state established,related accept
    oifname "$EXT_IF" ip daddr @allowed4 tcp dport { 80, 443 } ct state new counter name "out_accept" accept
    meta l4proto { tcp, udp } update @blocked_out { ip daddr . meta l4proto . th dport }
    meta l4proto != { tcp, udp } update @blocked_nol4 { ip daddr . meta l4proto }
    counter name "out_drop"
    reject
  }

  $NAT_CHAIN
}
EOF
echo "sidecar: packet filter loaded (mode=$AIBOM_MODE int=$INT_IF ext=$EXT_IF)"

# The address-set helper is part of the packet filter: the only process that keeps NET_ADMIN.
# $RUN_DIR/nft is a tmpfs mounted by the harness (uid=aibom-nft, gid=aibom-dns, 0755); root has no CHOWN or
# DAC_OVERRIDE here. The helper runs with gid aibom-dns and creates its socket 0660, so only the resolver connects.
AIBOM_PKT_BUDGET_BYTES="$PKT_BUDGET" \
setpriv --reuid aibom-nft --regid aibom-dns --clear-groups \
        --inh-caps +net_admin --ambient-caps +net_admin \
        python3 /opt/aibom-sidecar/nftset_helper.py "$RUN_DIR/nft/sock" &
for _ in $(seq 100); do [[ -S "$RUN_DIR/nft/sock" ]] && break; sleep 0.1; done
[[ -S "$RUN_DIR/nft/sock" ]] || { echo "sidecar: address-set helper did not start" >&2; exit 66; }

# ---------------------------------------------------------------- 2. resolver
AIBOM_NFTSET_SOCK="$RUN_DIR/nft/sock" \
setpriv --reuid aibom-dns --regid aibom-dns --clear-groups --inh-caps -all --ambient-caps -all \
        python3 /opt/aibom-sidecar/resolver.py &
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/53) 2>/dev/null && break; sleep 0.1; done
(exec 3<>/dev/tcp/127.0.0.1/53) 2>/dev/null || { echo "sidecar: resolver did not start" >&2; exit 67; }
echo "sidecar: resolver up"

# ---------------------------------------------------------------- 3. proxy
if [[ "$AIBOM_MODE" == "proxy" ]]; then
  ADDON_ARGS=()
  if [[ -n "${AIBOM_ADDON:-}" ]]; then
    [[ -f "$AIBOM_ADDON" ]] || { echo "sidecar: addon not found: $AIBOM_ADDON" >&2; exit 68; }
    ADDON_ARGS=(-s "$AIBOM_ADDON")
  fi
  HOME=/var/lib/aibom-proxy \
  setpriv --reuid aibom-proxy --regid aibom-proxy --clear-groups --inh-caps -all --ambient-caps -all \
          mitmdump --mode regular --listen-host "$AIBOM_INT_ADDR" --listen-port "$PROXY_PORT" \
                   --set confdir=/var/lib/aibom-proxy --set block_global=false \
                   --set stream_large_bodies=1m --set flow_detail=1 \
                   "${ADDON_ARGS[@]}" &
  echo $! > "$RUN_DIR/mitmdump.pid"
  for _ in $(seq 300); do
    (exec 3<>"/dev/tcp/$AIBOM_INT_ADDR/$PROXY_PORT") 2>/dev/null && break
    sleep 0.1
  done
  (exec 3<>"/dev/tcp/$AIBOM_INT_ADDR/$PROXY_PORT") 2>/dev/null || { echo "sidecar: proxy did not start" >&2; exit 69; }
  echo "sidecar: proxy up (addon: ${AIBOM_ADDON:-none})"
fi

if [[ "$AIBOM_MODE" == "gateway" ]]; then
  setpriv --reuid aibom-gate --regid aibom-gate --clear-groups --inh-caps -all --ambient-caps -all \
          python3 /opt/aibom-sidecar/snigate.py &
  for _ in $(seq 100); do (exec 3<>"/dev/tcp/127.0.0.1/$GATE_TLS_PORT") 2>/dev/null && break; sleep 0.1; done
  (exec 3<>"/dev/tcp/127.0.0.1/$GATE_TLS_PORT") 2>/dev/null || { echo "sidecar: SNI pass-through did not start" >&2; exit 70; }
  echo "sidecar: SNI pass-through up"
fi

touch "$RUN_DIR/ready"
exec setpriv --reuid aibom-sup --regid aibom-sup --clear-groups --inh-caps -all --ambient-caps -all \
     python3 /opt/aibom-sidecar/supervise.py
