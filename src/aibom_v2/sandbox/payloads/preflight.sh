#!/bin/sh
# Preflight, tracer side. Runs as root (SETUID, SETGID, SYS_PTRACE only) inside a scenario container.
# Arguments: $1 = comma-separated registered syscall names; the rest = the production strace
# command line without -e, -o, -u and the traced command.
# Reports which names the installed strace accepts on this architecture, then runs
# preflight_tracee.sh as the unprivileged user under exactly that command line and checks that the
# tracer's output exists, belongs to root and names the traced exec.
set -eu
names="$1"; shift
accepted=""; rejected=""
for n in $(echo "$names" | tr ',' ' '); do
  if /usr/bin/strace -e "trace=$n" -o /dev/null /bin/true 2>/dev/null; then accepted="${accepted:+$accepted,}$n"; else rejected="${rejected:+$rejected,}$n"; fi
done
echo "trace_syscalls=$accepted"
echo "trace_rejected=$rejected"
echo "tracer_uid=$(id -u)"
echo "tracer_cap_eff=$(awk '/^CapEff:/{print $2}' /proc/self/status)"
echo "tracep_dir=$(stat -c '%u:%g:%a' /trace/p)"
rm -f /trace/p/aibom-preflight.raw.*
"$@" -e "trace=$accepted" -o /trace/p/aibom-preflight.raw -u runner -- \
  /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin /bin/sh /opt/aibom/tools/preflight_tracee.sh
if grep -q 'execve("/bin/true"' /trace/p/aibom-preflight.raw.*; then echo "execve_seen=yes"; else echo "execve_seen=no"; fi
# strace -y must resolve a numeric descriptor of the tracee (it reads /proc/<pid>/fd of another uid)
if grep -q 'openat(3</etc>, "hostname"' /trace/p/aibom-preflight.raw.*; then echo "fd_annotation=yes"; else echo "fd_annotation=no"; fi
echo "trace_file_owner=$(stat -c '%u' /trace/p/aibom-preflight.raw.* | sort -u | tr '\n' ' ' | sed 's/ $//')"
rm -f /trace/p/aibom-preflight.raw.*
echo "strace_version=$(/usr/bin/strace -V | head -n1)"
