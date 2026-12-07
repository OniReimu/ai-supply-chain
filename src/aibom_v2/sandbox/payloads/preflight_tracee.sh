#!/bin/sh
# Preflight, tracee side: runs as the unprivileged user under strace -u. Prints what the observed
# code will see of itself and of the tracer's directory, and creates the directories it may write.
# With no-p, the plain launcher runs it and P-only checks are omitted.
mkdir -p /trace/h /trace/k /work/env/home
/bin/true
/usr/local/bin/python3 -I -c "import os; d = os.open('/etc', os.O_RDONLY); os.close(os.open('hostname', os.O_RDONLY, dir_fd=d))"
echo "uid=$(id -u)"
echo "cap_eff=$(awk '/^CapEff:/{print $2}' /proc/self/status)"
echo "cap_prm=$(awk '/^CapPrm:/{print $2}' /proc/self/status)"
echo "cap_bnd=$(awk '/^CapBnd:/{print $2}' /proc/self/status)"
echo "no_new_privs=$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status)"
echo "seccomp=$(awk '/^Seccomp:/{print $2}' /proc/self/status)"
if [ "${1:-}" != "no-p" ]; then
  if [ -r /proc/sys/kernel/yama/ptrace_scope ]; then
    echo "ptrace_scope=$(cat /proc/sys/kernel/yama/ptrace_scope)"
  else
    echo "ptrace_scope=absent (Yama LSM not enabled in this kernel)"
  fi
fi
if [ "${1:-}" = "no-p" ]; then echo "tracep_dir=$(stat -c '%u:%g:%a' /trace/p)"; fi
if ls /trace/p >/dev/null 2>&1 || touch /trace/p/x 2>/dev/null || cat /trace/p/aibom-preflight.raw.* >/dev/null 2>&1; then
  echo "tracep_access=ALLOWED"
else
  echo "tracep_access=denied"
fi
if [ "${1:-}" != "no-p" ]; then
  if kill -0 1 2>/dev/null; then echo "signal_tracer=ALLOWED"; else echo "signal_tracer=denied"; fi
fi
