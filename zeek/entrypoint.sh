#!/bin/sh
# agent-forge Zeek cluster entrypoint.
# Generates a cluster node.cfg with a logger + manager + proxy and ONE worker per
# non-loopback interface in forge's shared netns (eth0 always; tun0 when the
# tailscale overlay is up). All workers feed one logger -> one unified conn.log.
set -e

ZEEK=/usr/local/zeek
ETC="$ZEEK/etc"
export PATH="$ZEEK/bin:$PATH"

mkdir -p /logs/archive /logs/spool

# --- generate the cluster layout from the interfaces actually present ---
{
  echo "[logger]";  echo "type=logger";  echo "host=localhost";  echo
  echo "[manager]"; echo "type=manager"; echo "host=localhost"; echo
  echo "[proxy-1]"; echo "type=proxy";   echo "host=localhost"; echo
  for IFACE in $(ls /sys/class/net); do
    # Capture real egress interfaces (eth0, an up tailscale/wg tunnel). Skip loopback
    # (af_packet does not support lo; see the DNS note in docker-compose.zeek.yml), the
    # bonding control file, and the always-present kernel tunnel stubs.
    case "$IFACE" in
      lo|bonding_masters|gre0|gretap0|erspan0|sit0|tunl0|ip_vti0|ip6_vti0|ip6gre0|ip6tnl0) continue ;;
    esac
    # skip interfaces that are administratively down (keeps eth0 + an up tailscale/wg tunnel)
    state=$(cat "/sys/class/net/$IFACE/operstate" 2>/dev/null || echo unknown)
    [ "$state" = "down" ] && continue
    echo "[worker-$IFACE]"
    echo "type=worker"
    echo "host=localhost"
    echo "interface=af_packet::$IFACE"
    echo
  done
} > "$ETC/node.cfg"

echo "[agent-forge] Zeek cluster layout:"
grep -E '^\[|^interface=' "$ETC/node.cfg" | sed 's/^/  /'

zeekctl install || true
zeekctl deploy  || echo "[agent-forge] zeekctl deploy reported errors (see status below)"
echo "[agent-forge] Zeek status:"
zeekctl status || true

# zeekctl's own "current" symlink targets a container-ABSOLUTE path (/logs/spool/logger),
# which dangles when read from the host mount. Create host-resolvable RELATIVE links so
# operators can tail the live logs directly from ./workspace/.zeek/.
ln -sfn spool/logger    /logs/current         2>/dev/null || true   # -> ./workspace/.zeek/current/
ln -sfn ../spool/logger /logs/archive/current 2>/dev/null || true   # fix zeekctl's absolute link
echo "[agent-forge] Live logs: ./workspace/.zeek/current/ (conn.log, ssl.log, ...); rotated hourly into ./workspace/.zeek/archive/."

# keep the sidecar alive and run zeekctl maintenance (rotation/archival)
while true; do
  sleep 300
  zeekctl cron >/dev/null 2>&1 || true
done
