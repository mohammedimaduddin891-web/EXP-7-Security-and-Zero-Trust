#!/usr/bin/env bash
# EXP7 SETUP SCRIPT — LAB EXECUTION RECORD
# The executable commands below are from the CSC 6410 Week 7 demo wg_netns_lab.sh.
# I copied this script to exp7_setup.sh and ran "up", "show", and "down"
# on December 9, 2026 in the privileged course Docker container.
# The added comments document my own experiment sequence; they do not change
# the tested setup or key handling. I used 192.0.2.1/.2 for the virtual
# underlay and 10.99.0.1/.2 for the encrypted tunnel on UDP 51820.
# To capture an initiation/response after the first setup handshake, I
# recreated the red wg0 interface using the recorded manual commands.
# I served /work/EXP7/webroot/secret.txt from blue on TCP 8080, captured
# veth-blue without and with the tunnel, and captured decrypted data on wg0.
# "down" deletes the namespace endpoints and /root/wg-lab-keys.
# Never publish or display /root/wg-lab-keys/*.key.
# CSC 6410 Week 7 lab: two network namespaces ("red" and "blue") joined by a veth pair (the underlay),
# then a WireGuard tunnel between them. Run it in the course lab environment:
#   lab container (Docker, started with --privileged; you are root):   bash wg_netns_lab.sh up | show | down
#   WSL (Ubuntu, after sudo lab-check):                                sudo bash wg_netns_lab.sh up | show | down
# Needs: iproute2, wireguard-tools (wg), tcpdump/tshark — all already in the lab image and in setup_wsl.sh.
# Needs kernel WireGuard: the lab-check line "WireGuard in kernel" must say yes. If it says NO ("Operation not supported"),
# try the other path (Docker <-> WSL), then tell the instructor.
# Nothing leaves the lab container (or your WSL instance): no real network is touched. The keys are lab keys, kept in
# /root/wg-lab-keys (not in your shared /work folder) — "down" deletes them.
set -euo pipefail
DIR="/root/wg-lab-keys"      # root-only home: keys never land in the folder shared with your laptop

up() {
  ip netns add red
  ip netns add blue
  # underlay: a virtual cable between the two namespaces, documentation addresses (RFC 5737)
  ip link add veth-red type veth peer name veth-blue
  ip link set veth-red netns red
  ip link set veth-blue netns blue
  ip -n red  addr add 192.0.2.1/24 dev veth-red
  ip -n blue addr add 192.0.2.2/24 dev veth-blue
  for ns in red blue; do ip -n "$ns" link set lo up; done
  ip -n red link set veth-red up
  ip -n blue link set veth-blue up

  # one key pair per side; private keys stay in files readable only by root
  mkdir -p "$DIR"; umask 077
  for ns in red blue; do
    wg genkey > "$DIR/$ns.key"
    wg pubkey < "$DIR/$ns.key" > "$DIR/$ns.pub"
  done

  # create wg0 INSIDE each namespace, so its UDP socket lives on that namespace's underlay
  ip netns exec red  ip link add wg0 type wireguard
  ip netns exec blue ip link add wg0 type wireguard
  ip netns exec red  wg set wg0 listen-port 51820 private-key "$DIR/red.key" \
      peer "$(cat "$DIR/blue.pub")" allowed-ips 10.99.0.2/32 endpoint 192.0.2.2:51820
  ip netns exec blue wg set wg0 listen-port 51820 private-key "$DIR/blue.key" \
      peer "$(cat "$DIR/red.pub")" allowed-ips 10.99.0.1/32 endpoint 192.0.2.1:51820
  ip -n red  addr add 10.99.0.1/24 dev wg0
  ip -n blue addr add 10.99.0.2/24 dev wg0
  ip -n red  link set wg0 mtu 1420 up
  ip -n blue link set wg0 mtu 1420 up

  ip netns exec red ping -c 2 10.99.0.2 >/dev/null && echo "tunnel up: red 10.99.0.1 <-> blue 10.99.0.2 (underlay 192.0.2.1 <-> 192.0.2.2)"
}

show() {
  for ns in red blue; do echo "== $ns"; ip netns exec "$ns" wg show; ip -n "$ns" -brief addr; done
}

down() {
  ip netns del red 2>/dev/null || true      # deleting a namespace removes its veth end and wg0
  ip netns del blue 2>/dev/null || true
  rm -rf "$DIR"
  echo "removed namespaces and lab keys"
}

case "${1:-}" in
  up) up ;;
  show) show ;;
  down) down ;;
  *) echo "usage: sudo bash $0 up | show | down"; exit 1 ;;
esac

# Captures (three terminals; in the container open more with  docker exec -it csc6410-lab bash ; sudo is optional there).
# Save .pcap files in /work (container) so they appear in your lab-work folder for Wireshark on your laptop. For example:
#   sudo ip netns exec blue python3 -m http.server 8080                         # web server on blue (both addresses)
#   sudo ip netns exec blue tcpdump -i veth-blue -w underlay.pcap               # what the "network" sees
#   sudo ip netns exec blue tcpdump -i wg0 -w inner.pcap                        # what is inside the tunnel
#   sudo ip netns exec red curl -s http://192.0.2.2:8080/secret.txt             # request WITHOUT the tunnel
#   sudo ip netns exec red curl -s http://10.99.0.2:8080/secret.txt             # request THROUGH the tunnel
#   sudo ip netns exec red ping -M do -c 1 -s 1392 10.99.0.2                    # MTU probe: try 1392, then 1393
