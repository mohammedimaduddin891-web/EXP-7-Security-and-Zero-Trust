#!/usr/bin/env python3
"""CSC 6410 Experiment 7: compare plaintext, WireGuard underlay and wg0 captures.

Run this in the course lab, where Scapy is already installed.
The paired captures are optional but give a defensible packet-by-packet
comparison: the original three captures were made at different times.

This script reads lab-generated PCAP files only; it does not read WireGuard
private keys or decrypt encrypted traffic.
"""

import argparse
from collections import Counter
from pathlib import Path

from scapy.all import IP, UDP, TCP, ICMP, Raw, rdpcap

WG_NAMES = {1: "Handshake initiation", 2: "Handshake response",
            3: "Cookie reply", 4: "Transport data"}
INNER_TO_OUTER = {"10.99.0.1": "192.0.2.1", "10.99.0.2": "192.0.2.2"}


def wg_record(pkt):
    """Read unencrypted WireGuard metadata, NOT the encrypted content."""
    if IP not in pkt or UDP not in pkt:
        return None
    udp = pkt[UDP]
    if 51820 not in (udp.sport, udp.dport):
        return None
    payload = bytes(udp.payload)
    if len(payload) < 4:
        return None
    kind = int.from_bytes(payload[0:4], 'little')
    if kind not in WG_NAMES:
        return None
    entry = {
        "type": kind,
        "name": WG_NAMES[kind],
        "receiver": None,
        "counter": None,
        "padded_inner_len": None,
    }
    # In a type-2 handshake response, bytes 4..7 hold the sender index;
    # its receiver index is bytes 8..11. Cookie replies and transport
    # data carry the receiver index at bytes 4..7 instead.
    if kind == 2 and len(payload) >= 12:
        entry["receiver"] = int.from_bytes(payload[8:12], 'little')
    elif kind in (3, 4) and len(payload) >= 8:
        entry["receiver"] = int.from_bytes(payload[4:8], 'little')
    if kind == 4 and len(payload) >= 32:
        entry["counter"] = int.from_bytes(payload[8:16], 'little')
        # 16-byte WG data header + encrypted padded inner IP + 16-byte tag
        entry["padded_inner_len"] = len(payload) - 32
    return entry


def classify(pkt):
    record = wg_record(pkt)
    if record:
        return "WireGuard: " + record["name"]
    if TCP in pkt:
        return "TCP"
    if UDP in pkt:
        return "UDP"
    if ICMP in pkt:
        return "ICMP"
    if IP in pkt:
        return "IPv4 other"
    return "Other"


def load_pcap(path):
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError("PCAP not found: " + str(p))
    return list(rdpcap(str(p)))


def summarize(label, path):
    packets = load_pcap(path)
    ip_packets = [pkt for pkt in packets if IP in pkt]
    types = Counter(classify(pkt) for pkt in packets)
    frames = [len(bytes(pkt)) for pkt in packets]
    ip_lengths = [int(pkt[IP].len) for pkt in ip_packets]

    print("\n" + "=" * 79)
    print(label + " : " + str(path))
    print("Total captured packets:", len(packets))
    print("Protocols/message categories:", ", ".join(
        f"{name}={count}" for name, count in sorted(types.items())) or "none")
    if frames:
        print(f"Captured-frame bytes: min={min(frames)}, "
              f"avg={sum(frames)/len(frames):.1f}, max={max(frames)}")
    if ip_lengths:
        print(f"IPv4 packet bytes (without capture-layer header): "
              f"min={min(ip_lengths)}, avg={sum(ip_lengths)/len(ip_lengths):.1f}, "
              f"max={max(ip_lengths)}")

    print("Packet list (frame / IP bytes are different when Ethernet is present):")
    for number, pkt in enumerate(packets, 1):
        if IP not in pkt:
            print(f"  #{number:02d} non-IPv4; frame={len(bytes(pkt))}")
            continue
        ip = pkt[IP]
        info = classify(pkt)
        wg = wg_record(pkt)
        if wg:
            info += " (type=" + str(wg["type"]) + ")"
            if wg["receiver"] is not None:
                info += f" receiver=0x{wg['receiver']:08x}"
            if wg["counter"] is not None:
                info += f" counter={wg['counter']}"
            if wg["padded_inner_len"] is not None:
                info += f" encrypted_padded_inner={wg['padded_inner_len']}B"
        elif TCP in pkt:
            tcp = pkt[TCP]
            info += f" {tcp.sport}->{tcp.dport}, flags={tcp.sprintf('%TCP.flags%')}"
            if Raw in pkt:
                data = bytes(pkt[Raw].load)
                if data.startswith((b"GET ", b"HEAD ", b"POST ", b"HTTP/")):
                    info += " " + data.split(b"\r\n", 1)[0].decode('ascii', 'replace')
        print(f"  #{number:02d} {ip.src:>12} -> {ip.dst:<12} "
              f"frame={len(bytes(pkt)):>4} IP={int(ip.len):>4} {info}")
    return packets


def compare_paired(outer_packets, inner_packets, tolerance=0.3):
    """Match same-run packets by direction, padded length and timestamp.

    This compares two simultaneous captures of the SAME request. A match is
    credible only if direction, expected padded IP length and timing agree.
    """
    print("\n" + "=" * 79)
    print("SIMULTANEOUS UNDERLAY vs wg0: OUTER-MINUS-INNER IP SIZES")
    outer = []
    for pkt in outer_packets:
        wg = wg_record(pkt)
        if wg and wg["type"] == 4 and wg["padded_inner_len"] is not None:
            outer.append((pkt, wg))
    consumed = set()
    matched = 0
    for inner in inner_packets:
        if IP not in inner:
            continue
        ip = inner[IP]
        inner_len = int(ip.len)
        pad = (-inner_len) % 16
        expected_padded = inner_len + pad
        expected_outer_ip_len = 20 + 8 + 16 + expected_padded + 16
        expected_src = INNER_TO_OUTER.get(ip.src)
        expected_dst = INNER_TO_OUTER.get(ip.dst)
        options = []
        for j, (outerpkt, wg) in enumerate(outer):
            if j in consumed:
                continue
            out_ip = outerpkt[IP]
            dt = abs(float(outerpkt.time) - float(inner.time))
            if (out_ip.src == expected_src and out_ip.dst == expected_dst
                    and wg["padded_inner_len"] == expected_padded
                    and int(out_ip.len) == expected_outer_ip_len
                    and dt <= tolerance):
                options.append((dt, j, outerpkt))
        if not options:
            continue
        dt, j, outerpkt = min(options)
        consumed.add(j)
        matched += 1
        actual_outer = int(outerpkt[IP].len)
        overhead = actual_outer - inner_len
        print(f"  {ip.src} -> {ip.dst}: inner_IP={inner_len:>4}B "
              f"padding={pad:>2}B outer_IP={actual_outer:>4}B "
              f"overhead={overhead:>2}B "
              f"(20 IPv4 + 8 UDP + 16 WG + {pad} pad + 16 tag); "
              f"capture_time_gap={dt*1000:.2f}ms")
    print(f"Matched {matched} inner IPv4 packets with WireGuard transport packets.")
    if not matched:
        print("No synchronized matches found. Check that paired captures were "
              "made simultaneously during the same HTTP request.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plain', default='captures/underlay_plain.pcap')
    parser.add_argument('--underlay', default='captures/underlay_wireguard.pcap')
    parser.add_argument('--inner', default='captures/inner.pcap')
    parser.add_argument('--paired-underlay', default=None)
    parser.add_argument('--paired-inner', default=None)
    args = parser.parse_args()
    summarize('CAPTURE 1: PLAIN HTTP ON THE UNDERLAY', args.plain)
    summarize('CAPTURE 2: ENCRYPTED WIREGUARD ON THE UNDERLAY', args.underlay)
    summarize('CAPTURE 3: DECRYPTED HTTP ON wg0', args.inner)
    if bool(args.paired_underlay) != bool(args.paired_inner):
        parser.error('Provide both --paired-underlay and --paired-inner, or neither.')
    if args.paired_underlay:
        paired_outer = summarize('SIMULTANEOUS OUTER WIREGUARD', args.paired_underlay)
        paired_inner = summarize('SIMULTANEOUS INNER wg0', args.paired_inner)
        compare_paired(paired_outer, paired_inner)
    else:
        print('\nNOTE: the three existing captures came from separate HTTP requests; '
              'do not call their similar-sized frames exact packet pairs. '
              'Use --paired-underlay and --paired-inner after capturing the same request '
              'on both interfaces at once.')
    print('\nNo WireGuard private keys were read or printed.')


if __name__ == '__main__':
    main()
