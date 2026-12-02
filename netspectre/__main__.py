#!/usr/bin/env python3
"""NetSpectre CLI"""
import argparse
import sys, sys, json, time
from .sniffer import PacketSniffer

BANNER = """\033[96m
   ███╗   ██╗███████╗████████╗███████╗██████╗ ███████╗ ██████╗████████╗██████╗ ███████╗
   ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔════╝
   ██╔██╗ ██║█████╗     ██║   ███████╗██████╔╝█████╗  ██║        ██║   ██████╔╝█████╗
   ██║╚██╗██║██╔══╝     ██║   ╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══██╗██╔══╝
   ██║ ╚████║███████╗   ██║   ███████║██║     ███████╗╚██████╗   ██║   ██║  ██║███████╗
   ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝
\033[0m
   \033[93m👻 Network Packet Sniffer & Analyzer v1.0.0\033[0m
   \033[90mBy Yassine Lasraoui (redX000)\033[0m
"""

PROTO_COLORS = {'TCP':'\033[92m','UDP':'\033[94m','ICMP':'\033[93m','ARP Request':'\033[95m','ARP Reply':'\033[95m'}

def live_callback(pkt, count):
    c = PROTO_COLORS.get(pkt.ip_proto_name, '\033[0m')
    r = '\033[0m'
    flags = f" [{pkt.flags}]" if pkt.flags else ""
    port_info = f":{pkt.src_port} → :{pkt.dst_port}" if pkt.src_port else ""
    print(f"  {count:<5} {c}{pkt.ip_proto_name:<8}{r} {pkt.src_ip:<15} → {pkt.dst_ip:<15} {port_info}{flags}  {pkt.length}B")

def main():
    # Windows consoles using a legacy code page cannot print some symbols in the output;
    # replace unprintable characters instead of crashing (fix 2026-12).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    p = argparse.ArgumentParser(prog='netspectre')
    p.add_argument('-i', '--interface', help='Network interface')
    p.add_argument('-c', '--count', type=int, default=0, help='Packet count (0=unlimited)')
    p.add_argument('-p', '--protocol', help='Filter: tcp/udp/icmp/arp')
    p.add_argument('--port', type=int, help='Filter by port')
    p.add_argument('--ip', help='Filter by IP')
    p.add_argument('--json', action='store_true')
    p.add_argument('-o', '--output', help='Save to JSON file')
    args = p.parse_args()

    if not args.json:
        print(BANNER)
        print(f"  Interface: {args.interface or 'all'}")
        print(f"  Filter: proto={args.protocol or 'any'} port={args.port or 'any'} ip={args.ip or 'any'}")
        print(f"  Count: {args.count or 'unlimited'}")
        print(f"\n  {'#':<5} {'Proto':<8} {'Source':<15}   {'Destination':<15} {'Ports':<20} {'Size'}")
        print(f"  {'─'*80}")

    sniffer = PacketSniffer(
        interface=args.interface, count=args.count,
        filter_proto=args.protocol, filter_port=args.port, filter_ip=args.ip
    )

    try:
        sniffer.capture(callback=None if args.json else live_callback)
    except PermissionError:
        print("\n  ❌ Root privileges required. Run with: sudo netspectre", file=sys.stderr)
        sys.exit(1)

    stats = sniffer.get_stats()
    if not args.json:
        print(f"\n  {'═'*50}")
        print(f"  📊 Capture Summary")
        print(f"  Total: {stats['total_packets']} packets, {stats['bytes_captured']:,} bytes")
        print(f"  Unique IPs: {stats['unique_ips']}")
        print(f"  Protocols: {stats['protocols']}")

    if args.output:
        out = [{'time':p.timestamp,'proto':p.ip_proto_name,'src':f"{p.src_ip}:{p.src_port}",
                'dst':f"{p.dst_ip}:{p.dst_port}",'flags':p.flags,'len':p.length}
               for p in sniffer.packets]
        with open(args.output,'w') as f: json.dump({'packets':out,'stats':stats},f,indent=2)
        print(f"\n  Saved: {args.output}")

if __name__=='__main__': main()
