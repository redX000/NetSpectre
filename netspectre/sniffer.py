#!/usr/bin/env python3
"""Raw socket packet sniffer — Linux only, requires root"""

import socket
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import List, Optional, Callable


@dataclass
class Packet:
    timestamp: float
    src_mac: str
    dst_mac: str
    eth_proto: int
    eth_proto_name: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    ip_proto: int = 0
    ip_proto_name: str = ""
    src_port: int = 0
    dst_port: int = 0
    flags: str = ""
    length: int = 0
    payload_preview: str = ""
    raw: bytes = b""


class PacketSniffer:
    """Low-level packet capture using raw sockets"""

    ETH_PROTOCOLS = {0x0800: 'IPv4', 0x0806: 'ARP', 0x86DD: 'IPv6', 0x8100: 'VLAN'}
    IP_PROTOCOLS = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 51: 'AH'}
    TCP_FLAGS = {0x01: 'FIN', 0x02: 'SYN', 0x04: 'RST', 0x08: 'PSH', 0x10: 'ACK', 0x20: 'URG'}

    def __init__(self, interface: str = None, count: int = 0, filter_proto: str = None,
                 filter_port: int = None, filter_ip: str = None):
        self.interface = interface
        self.max_count = count
        self.filter_proto = filter_proto.upper() if filter_proto else None
        self.filter_port = filter_port
        self.filter_ip = filter_ip
        self.packets: List[Packet] = []
        self.stats = defaultdict(int)
        self.running = False

    def _parse_ethernet(self, data: bytes) -> dict:
        dst, src, proto = struct.unpack('!6s6s H', data[:14])
        return {
            'dst_mac': ':'.join(f'{b:02x}' for b in dst),
            'src_mac': ':'.join(f'{b:02x}' for b in src),
            'protocol': proto,
            'payload': data[14:]
        }

    def _parse_ipv4(self, data: bytes) -> dict:
        version_ihl = data[0]
        ihl = (version_ihl & 0xF) * 4
        ttl, proto, checksum = struct.unpack('!BBH', data[8:12])
        src = socket.inet_ntoa(data[12:16])
        dst = socket.inet_ntoa(data[16:20])
        return {
            'src_ip': src, 'dst_ip': dst, 'protocol': proto,
            'ttl': ttl, 'header_len': ihl, 'payload': data[ihl:]
        }

    def _parse_tcp(self, data: bytes) -> dict:
        src_port, dst_port, seq, ack, offset_flags = struct.unpack('!HHIIH', data[:14])
        offset = (offset_flags >> 12) * 4
        flag_bits = offset_flags & 0x3F
        flags = ''.join(v for k, v in sorted(self.TCP_FLAGS.items()) if flag_bits & k)
        return {
            'src_port': src_port, 'dst_port': dst_port,
            'seq': seq, 'ack': ack, 'flags': flags,
            'payload': data[offset:]
        }

    def _parse_udp(self, data: bytes) -> dict:
        src_port, dst_port, length, checksum = struct.unpack('!HHHH', data[:8])
        return {
            'src_port': src_port, 'dst_port': dst_port,
            'length': length, 'payload': data[8:]
        }

    def _parse_arp(self, data: bytes) -> dict:
        hw_type, proto_type, hw_size, proto_size, opcode = struct.unpack('!HHBBH', data[:8])
        sender_mac = ':'.join(f'{b:02x}' for b in data[8:14])
        sender_ip = socket.inet_ntoa(data[14:18])
        target_mac = ':'.join(f'{b:02x}' for b in data[18:24])
        target_ip = socket.inet_ntoa(data[24:28])
        return {
            'opcode': 'Request' if opcode == 1 else 'Reply',
            'sender_mac': sender_mac, 'sender_ip': sender_ip,
            'target_mac': target_mac, 'target_ip': target_ip
        }

    def _matches_filter(self, pkt: Packet) -> bool:
        if self.filter_proto and pkt.ip_proto_name != self.filter_proto:
            return False
        if self.filter_port and pkt.src_port != self.filter_port and pkt.dst_port != self.filter_port:
            return False
        if self.filter_ip and pkt.src_ip != self.filter_ip and pkt.dst_ip != self.filter_ip:
            return False
        return True

    def capture(self, callback: Optional[Callable] = None):
        """Start capturing packets"""
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        except PermissionError:
            raise PermissionError("Root privileges required. Run with sudo.")

        if self.interface:
            sock.bind((self.interface, 0))

        self.running = True
        count = 0

        try:
            while self.running:
                raw, addr = sock.recvfrom(65535)
                pkt = self._process_packet(raw)
                if pkt and self._matches_filter(pkt):
                    self.packets.append(pkt)
                    self.stats[pkt.ip_proto_name or pkt.eth_proto_name] += 1
                    if callback:
                        callback(pkt, len(self.packets))
                    count += 1
                    if self.max_count and count >= self.max_count:
                        break
        except KeyboardInterrupt:
            pass
        finally:
            sock.close()
            self.running = False

    def _process_packet(self, raw: bytes) -> Optional[Packet]:
        """Parse raw packet data"""
        eth = self._parse_ethernet(raw)
        pkt = Packet(
            timestamp=time.time(),
            src_mac=eth['src_mac'],
            dst_mac=eth['dst_mac'],
            eth_proto=eth['protocol'],
            eth_proto_name=self.ETH_PROTOCOLS.get(eth['protocol'], f'0x{eth["protocol"]:04x}'),
            length=len(raw),
            raw=raw
        )

        if eth['protocol'] == 0x0800:  # IPv4
            ip = self._parse_ipv4(eth['payload'])
            pkt.src_ip = ip['src_ip']
            pkt.dst_ip = ip['dst_ip']
            pkt.ip_proto = ip['protocol']
            pkt.ip_proto_name = self.IP_PROTOCOLS.get(ip['protocol'], str(ip['protocol']))

            if ip['protocol'] == 6:  # TCP
                tcp = self._parse_tcp(ip['payload'])
                pkt.src_port = tcp['src_port']
                pkt.dst_port = tcp['dst_port']
                pkt.flags = tcp['flags']
                if tcp['payload']:
                    pkt.payload_preview = tcp['payload'][:50].hex()

            elif ip['protocol'] == 17:  # UDP
                udp = self._parse_udp(ip['payload'])
                pkt.src_port = udp['src_port']
                pkt.dst_port = udp['dst_port']
                if udp['payload']:
                    pkt.payload_preview = udp['payload'][:50].hex()

        elif eth['protocol'] == 0x0806:  # ARP
            arp = self._parse_arp(eth['payload'])
            pkt.src_ip = arp['sender_ip']
            pkt.dst_ip = arp['target_ip']
            pkt.ip_proto_name = f"ARP {arp['opcode']}"

        return pkt

    def get_stats(self) -> dict:
        """Return capture statistics"""
        return {
            'total_packets': len(self.packets),
            'protocols': dict(self.stats),
            'unique_ips': len(set(p.src_ip for p in self.packets if p.src_ip) |
                             set(p.dst_ip for p in self.packets if p.dst_ip)),
            'bytes_captured': sum(p.length for p in self.packets),
        }
