# 👻 NetSpectre

![Python](https://img.shields.io/badge/Python-3.7+-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Linux-orange)

**Network Packet Sniffer & Analyzer** — Capture and analyze network traffic using raw sockets. Zero dependencies.

> **Also in redx.** This tool has been ported into **redx** (private repository, in development) — a local security toolkit with a web UI — as its **Packet Sniffer** module (with an added Windows `SIO_RCVALL` capture path).

## 🔥 Features

- 📡 **Raw Socket Capture** — Direct packet capture without libpcap
- 🔍 **Protocol Parsing** — Ethernet, IPv4, TCP, UDP, ICMP, ARP
- 🎨 **Color-coded Live Output** — Real-time packet display with protocol highlighting
- 🎯 **Flexible Filtering** — By protocol, port, or IP address
- 📊 **Statistics Dashboard** — Protocol distribution, unique IPs, traffic volume
- 🏴 **TCP Flag Analysis** — SYN, ACK, FIN, RST, PSH, URG detection
- 💾 **JSON Export** — Full packet capture export for analysis
- 🚫 **Zero Dependencies** — Pure Python using raw sockets

## 🚀 Usage

```bash
# Capture all traffic (requires root)
sudo netspectre

# Specific interface, 100 packets
sudo netspectre -i eth0 -c 100

# Filter by protocol
sudo netspectre -p tcp
sudo netspectre -p udp
sudo netspectre -p arp

# Filter by port or IP
sudo netspectre --port 443
sudo netspectre --ip 192.168.1.1

# Export to JSON
sudo netspectre -c 50 -o capture.json
```

## ⚖️ Responsible use

This is an **independent learning project** for authorised security testing, education and defensive research.

- **What it does:** it captures network traffic on an interface of the machine it runs on (needs administrator rights).
- Use it **only** on systems, networks, domains or data that you own or have **explicit written permission** to test.
- Unauthorised access to or interference with computer systems is a criminal offence — in the UK under the **Computer Misuse Act 1990**, and under equivalent laws elsewhere.
- Examples in this README use local lab addresses or documentation-reserved names; replace them only with targets that are in scope for you.
- Provided "as is", without warranty (see LICENSE). The author accepts no responsibility for misuse.

## 🧪 Project status

- Learning project, not a production security product; results need manual verification.
- No automated test suite yet.
- Independent work — not part of assessed university coursework.

## 📄 License

MIT — [@redX000](https://github.com/redX000)
