# Network Scanner

A Python-based network scanning tool that performs ARP host discovery and TCP port scanning using Scapy and Socket programming.

The tool identifies active devices on a local network, resolves hostnames, scans common ports, and exports results to CSV reports.

---

## Features

- ARP-based host discovery
- TCP port scanning
- Hostname resolution
- CSV report generation
- Rich terminal output
- Logging support
- Automated test suite
- Command-line interface

---

## Project Status

✅ Fully Functional

✅ 36 Automated Tests Passing

✅ ARP Host Discovery

✅ TCP Port Scanning

✅ CSV Reporting

✅ Logging Support

✅ Command-Line Interface

---

## Architecture

```text
Network Scanner
│
├── ARP Discovery
│   └── Find active hosts
│
├── Hostname Resolution
│   └── Reverse DNS lookup
│
├── TCP Port Scanner
│   └── Scan common ports
│
├── Reporting
│   └── CSV Export
│
└── Logging
```

---

## Project Structure

```text
network_scanner/
│
├── network_scanner/
│   ├── scanner.py
│   ├── cli.py
│   ├── output.py
│   ├── logger_config.py
│   └── __init__.py
│
├── tests/
│   ├── test_scanner.py
│   ├── test_output.py
│   └── test_cli.py
│
├── requirements.txt
├── requirements-dev.txt
├── pytest.ini
├── LICENSE
└── README.md
```

---

## Installation

### Clone Repository

```bash
git clone https://github.com/yourusername/network-scanner.git
cd network-scanner
```

### Create Virtual Environment

```bash
python -m venv venv
```

### Activate Environment

#### Windows

```bash
venv\Scripts\activate
```

#### Linux / macOS

```bash
source venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

---

## Requirements

- Python 3.12+
- Scapy
- Rich
- Npcap (Windows)

### Windows Users

Install Npcap with **WinPcap Compatibility Mode** enabled.

This allows Scapy to perform Layer-2 packet operations required for ARP scanning.

---

## Usage

### Scan a Local Network

```bash
python -m network_scanner.cli -t 192.xxx.x.0/24
```

### Scan Specific Ports

```bash
python -m network_scanner.cli -t 192.xxx.x.0/24 -p 22 80 443
```

### Host Discovery Only

```bash
python -m network_scanner.cli -t 192.xxx.x.0/24 --no-ports
```

### Custom Output Directory

```bash
python -m network_scanner.cli -t 192.xxx.x.0/24 -o output
```

### Enable Verbose Logging

```bash
python -m network_scanner.cli -t 192.xxx.x.0/24 --verbose
```

---

## Sample Output

```text
╔══════════════════════════════════╗
║      🔍  Network Scanner v1.0    ║
╚══════════════════════════════════╝

Target : 192.xxx.x.0/24
Ports  : 17 port(s)

┌──────────────────────────────────────────────────────────┐
│ IP Address    Hostname         Open Ports                │
├──────────────────────────────────────────────────────────┤
│ 192.xxx.x.1   router.local     80(HTTP),443(HTTPS)       │
│ 192.xxx.x.5   laptop.local     22(SSH),3389(RDP)         │
└──────────────────────────────────────────────────────────┘
```

---

## Testing

Run all tests:

```bash
pytest
```

Current Test Status:

```text
36 passed in 0.58s
```

---

## Technologies Used

- Python 3.12
- Scapy
- Socket Programming
- Rich
- Pytest
- Logging
- CSV Processing
- ThreadPoolExecutor
- argparse

---

## Learning Outcomes

Through this project I learned:

- Network discovery using ARP
- TCP port scanning techniques
- Concurrent execution using ThreadPoolExecutor
- Reverse DNS hostname resolution
- Structured application logging
- Automated testing with Pytest
- Modular Python project design
- Building command-line networking tools
- Exporting and managing scan reports

---

## Future Improvements

- JSON report generation
- Service banner detection
- MAC vendor lookup
- Operating system fingerprinting
- Web dashboard
- Vulnerability detection
- Scheduled automated scans
- PDF report generation

---

## License

This project is licensed under the MIT License.

---

## Author

**Siddhesh Vaidya**

Master's Student in Computer Science

### Areas of Interest

- Computer Networking
- AWS Cloud Computing
- Cybersecurity
- Python Automation

---

## Acknowledgements

This project was developed for educational and internship portfolio purposes to strengthen practical knowledge of networking, Python automation, and cybersecurity fundamentals.