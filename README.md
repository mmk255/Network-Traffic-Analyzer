NetScope - Network Traffic Analyzer
A Python-based CLI tool for capturing and analyzing network traffic with built-in threat detection capabilities.



🎯 Overview
NetScope is a network security tool designed for analyzing network traffic, identifying protocols, and detecting potential security threats such as port scans, DDoS attacks, and suspicious connection patterns.
Key Features:

Real-time packet capture and analysis
Protocol identification (TCP, UDP, ICMP, DNS, HTTP/HTTPS)
Threat detection (port scans, high packet rates, ICMP floods)
Statistical analysis and reporting
Export to multiple formats (TXT, CSV)
Color-coded CLI output

📋 Requirements

Python 3.8 or higher
Administrator/root privileges (required for packet capture)
Operating System: Windows, Linux, or macOS

🚀 Installation
1. Clone the Repository
bashgit clone https://github.com/yourusername/netscope.git
cd netscope
2. Create Virtual Environment (Recommended)
bashpython3 -m venv venv

# Activate on Linux/Mac
source venv/bin/activate

# Activate on Windows
venv\Scripts\activate
3. Install Dependencies
bashpip install -r requirements.txt
4. Platform-Specific Setup
Windows:

Download and install Npcap
Run Command Prompt as Administrator

Linux:
bashsudo apt-get install libpcap-dev
macOS:
bash# Usually works out of the box, but if issues occur:
brew install libpcap
📖 Usage
Basic Commands
bash# Capture 100 packets (default)
sudo python3 src/main.py

# Capture specific number of packets
sudo python3 src/main.py --count 500

# Capture for specific duration (seconds)
sudo python3 src/main.py --duration 60

# Capture on specific interface
sudo python3 src/main.py --interface eth0

# Generate detailed report
sudo python3 src/main.py --report detailed

# Save capture with custom name
sudo python3 src/main.py --output mycapture

# Combine options
sudo python3 src/main.py --count 1000 --report csv --output network_audit
Command-Line Arguments
ArgumentDescriptionExample-c, --countNumber of packets to capture--count 500-d, --durationCapture duration in seconds--duration 60-i, --interfaceNetwork interface to use--interface eth0-o, --outputCustom output filename--output my_capture-r, --reportReport type (summary/detailed/csv)--report detailed--filterBPF filter expression--filter "tcp port 80"
🔍 Features in Detail
Protocol Analysis

TCP: Identifies TCP connections, flags, and common services (HTTP, HTTPS, SSH, FTP)
UDP: Detects UDP traffic including DNS queries
ICMP: Analyzes ICMP packets (ping, traceroute, errors)
ARP: Monitors ARP traffic for network mapping

Threat Detection
Port Scanning Detection:

Triggers when a single IP accesses 5+ different ports within 10 seconds
Helps identify reconnaissance activities

High Packet Rate Detection:

Flags sources sending more than 50 packets/second
Potential DDoS or flooding attacks

ICMP Flood Detection:

Detects more than 20 ICMP packets in 2 seconds
Identifies ping floods

Suspicious Port Monitoring:

Monitors access to commonly exploited ports (4444, 31337, 6667, etc.)
Flags potential malware communication

Report Generation
Summary Report:

Overall statistics
Protocol distribution
Top talkers
Top destination ports
Security threat summary

Detailed Report:

Everything in summary report
Packet-by-packet analysis (first 50 packets)
Detailed threat event log

CSV Export:

Machine-readable format
Timestamp, IPs, ports, protocols, sizes
Perfect for Excel or further analysis

📊 Sample Output
╔══════════════════════════════════════════════════════════╗
║           NetScope - Network Traffic Analyzer            ║
╚══════════════════════════════════════════════════════════╝

[*] Starting packet capture...
[*] Interface: eth0
[*] Packet limit: 100

[✓] Packet #10: 192.168.1.5 → 8.8.8.8 [UDP/DNS]
[⚠] ALERT: Port scan detected from 10.0.0.50: 7 ports in 10s
[✓] Packet #20: 192.168.1.100 → 192.168.1.1 [TCP]

═══════════════════════════════════════════════════════════
                    CAPTURE SUMMARY
═══════════════════════════════════════════════════════════
Total Packets:           100
Suspicious Activity:     1 incident
Capture Duration:        45.2 seconds
Average Packet Rate:     2.2 packets/sec

Protocol Distribution:
  TCP      68 ( 68.0%)
  UDP      25 ( 25.0%)
  ICMP      7 (  7.0%)

Top 5 Talkers:
  1. 192.168.1.5      → 42 packets
  2. 192.168.1.100    → 35 packets
  3. 8.8.8.8          → 15 packets

[✓] Report saved to: data/reports/netscope_2024-10-24_15-30-45.txt
🎓 Educational Value
This project demonstrates:

Network Fundamentals: Understanding of TCP/IP, packet structure, protocols
Security Concepts: Threat detection, pattern recognition, security monitoring
Python Programming: Object-oriented design, file I/O, data structures
CLI Development: Argument parsing, user interaction, formatted output

🛡️ Security & Ethics
⚠️ Important Notice:

Only use this tool on networks you own or have explicit permission to monitor
Unauthorized packet capture may be illegal in your jurisdiction
This tool is for educational and authorized security testing purposes only
Always respect privacy and follow applicable laws

📁 Project Structure
netscope/
├── src/
│   ├── main.py                 # Main application
│   ├── packet_capture.py       # Packet capture module
│   ├── protocol_analyzer.py    # Protocol analysis
│   ├── threat_detector.py      # Threat detection logic
│   └── report_generator.py     # Report generation
├── data/
│   ├── captures/               # Saved packet captures
│   └── reports/                # Generated reports
├── requirements.txt            # Python dependencies
├── README.md                   # This file
└── .gitignore                  # Git ignore rules
🔧 Troubleshooting
Permission Denied:
bash# Run with administrator privileges
sudo python3 src/main.py  # Linux/Mac
# Run Command Prompt as Administrator (Windows)
No Packets Captured:

Verify interface name: ip link show (Linux) or ipconfig (Windows)
Ensure network activity is occurring
Try a different interface

Module Not Found:
bash# Ensure virtual environment is activated
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt
🚀 Future Enhancements

 GUI interface using Tkinter or Qt
 Machine learning-based anomaly detection
 Integration with threat intelligence feeds
 Packet payload inspection
 Advanced filtering and search
 Real-time dashboard with graphs
 Database storage for long-term analysis
 PCAP file import/export

📄 License
MIT License - feel free to use this project for learning and portfolio purposes.
👤 Author
Mohammad Karim

LinkedIn: https://www.linkedin.com/in/mohammad-m-karim/

🙏 Acknowledgments

Built with Scapy for packet manipulation
Uses Colorama for cross-platform colored output
Inspired by Wireshark, tcpdump, and various network security tools


⭐ If you found this project helpful, please star the repository!