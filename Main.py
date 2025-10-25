#!/usr/bin/env python3
"""
NetScope - Network Traffic Analyzer
Main application entry point
"""

import argparse
import sys
from datetime import datetime
from colorama import init, Fore, Style
from packet_capture import PacketCapture
from protocol_analyzer import ProtocolAnalyzer
from threat_detector import ThreatDetector
from report_generator import ReportGenerator

# Initialize colorama for Windows color support
init()

class NetScope:
    """Main application class for NetScope"""
    
    def __init__(self):
        self.capture = PacketCapture()
        self.analyzer = ProtocolAnalyzer()
        self.detector = ThreatDetector()
        self.reporter = ReportGenerator()
        self.packet_count = 0
        
    def print_banner(self):
        """Display application banner"""
        banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════╗
║           NetScope - Network Traffic Analyzer            ║
║                   By: Mobee                              ║
╚══════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(banner)
    
    def print_config(self, args):
        """Display capture configuration"""
        print(f"\n{Fore.YELLOW}[*] Starting packet capture...{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}[*] Interface: {args.interface if args.interface else 'Default'}{Style.RESET_ALL}")
        if args.count:
            print(f"{Fore.YELLOW}[*] Packet limit: {args.count}{Style.RESET_ALL}")
        if args.duration:
            print(f"{Fore.YELLOW}[*] Duration: {args.duration} seconds{Style.RESET_ALL}")
        print()
    
    def packet_callback(self, packet):
        """Callback function for each captured packet"""
        self.packet_count += 1
        
        # Analyze the packet
        packet_info = self.analyzer.analyze_packet(packet)
        
        if packet_info:
            # Check for threats
            threats = self.detector.check_packet(packet_info)
            
            # Display packet info with color coding
            if threats:
                color = Fore.RED
                prefix = "[!]"
                for threat in threats:
                    print(f"{Fore.RED}[⚠] ALERT: {threat}{Style.RESET_ALL}")
            elif packet_info.get('suspicious_port'):
                color = Fore.YELLOW
                prefix = "[⚠]"
            else:
                color = Fore.GREEN
                prefix = "[✓]"
            
            # Print packet summary (only every 10th packet to avoid spam)
            if self.packet_count % 10 == 0:
                src = packet_info.get('src_ip', 'Unknown')
                dst = packet_info.get('dst_ip', 'Unknown')
                proto = packet_info.get('protocol', 'Unknown')
                print(f"{color}{prefix} Packet #{self.packet_count}: {src} → {dst} [{proto}]{Style.RESET_ALL}")
    
    def print_summary(self):
        """Print capture summary statistics"""
        print(f"\n{Fore.CYAN}{'═' * 63}")
        print(f"{'CAPTURE SUMMARY':^63}")
        print(f"{'═' * 63}{Style.RESET_ALL}\n")
        
        # Get statistics
        stats = self.analyzer.get_statistics()
        threats = self.detector.get_threat_summary()
        
        # Basic stats
        print(f"Total Packets:           {stats['total_packets']}")
        print(f"Suspicious Activity:     {threats['total_threats']} incidents")
        print(f"Capture Duration:        {stats['duration']:.1f} seconds")
        if stats['duration'] > 0:
            print(f"Average Packet Rate:     {stats['total_packets']/stats['duration']:.1f} packets/sec")
        
        # Protocol distribution
        print(f"\n{Fore.YELLOW}Protocol Distribution:{Style.RESET_ALL}")
        protocols = stats.get('protocols', {})
        total = stats['total_packets']
        for proto, count in sorted(protocols.items(), key=lambda x: x[1], reverse=True):
            percentage = (count / total * 100) if total > 0 else 0
            print(f"  {proto:8s} {count:4d} ({percentage:5.1f}%)")
        
        # Top talkers
        print(f"\n{Fore.YELLOW}Top 5 Talkers:{Style.RESET_ALL}")
        top_ips = stats.get('top_ips', [])[:5]
        for i, (ip, count) in enumerate(top_ips, 1):
            print(f"  {i}. {ip:15s} → {count} packets")
        
        # Threat summary
        if threats['total_threats'] > 0:
            print(f"\n{Fore.RED}Detected Threats:{Style.RESET_ALL}")
            for threat_type, count in threats['threat_types'].items():
                print(f"  {threat_type}: {count} occurrences")
    
    def run(self, args):
        """Main execution method"""
        try:
            self.print_banner()
            self.print_config(args)
            
            # Start capture
            start_time = datetime.now()
            packets = self.capture.start_capture(
                packet_count=args.count,
                duration=args.duration,
                interface=args.interface,
                callback=self.packet_callback
            )
            
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            self.analyzer.set_duration(duration)
            
            # Print summary
            self.print_summary()
            
            # Generate report if requested
            if args.report or args.output:
                report_type = args.report if args.report else 'summary'
                output_name = args.output if args.output else None
                
                report_path = self.reporter.generate_report(
                    packets=packets,
                    stats=self.analyzer.get_statistics(),
                    threats=self.detector.get_threat_summary(),
                    report_type=report_type,
                    output_name=output_name
                )
                
                print(f"\n{Fore.GREEN}[✓] Report saved to: {report_path}{Style.RESET_ALL}")
            
            print(f"\n{Fore.CYAN}[✓] Capture complete!{Style.RESET_ALL}\n")
            
        except KeyboardInterrupt:
            print(f"\n\n{Fore.YELLOW}[*] Capture interrupted by user{Style.RESET_ALL}")
            self.print_summary()
        except PermissionError:
            print(f"\n{Fore.RED}[!] Error: Permission denied. Please run with administrator privileges.{Style.RESET_ALL}")
            sys.exit(1)
        except Exception as e:
            print(f"\n{Fore.RED}[!] Error: {str(e)}{Style.RESET_ALL}")
            sys.exit(1)

def main():
    """Parse arguments and run NetScope"""
    parser = argparse.ArgumentParser(
        description='NetScope - Network Traffic Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python Main.py                          # Capture 100 packets on default interface
  python Main.py --count 500              # Capture 500 packets
  python Main.py --duration 60            # Capture for 60 seconds
  python Main.py --interface eth0         # Capture on specific interface
  python Main.py --output my_capture      # Save capture with custom name
  python Main.py --report detailed        # Generate detailed report
        """
    )
    
    parser.add_argument(
        '-c', '--count',
        type=int,
        default=100,
        help='Number of packets to capture (default: 100)'
    )
    
    parser.add_argument(
        '-d', '--duration',
        type=int,
        help='Capture duration in seconds (overrides count)'
    )
    
    parser.add_argument(
        '-i', '--interface',
        type=str,
        help='Network interface to capture from (e.g., eth0, wlan0)'
    )
    
    parser.add_argument(
        '-o', '--output',
        type=str,
        help='Output filename for capture (without extension)'
    )
    
    parser.add_argument(
        '-r', '--report',
        type=str,
        choices=['summary', 'detailed', 'csv'],
        help='Generate report (summary, detailed, or csv)'
    )
    
    parser.add_argument(
        '--filter',
        type=str,
        help='BPF filter expression (e.g., "tcp port 80")'
    )
    
    args = parser.parse_args()
    
    # Run NetScope
    app = NetScope()
    app.run(args)

if __name__ == "__main__":
    main()