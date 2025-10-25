#!/usr/bin/env python3
"""
NetScope - Report Generator Module
Generates various types of reports from captured traffic
"""

import os
import csv
from datetime import datetime
from tabulate import tabulate

class ReportGenerator:
    """Generates reports from network traffic analysis"""
    
    def __init__(self):
        self.report_dir = "data/reports"
        self._ensure_report_dir()
    
    def _ensure_report_dir(self):
        """Create reports directory if it doesn't exist"""
        os.makedirs(self.report_dir, exist_ok=True)
    
    def generate_report(self, packets, stats, threats, report_type='summary', output_name=None):
        """
        Generate a report based on captured traffic
        
        Args:
            packets (list): Captured packets
            stats (dict): Traffic statistics
            threats (dict): Detected threats
            report_type (str): Type of report (summary, detailed, csv)
            output_name (str): Custom output filename
            
        Returns:
            str: Path to generated report
        """
        timestamp = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
        
        if output_name:
            filename = f"{output_name}_{timestamp}"
        else:
            filename = f"netscope_{timestamp}"
        
        if report_type == 'csv':
            return self._generate_csv_report(packets, filename)
        elif report_type == 'detailed':
            return self._generate_detailed_report(packets, stats, threats, filename)
        else:
            return self._generate_summary_report(stats, threats, filename)
    
    def _generate_summary_report(self, stats, threats, filename):
        """Generate a summary text report"""
        filepath = os.path.join(self.report_dir, f"{filename}.txt")
        
        with open(filepath, 'w') as f:
            # Header
            f.write("=" * 70 + "\n")
            f.write("NetScope - Network Traffic Analysis Report\n".center(70))
            f.write("=" * 70 + "\n\n")
            
            f.write(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Report Type: Summary\n\n")
            
            # Overall Statistics
            f.write("-" * 70 + "\n")
            f.write("OVERALL STATISTICS\n")
            f.write("-" * 70 + "\n\n")
            
            f.write(f"Total Packets Captured:    {stats['total_packets']}\n")
            f.write(f"Capture Duration:          {stats['duration']:.2f} seconds\n")
            f.write(f"Total Data Volume:         {stats['total_bytes']:,} bytes ({stats['total_bytes']/1024:.2f} KB)\n")
            f.write(f"Average Packet Size:       {stats['avg_packet_size']:.2f} bytes\n")
            f.write(f"Unique IP Addresses:       {stats['unique_ips']}\n")
            
            if stats['duration'] > 0:
                f.write(f"Average Packet Rate:       {stats['total_packets']/stats['duration']:.2f} packets/sec\n")
            
            # Protocol Distribution
            f.write("\n" + "-" * 70 + "\n")
            f.write("PROTOCOL DISTRIBUTION\n")
            f.write("-" * 70 + "\n\n")
            
            protocol_data = []
            total = stats['total_packets']
            for proto, count in sorted(stats['protocols'].items(), key=lambda x: x[1], reverse=True):
                percentage = (count / total * 100) if total > 0 else 0
                protocol_data.append([proto, count, f"{percentage:.1f}%"])
            
            f.write(tabulate(protocol_data, headers=['Protocol', 'Count', 'Percentage'], tablefmt='simple'))
            f.write("\n")
            
            # Top Talkers
            f.write("\n" + "-" * 70 + "\n")
            f.write("TOP 10 TRAFFIC SOURCES\n")
            f.write("-" * 70 + "\n\n")
            
            top_talkers = []
            for i, (ip, count) in enumerate(stats['top_ips'][:10], 1):
                percentage = (count / (stats['total_packets'] * 2) * 100)  # *2 because each packet has src and dst
                top_talkers.append([i, ip, count, f"{percentage:.1f}%"])
            
            f.write(tabulate(top_talkers, headers=['Rank', 'IP Address', 'Packets', 'Percentage'], tablefmt='simple'))
            f.write("\n")
            
            # Top Ports
            if stats['top_ports']:
                f.write("\n" + "-" * 70 + "\n")
                f.write("TOP 10 DESTINATION PORTS\n")
                f.write("-" * 70 + "\n\n")
                
                port_data = []
                for port, count in stats['top_ports']:
                    service = self._get_port_service(port)
                    port_data.append([port, service, count])
                
                f.write(tabulate(port_data, headers=['Port', 'Service', 'Count'], tablefmt='simple'))
                f.write("\n")
            
            # Security Threats
            f.write("\n" + "-" * 70 + "\n")
            f.write("SECURITY ANALYSIS\n")
            f.write("-" * 70 + "\n\n")
            
            f.write(f"Total Threats Detected:    {threats['total_threats']}\n\n")
            
            if threats['total_threats'] > 0:
                f.write("Threat Breakdown:\n")
                for threat_type, count in threats['threat_types'].items():
                    f.write(f"  - {threat_type}: {count} occurrence(s)\n")
                
                f.write("\n" + "-" * 70 + "\n")
                f.write("DETAILED THREAT EVENTS\n")
                f.write("-" * 70 + "\n\n")
                
                for i, threat in enumerate(threats['threats'], 1):
                    f.write(f"{i}. [{threat['type']}] {threat['timestamp']}\n")
                    f.write(f"   {threat['description']}\n\n")
            else:
                f.write("No security threats detected during this capture session.\n")
            
            # Footer
            f.write("\n" + "=" * 70 + "\n")
            f.write("End of Report\n")
            f.write("=" * 70 + "\n")
        
        return filepath
    
    def _generate_detailed_report(self, packets, stats, threats, filename):
        """Generate a detailed report with packet-level information"""
        filepath = os.path.join(self.report_dir, f"{filename}_detailed.txt")
        
        # First write the summary
        summary_content = self._generate_summary_report(stats, threats, filename + "_summary")
        
        with open(filepath, 'w') as f:
            # Include summary
            with open(summary_content, 'r') as summary:
                f.write(summary.read())
            
            # Add detailed packet information
            f.write("\n\n" + "=" * 70 + "\n")
            f.write("DETAILED PACKET ANALYSIS\n")
            f.write("=" * 70 + "\n\n")
            
            f.write(f"Total packets captured: {len(packets)}\n")
            f.write("(Showing first 50 packets for brevity)\n\n")
            
            from protocol_analyzer import ProtocolAnalyzer
            analyzer = ProtocolAnalyzer()
            
            packet_details = []
            for i, pkt in enumerate(packets[:50], 1):
                info = analyzer.analyze_packet(pkt)
                src = info.get('src_ip', 'N/A')
                dst = info.get('dst_ip', 'N/A')
                proto = info.get('protocol', 'N/A')
                size = info.get('size', 0)
                packet_details.append([i, src, dst, proto, size])
            
            f.write(tabulate(packet_details, 
                           headers=['#', 'Source IP', 'Dest IP', 'Protocol', 'Size (bytes)'],
                           tablefmt='simple'))
            f.write("\n")
        
        # Remove the temporary summary file
        os.remove(summary_content)
        
        return filepath
    
    def _generate_csv_report(self, packets, filename):
        """Generate a CSV report for data analysis"""
        filepath = os.path.join(self.report_dir, f"{filename}.csv")
        
        from protocol_analyzer import ProtocolAnalyzer
        analyzer = ProtocolAnalyzer()
        
        with open(filepath, 'w', newline='') as csvfile:
            fieldnames = ['packet_number', 'timestamp', 'src_ip', 'dst_ip', 'protocol', 
                         'src_port', 'dst_port', 'size', 'flags', 'service']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            
            for i, pkt in enumerate(packets, 1):
                info = analyzer.analyze_packet(pkt)
                writer.writerow({
                    'packet_number': i,
                    'timestamp': info.get('timestamp', ''),
                    'src_ip': info.get('src_ip', ''),
                    'dst_ip': info.get('dst_ip', ''),
                    'protocol': info.get('protocol', ''),
                    'src_port': info.get('src_port', ''),
                    'dst_port': info.get('dst_port', ''),
                    'size': info.get('size', ''),
                    'flags': info.get('flags', ''),
                    'service': info.get('service', '')
                })
        
        return filepath
    
    def _get_port_service(self, port):
        """Map port numbers to common services"""
        services = {
            20: 'FTP-Data', 21: 'FTP', 22: 'SSH', 23: 'Telnet',
            25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
            143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 3306: 'MySQL',
            3389: 'RDP', 5432: 'PostgreSQL', 8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt'
        }
        return services.get(port, 'Unknown')