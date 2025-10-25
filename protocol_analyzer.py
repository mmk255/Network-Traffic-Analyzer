#!/usr/bin/env python3
"""
NetScope - Protocol Analyzer Module
Analyzes packet protocols and extracts information
"""

from scapy.all import IP, TCP, UDP, ICMP, DNS, ARP, Raw
from collections import defaultdict, Counter

class ProtocolAnalyzer:
    """Analyzes network protocols and traffic patterns"""
    
    def __init__(self):
        self.total_packets = 0
        self.protocols = Counter()
        self.ip_traffic = defaultdict(int)
        self.port_usage = defaultdict(int)
        self.packet_sizes = []
        self.duration = 0
        
        # Common suspicious ports
        self.suspicious_ports = {
            4444, 4445,  # Metasploit default
            31337,       # Back Orifice
            12345, 12346,# NetBus
            6667, 6668, 6669,  # IRC (often used by botnets)
            1337,        # Various trojans
            5555,        # Android Debug Bridge (if unexpected)
            3389,        # RDP (if from external)
        }
    
    def analyze_packet(self, packet):
        """
        Analyze a single packet and extract information
        
        Args:
            packet: Scapy packet object
            
        Returns:
            dict: Packet information
        """
        self.total_packets += 1
        
        packet_info = {
            'packet_number': self.total_packets,
            'timestamp': float(packet.time) if hasattr(packet, 'time') else 0,
            'size': len(packet),
            'protocol': 'Unknown',
            'src_ip': None,
            'dst_ip': None,
            'src_port': None,
            'dst_port': None,
            'flags': None,
            'suspicious_port': False
        }
        
        # Track packet size
        self.packet_sizes.append(len(packet))
        
        # IP Layer
        if packet.haslayer(IP):
            packet_info['src_ip'] = packet[IP].src
            packet_info['dst_ip'] = packet[IP].dst
            
            # Track IP traffic
            self.ip_traffic[packet[IP].src] += 1
            self.ip_traffic[packet[IP].dst] += 1
            
            # TCP Layer
            if packet.haslayer(TCP):
                packet_info['protocol'] = 'TCP'
                packet_info['src_port'] = packet[TCP].sport
                packet_info['dst_port'] = packet[TCP].dport
                packet_info['flags'] = str(packet[TCP].flags)
                
                self.protocols['TCP'] += 1
                self.port_usage[packet[TCP].dport] += 1
                
                # Check for suspicious ports
                if packet[TCP].dport in self.suspicious_ports or packet[TCP].sport in self.suspicious_ports:
                    packet_info['suspicious_port'] = True
                
                # Identify common services
                if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                    packet_info['service'] = 'HTTP'
                elif packet[TCP].dport == 443 or packet[TCP].sport == 443:
                    packet_info['service'] = 'HTTPS'
                elif packet[TCP].dport == 22 or packet[TCP].sport == 22:
                    packet_info['service'] = 'SSH'
                elif packet[TCP].dport == 21 or packet[TCP].sport == 21:
                    packet_info['service'] = 'FTP'
                elif packet[TCP].dport == 25 or packet[TCP].sport == 25:
                    packet_info['service'] = 'SMTP'
            
            # UDP Layer
            elif packet.haslayer(UDP):
                packet_info['protocol'] = 'UDP'
                packet_info['src_port'] = packet[UDP].sport
                packet_info['dst_port'] = packet[UDP].dport
                
                self.protocols['UDP'] += 1
                self.port_usage[packet[UDP].dport] += 1
                
                # Check for suspicious ports
                if packet[UDP].dport in self.suspicious_ports or packet[UDP].sport in self.suspicious_ports:
                    packet_info['suspicious_port'] = True
                
                # DNS
                if packet.haslayer(DNS):
                    packet_info['service'] = 'DNS'
                    if packet[DNS].qr == 0:  # Query
                        packet_info['dns_query'] = packet[DNS].qd.qname.decode() if packet[DNS].qd else None
                elif packet[UDP].dport == 53 or packet[UDP].sport == 53:
                    packet_info['service'] = 'DNS'
            
            # ICMP Layer
            elif packet.haslayer(ICMP):
                packet_info['protocol'] = 'ICMP'
                packet_info['icmp_type'] = packet[ICMP].type
                packet_info['icmp_code'] = packet[ICMP].code
                
                self.protocols['ICMP'] += 1
                
                # ICMP type descriptions
                icmp_types = {
                    0: 'Echo Reply',
                    3: 'Destination Unreachable',
                    8: 'Echo Request',
                    11: 'Time Exceeded'
                }
                packet_info['service'] = icmp_types.get(packet[ICMP].type, f'ICMP Type {packet[ICMP].type}')
        
        # ARP Layer
        elif packet.haslayer(ARP):
            packet_info['protocol'] = 'ARP'
            packet_info['src_ip'] = packet[ARP].psrc
            packet_info['dst_ip'] = packet[ARP].pdst
            packet_info['service'] = 'ARP'
            
            self.protocols['ARP'] += 1
        
        # Check for payload
        if packet.haslayer(Raw):
            packet_info['has_payload'] = True
            packet_info['payload_size'] = len(packet[Raw].load)
        
        return packet_info
    
    def get_statistics(self):
        """
        Get comprehensive statistics about captured traffic
        
        Returns:
            dict: Traffic statistics
        """
        # Calculate top IPs
        top_ips = sorted(self.ip_traffic.items(), key=lambda x: x[1], reverse=True)
        
        # Calculate top ports
        top_ports = sorted(self.port_usage.items(), key=lambda x: x[1], reverse=True)[:10]
        
        # Calculate average packet size
        avg_packet_size = sum(self.packet_sizes) / len(self.packet_sizes) if self.packet_sizes else 0
        
        stats = {
            'total_packets': self.total_packets,
            'duration': self.duration,
            'protocols': dict(self.protocols),
            'top_ips': top_ips,
            'top_ports': top_ports,
            'unique_ips': len(self.ip_traffic),
            'avg_packet_size': avg_packet_size,
            'total_bytes': sum(self.packet_sizes)
        }
        
        return stats
    
    def set_duration(self, duration):
        """Set the capture duration"""
        self.duration = duration
    
    def reset_statistics(self):
        """Reset all statistics"""
        self.total_packets = 0
        self.protocols.clear()
        self.ip_traffic.clear()
        self.port_usage.clear()
        self.packet_sizes = []
        self.duration = 0