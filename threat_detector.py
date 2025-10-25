#!/usr/bin/env python3
"""
NetScope - Threat Detector Module
Detects suspicious patterns and potential security threats
"""

from collections import defaultdict, deque
from datetime import datetime, timedelta
import time

class ThreatDetector:
    """Detects security threats in network traffic"""
    
    def __init__(self):
        # Track port scans: IP -> set of ports accessed
        self.port_access = defaultdict(set)
        self.port_access_time = defaultdict(list)
        
        # Track packet rates: IP -> deque of timestamps
        self.packet_rates = defaultdict(lambda: deque(maxlen=100))
        
        # Track threats detected
        self.threats = []
        self.threat_counts = defaultdict(int)
        
        # Configuration
        self.PORT_SCAN_THRESHOLD = 5  # ports accessed in time window
        self.PORT_SCAN_WINDOW = 10    # seconds
        self.HIGH_RATE_THRESHOLD = 50 # packets per second
        
        # Suspicious ports (commonly used by malware)
        self.suspicious_ports = {
            4444, 4445,      # Metasploit
            31337,           # Back Orifice
            12345, 12346,    # NetBus
            6667, 6668, 6669,# IRC botnets
            1337,            # Various trojans
            5555,            # ADB
        }
        
        # Known malicious patterns
        self.malicious_patterns = [
            'cmd.exe', 'powershell', '/bin/sh', '/bin/bash',
            'SELECT * FROM', 'UNION SELECT', 'DROP TABLE',
            '../', '..\\', 'etc/passwd'
        ]
    
    def check_packet(self, packet_info):
        """
        Check a packet for suspicious patterns
        
        Args:
            packet_info (dict): Packet information from analyzer
            
        Returns:
            list: List of detected threats
        """
        threats = []
        src_ip = packet_info.get('src_ip')
        dst_port = packet_info.get('dst_port')
        timestamp = time.time()
        
        if not src_ip:
            return threats
        
        # Check for port scanning
        if dst_port:
            port_scan_threat = self._check_port_scan(src_ip, dst_port, timestamp)
            if port_scan_threat:
                threats.append(port_scan_threat)
        
        # Check for suspicious ports
        if packet_info.get('suspicious_port'):
            threat = f"Suspicious port access: {src_ip} accessing port {dst_port}"
            threats.append(threat)
            self._log_threat('Suspicious Port', threat)
        
        # Check for high packet rate (potential DDoS)
        rate_threat = self._check_packet_rate(src_ip, timestamp)
        if rate_threat:
            threats.append(rate_threat)
        
        # Check for ICMP flood
        if packet_info.get('protocol') == 'ICMP':
            icmp_threat = self._check_icmp_flood(src_ip, timestamp)
            if icmp_threat:
                threats.append(icmp_threat)
        
        return threats
    
    def _check_port_scan(self, src_ip, dst_port, timestamp):
        """
        Detect port scanning behavior
        
        Port scan detected if: single IP accesses multiple ports within time window
        """
        # Add port to tracking
        self.port_access[src_ip].add(dst_port)
        self.port_access_time[src_ip].append((dst_port, timestamp))
        
        # Clean old entries
        current_time = timestamp
        self.port_access_time[src_ip] = [
            (port, ts) for port, ts in self.port_access_time[src_ip]
            if current_time - ts <= self.PORT_SCAN_WINDOW
        ]
        
        # Check if threshold exceeded
        recent_ports = set(port for port, ts in self.port_access_time[src_ip])
        
        if len(recent_ports) >= self.PORT_SCAN_THRESHOLD:
            threat = f"Port scan detected from {src_ip}: {len(recent_ports)} ports in {self.PORT_SCAN_WINDOW}s"
            self._log_threat('Port Scan', threat)
            # Reset to avoid duplicate alerts
            self.port_access_time[src_ip] = []
            return threat
        
        return None
    
    def _check_packet_rate(self, src_ip, timestamp):
        """
        Detect abnormally high packet rates (potential DDoS)
        """
        self.packet_rates[src_ip].append(timestamp)
        
        # Calculate rate over last second
        one_second_ago = timestamp - 1.0
        recent_packets = sum(1 for ts in self.packet_rates[src_ip] if ts >= one_second_ago)
        
        if recent_packets > self.HIGH_RATE_THRESHOLD:
            threat = f"High packet rate from {src_ip}: {recent_packets} packets/second"
            self._log_threat('High Packet Rate', threat)
            # Reset to avoid spam
            self.packet_rates[src_ip].clear()
            return threat
        
        return None
    
    def _check_icmp_flood(self, src_ip, timestamp):
        """
        Detect ICMP flood attacks
        """
        # Track ICMP packets
        if not hasattr(self, 'icmp_tracker'):
            self.icmp_tracker = defaultdict(lambda: deque(maxlen=50))
        
        self.icmp_tracker[src_ip].append(timestamp)
        
        # Check for flood (20+ ICMP packets in 2 seconds)
        two_seconds_ago = timestamp - 2.0
        recent_icmp = sum(1 for ts in self.icmp_tracker[src_ip] if ts >= two_seconds_ago)
        
        if recent_icmp > 20:
            threat = f"Possible ICMP flood from {src_ip}: {recent_icmp} ICMP packets in 2 seconds"
            self._log_threat('ICMP Flood', threat)
            self.icmp_tracker[src_ip].clear()
            return threat
        
        return None
    
    def _log_threat(self, threat_type, description):
        """Log a detected threat"""
        threat_entry = {
            'type': threat_type,
            'description': description,
            'timestamp': datetime.now().isoformat(),
            'time': time.time()
        }
        self.threats.append(threat_entry)
        self.threat_counts[threat_type] += 1
    
    def get_threat_summary(self):
        """
        Get summary of all detected threats
        
        Returns:
            dict: Threat summary statistics
        """
        return {
            'total_threats': len(self.threats),
            'threat_types': dict(self.threat_counts),
            'threats': self.threats
        }
    
    def get_threats_by_type(self, threat_type):
        """Get all threats of a specific type"""
        return [t for t in self.threats if t['type'] == threat_type]
    
    def reset(self):
        """Reset all threat tracking"""
        self.port_access.clear()
        self.port_access_time.clear()
        self.packet_rates.clear()
        self.threats = []
        self.threat_counts.clear()
        if hasattr(self, 'icmp_tracker'):
            self.icmp_tracker.clear()