#!/usr/bin/env python3
"""
NetScope - Packet Capture Module
Handles capturing network packets using Scapy
"""

from scapy.all import sniff, get_if_list
import time

class PacketCapture:
    """Handles packet capture operations"""
    
    def __init__(self):
        self.packets = []
        self.start_time = None
        self.end_time = None
    
    def get_available_interfaces(self):
        """Get list of available network interfaces"""
        try:
            interfaces = get_if_list()
            return interfaces
        except Exception as e:
            print(f"Error getting interfaces: {e}")
            return []
    
    def start_capture(self, packet_count=100, duration=None, interface=None, callback=None, packet_filter=None):
        """
        Start capturing packets
        
        Args:
            packet_count (int): Number of packets to capture (default: 100)
            duration (int): Duration in seconds to capture (overrides packet_count)
            interface (str): Network interface to capture from
            callback (function): Function to call for each packet
            packet_filter (str): BPF filter string
            
        Returns:
            list: Captured packets
        """
        self.packets = []
        self.start_time = time.time()
        
        try:
            # Prepare sniff parameters
            sniff_params = {
                'prn': callback if callback else self._packet_handler,
                'store': True
            }
            
            # Add interface if specified
            if interface:
                sniff_params['iface'] = interface
            
            # Add filter if specified
            if packet_filter:
                sniff_params['filter'] = packet_filter
            
            # Capture based on duration or count
            if duration:
                sniff_params['timeout'] = duration
                print(f"[*] Capturing for {duration} seconds...")
            else:
                sniff_params['count'] = packet_count
                print(f"[*] Capturing {packet_count} packets...")
            
            # Start sniffing
            captured = sniff(**sniff_params)
            self.packets = captured
            
            self.end_time = time.time()
            return self.packets
            
        except PermissionError:
            raise PermissionError("Packet capture requires administrator/root privileges")
        except Exception as e:
            raise Exception(f"Capture error: {str(e)}")
    
    def _packet_handler(self, packet):
        """Default packet handler"""
        self.packets.append(packet)
    
    def get_capture_duration(self):
        """Get the duration of the capture"""
        if self.start_time and self.end_time:
            return self.end_time - self.start_time
        return 0
    
    def save_capture(self, filename):
        """
        Save captured packets to a file
        
        Args:
            filename (str): Output filename (without extension)
        """
        from scapy.all import wrpcap
        
        try:
            output_file = f"data/captures/{filename}.pcap"
            wrpcap(output_file, self.packets)
            return output_file
        except Exception as e:
            raise Exception(f"Error saving capture: {str(e)}")
    
    def load_capture(self, filename):
        """
        Load packets from a pcap file
        
        Args:
            filename (str): Input filename
            
        Returns:
            list: Loaded packets
        """
        from scapy.all import rdpcap
        
        try:
            self.packets = rdpcap(filename)
            return self.packets
        except Exception as e:
            raise Exception(f"Error loading capture: {str(e)}")