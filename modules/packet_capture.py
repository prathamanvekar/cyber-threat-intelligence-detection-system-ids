"""
Real-time Packet Capture Module using Scapy
Captures network packets and extracts features for classification
"""

import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta
from scapy.all import sniff, IP, TCP, UDP, ICMP, conf
from config import get_config

config = get_config()


class PacketCapture:
    """
    Real-time packet capture and flow tracking
    """

    def __init__(self, callback=None):
        """
        Initialize packet capture

        Args:
            callback: Function to call when a packet is processed
        """
        self.callback = callback
        self.is_capturing = False
        self.capture_thread = None

        # Flow tracking (for rate-based features)
        self.connection_tracker = defaultdict(list)
        self.service_tracker = defaultdict(list)

        # Statistics
        self.packets_captured = 0
        self.start_time = None

        # Time window for rate calculations (seconds)
        self.time_window = config.DETECTION_WINDOW_SECONDS

        # Service port mapping
        self.port_to_service = {
            20: 'ftp_data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp',
            37: 'time', 43: 'whois', 53: 'domain', 70: 'gopher', 79: 'finger',
            80: 'http', 109: 'pop_2', 110: 'pop_3', 111: 'sunrpc', 113: 'auth',
            119: 'nntp', 123: 'ntp_u', 135: 'loc_srv', 137: 'netbios_ns',
            138: 'netbios_dgm', 139: 'netbios_ssn', 143: 'imap4', 161: 'snmp',
            179: 'bgp', 194: 'IRC', 389: 'ldap', 443: 'http_443', 465: 'smtp',
            512: 'exec', 513: 'login', 514: 'shell', 515: 'printer', 520: 'efs',
            530: 'courier', 540: 'uucp', 543: 'klogin', 544: 'kshell',
            587: 'smtp', 993: 'imap4', 995: 'pop_3', 1080: 'other',
            3306: 'sql_net', 5432: 'sql_net', 8080: 'http', 8443: 'http_443'
        }

        # TCP flag mapping
        self.tcp_flags_map = {
            'F': 'FIN', 'S': 'SYN', 'R': 'RST', 'P': 'PSH',
            'A': 'ACK', 'U': 'URG', 'E': 'ECE', 'C': 'CWR'
        }

    def start(self, interface=None):
        """Start packet capture in a separate thread"""
        if self.is_capturing:
            return False, "Capture already running"

        self.is_capturing = True
        self.start_time = datetime.now()
        self.packets_captured = 0

        # Clear trackers
        self.connection_tracker.clear()
        self.service_tracker.clear()

        # Start capture thread
        self.capture_thread = threading.Thread(
            target=self._capture_packets,
            args=(interface,),
            daemon=True
        )
        self.capture_thread.start()

        return True, "Capture started"

    def stop(self):
        """Stop packet capture"""
        self.is_capturing = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
        return True, "Capture stopped"

    def _capture_packets(self, interface):
        """Internal method to capture packets"""
        try:
            # Set interface
            iface = interface or config.NETWORK_INTERFACE

            # Capture filter - TCP, UDP, ICMP
            capture_filter = "tcp or udp or icmp"

            print(f"Starting packet capture on interface: {iface or 'default'}")
            print(f"Filter: {capture_filter}")

            # Start sniffing
            sniff(
                iface=iface,
                filter=capture_filter,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda x: not self.is_capturing
            )

        except Exception as e:
            print(f"Packet capture error: {e}")
            self.is_capturing = False

    def _process_packet(self, packet):
        """Process a captured packet"""
        try:
            if not packet.haslayer(IP):
                return

            self.packets_captured += 1

            # Extract basic info
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst

            # Initialize packet info
            packet_info = {
                'timestamp': datetime.now(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': 'other',
                'src_port': 0,
                'dst_port': 0,
                'src_bytes': len(packet),
                'dst_bytes': 0,
                'flag': 'OTH',
                'service': 'other',
                'duration': 0
            }

            # Process based on protocol
            if packet.haslayer(TCP):
                packet_info = self._process_tcp(packet, packet_info)
            elif packet.haslayer(UDP):
                packet_info = self._process_udp(packet, packet_info)
            elif packet.haslayer(ICMP):
                packet_info = self._process_icmp(packet, packet_info)

            # Extract features
            features = self._extract_features(packet_info)

            # Update trackers
            self._update_trackers(packet_info)

            # Call callback with features
            if self.callback:
                self.callback(features, packet_info)

        except Exception as e:
            print(f"Error processing packet: {e}")

    def _process_tcp(self, packet, packet_info):
        """Process TCP packet"""
        tcp_layer = packet[TCP]

        packet_info['protocol'] = 'tcp'
        packet_info['src_port'] = tcp_layer.sport
        packet_info['dst_port'] = tcp_layer.dport
        packet_info['src_bytes'] = len(packet[TCP].payload) if packet[TCP].payload else 0

        # Map port to service
        packet_info['service'] = self._get_service(tcp_layer.dport, 'tcp')

        # Extract TCP flags
        packet_info['flag'] = self._get_tcp_flag(tcp_layer.flags)

        return packet_info

    def _process_udp(self, packet, packet_info):
        """Process UDP packet"""
        udp_layer = packet[UDP]

        packet_info['protocol'] = 'udp'
        packet_info['src_port'] = udp_layer.sport
        packet_info['dst_port'] = udp_layer.dport
        packet_info['src_bytes'] = len(packet[UDP].payload) if packet[UDP].payload else 0
        packet_info['flag'] = 'SF'  # UDP doesn't have flags, assume successful

        # Map port to service
        packet_info['service'] = self._get_service(udp_layer.dport, 'udp')

        return packet_info

    def _process_icmp(self, packet, packet_info):
        """Process ICMP packet"""
        icmp_layer = packet[ICMP]

        packet_info['protocol'] = 'icmp'
        packet_info['flag'] = 'SF'

        # ICMP type mapping to service
        icmp_type = icmp_layer.type
        if icmp_type == 8:  # Echo request
            packet_info['service'] = 'eco_i'
        elif icmp_type == 0:  # Echo reply
            packet_info['service'] = 'ecr_i'
        elif icmp_type == 13:  # Timestamp request
            packet_info['service'] = 'tim_i'
        elif icmp_type == 17:  # Address mask request
            packet_info['service'] = 'urh_i'
        else:
            packet_info['service'] = 'eco_i'

        return packet_info

    def _get_service(self, port, protocol):
        """Map port number to service name"""
        service = self.port_to_service.get(port)
        if service:
            return service

        # Check for domain_u (UDP DNS)
        if protocol == 'udp' and port == 53:
            return 'domain_u'

        # Private ports
        if port > 1024:
            return 'private'

        return 'other'

    def _get_tcp_flag(self, flags):
        """Convert TCP flags to NSL-KDD format"""
        flags_str = str(flags)

        # NSL-KDD flag mapping
        if 'S' in flags_str and 'A' not in flags_str and 'F' not in flags_str:
            if 'R' in flags_str:
                return 'RSTOS0'
            return 'S0'  # SYN only
        elif 'S' in flags_str and 'A' in flags_str:
            return 'S1'  # SYN-ACK
        elif 'F' in flags_str and 'A' in flags_str:
            return 'SF'  # Finished successfully
        elif 'R' in flags_str and 'A' in flags_str:
            return 'RSTO'  # Reset by originator
        elif 'R' in flags_str:
            return 'RSTR'  # Reset by responder
        elif 'S' in flags_str:
            return 'S2'
        elif 'F' in flags_str:
            return 'S3'
        elif flags_str == 'REJ' or ('R' in flags_str and 'S' not in flags_str):
            return 'REJ'
        elif 'SH' in flags_str:
            return 'SH'

        return 'SF'  # Default to successful

    def _extract_features(self, packet_info):
        """Extract the 15 features required by the model"""

        src_ip = packet_info['src_ip']
        dst_ip = packet_info['dst_ip']
        service = packet_info['service']
        current_time = packet_info['timestamp']

        # Clean old entries from trackers
        self._clean_trackers(current_time)

        # Get connection counts
        conn_key = f"{src_ip}_{dst_ip}"
        connections = self.connection_tracker[conn_key]

        # Count connections in time window
        count = len([c for c in connections if (current_time - c['time']).total_seconds() <= self.time_window])

        # Count same service connections
        srv_connections = self.service_tracker[service]
        srv_count = len([c for c in srv_connections if (current_time - c['time']).total_seconds() <= self.time_window])

        # Calculate rates
        serror_count = len([c for c in connections if c.get('flag', '').startswith('S') and c.get('flag') != 'SF'])
        rerror_count = len([c for c in connections if c.get('flag') == 'REJ'])

        serror_rate = serror_count / max(count, 1)
        srv_serror_rate = serror_count / max(srv_count, 1)
        rerror_rate = rerror_count / max(count, 1)
        srv_rerror_rate = rerror_count / max(srv_count, 1)

        # Same service rate
        same_srv_count = len([c for c in connections if c.get('service') == service])
        same_srv_rate = same_srv_count / max(count, 1)

        # Destination host service count
        dst_srv_connections = [c for c in self.service_tracker[service] if c.get('dst_ip') == dst_ip]
        dst_host_srv_count = min(len(dst_srv_connections), 255)

        # Determine if logged in (heuristic based on service)
        logged_in_services = ['telnet', 'ftp', 'ssh', 'rlogin', 'login', 'shell']
        logged_in = 1 if service in logged_in_services and packet_info['flag'] == 'SF' else 0

        # Build features dictionary
        features = {
            'duration': 0,  # Single packet, duration is 0
            'protocol_type': packet_info['protocol'],
            'service': service,
            'flag': packet_info['flag'],
            'src_bytes': packet_info['src_bytes'],
            'dst_bytes': packet_info['dst_bytes'],
            'logged_in': logged_in,
            'count': count,
            'srv_count': srv_count,
            'serror_rate': serror_rate,
            'srv_serror_rate': srv_serror_rate,
            'rerror_rate': rerror_rate,
            'srv_rerror_rate': srv_rerror_rate,
            'same_srv_rate': same_srv_rate,
            'dst_host_srv_count': dst_host_srv_count
        }

        return features

    def _update_trackers(self, packet_info):
        """Update connection and service trackers"""
        current_time = packet_info['timestamp']

        conn_key = f"{packet_info['src_ip']}_{packet_info['dst_ip']}"

        conn_data = {
            'time': current_time,
            'service': packet_info['service'],
            'flag': packet_info['flag'],
            'src_ip': packet_info['src_ip'],
            'dst_ip': packet_info['dst_ip']
        }

        self.connection_tracker[conn_key].append(conn_data)
        self.service_tracker[packet_info['service']].append(conn_data)

    def _clean_trackers(self, current_time):
        """Remove old entries from trackers"""
        cutoff = current_time - timedelta(seconds=self.time_window * 10)

        # Clean connection tracker
        for key in list(self.connection_tracker.keys()):
            self.connection_tracker[key] = [
                c for c in self.connection_tracker[key]
                if c['time'] > cutoff
            ]
            if not self.connection_tracker[key]:
                del self.connection_tracker[key]

        # Clean service tracker
        for key in list(self.service_tracker.keys()):
            self.service_tracker[key] = [
                c for c in self.service_tracker[key]
                if c['time'] > cutoff
            ]
            if not self.service_tracker[key]:
                del self.service_tracker[key]

    def get_stats(self):
        """Get capture statistics"""
        elapsed = (datetime.now() - self.start_time).total_seconds() if self.start_time else 0
        pps = self.packets_captured / elapsed if elapsed > 0 else 0

        return {
            'is_capturing': self.is_capturing,
            'packets_captured': self.packets_captured,
            'elapsed_seconds': elapsed,
            'packets_per_second': round(pps, 2),
            'active_connections': len(self.connection_tracker),
            'start_time': self.start_time.isoformat() if self.start_time else None
        }
