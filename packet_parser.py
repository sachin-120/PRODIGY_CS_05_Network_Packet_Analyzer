import os
import datetime
from scapy.all import rdpcap, wrpcap, Ether, IP, IPv6, TCP, UDP, ICMP, DNS, Raw

class PacketInfo:
    """Represents a single parsed packet with structured educational fields."""
    def __init__(self, index, timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, info_summary):
        self.index = index
        self.timestamp = timestamp          # datetime object
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol            # TCP, UDP, ICMP, DNS, HTTP, HTTPS, or Other
        self.src_port = src_port            # int or None
        self.dst_port = dst_port            # int or None
        self.length = length                # int (bytes)
        self.info_summary = info_summary    # Educational description of packet contents

    def to_dict(self):
        return {
            "index": self.index,
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "src_port": str(self.src_port) if self.src_port else "N/A",
            "dst_port": str(self.dst_port) if self.dst_port else "N/A",
            "length": self.length,
            "info_summary": self.info_summary
        }

def parse_pcap_file(filepath):
    """Loads a PCAP file and parses its packets into structured PacketInfo objects."""
    parsed_packets = []
    try:
        packets = rdpcap(filepath)
    except Exception as e:
        raise ValueError(f"Failed to read PCAP file: {e}")

    for idx, pkt in enumerate(packets):
        # 1. Base details
        timestamp = datetime.datetime.fromtimestamp(float(pkt.time))
        length = len(pkt)
        
        src_ip = "Unknown"
        dst_ip = "Unknown"
        protocol = "Other"
        src_port = None
        dst_port = None
        info_summary = "L2 Link Layer Packet"

        # 2. Extract L3 IP Details
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            info_summary = f"IPv4 Datagram (TTL={pkt[IP].ttl})"
        elif pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src
            dst_ip = pkt[IPv6].dst
            info_summary = "IPv6 Datagram"

        # 3. Extract L4 / L7 Protocol Details & Ports
        if pkt.haslayer(TCP):
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            flags = pkt[TCP].underlayer.sprintf("%TCP.flags%")
            
            # Protocol Detection based on standard Ports & payloads
            if src_port == 80 or dst_port == 80:
                protocol = "HTTP"
                info_summary = "HTTP Web Traffic"
                # Check for HTTP request types
                if pkt.haslayer(Raw):
                    try:
                        payload = pkt[Raw].load.decode('utf-8', errors='ignore')
                        if "GET" in payload:
                            info_summary = "HTTP GET Request"
                        elif "POST" in payload:
                            info_summary = "HTTP POST Request"
                        elif "HTTP/1.1" in payload or "HTTP/1.0" in payload:
                            first_line = payload.split('\r\n')[0]
                            info_summary = f"HTTP Response: {first_line[:40]}"
                    except:
                        pass
            elif src_port == 443 or dst_port == 443:
                protocol = "HTTPS"
                info_summary = "HTTPS Secure Web Traffic (TLS/SSL Encrypted)"
            elif src_port == 53 or dst_port == 53:
                protocol = "DNS"
                info_summary = "DNS Query/Response over TCP"
            else:
                protocol = "TCP"
                flag_meanings = []
                if 'S' in flags: flag_meanings.append("SYN (Synchronize)")
                if 'A' in flags: flag_meanings.append("ACK (Acknowledge)")
                if 'F' in flags: flag_meanings.append("FIN (Finish)")
                if 'R' in flags: flag_meanings.append("RST (Reset)")
                if 'P' in flags: flag_meanings.append("PSH (Push)")
                
                flags_desc = " / ".join(flag_meanings) if flag_meanings else flags
                info_summary = f"TCP Segment [Flags: {flags_desc}] Seq={pkt[TCP].seq} Ack={pkt[TCP].ack}"

        elif pkt.haslayer(UDP):
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
            
            if src_port == 53 or dst_port == 53:
                protocol = "DNS"
                dns_info = "DNS Query/Response"
                if pkt.haslayer(DNS):
                    qd = pkt[DNS].qd
                    an = pkt[DNS].an
                    if qd:
                        qname = qd.qname.decode('utf-8', errors='ignore') if isinstance(qd.qname, bytes) else str(qd.qname)
                        dns_info = f"DNS Query: Lookup '{qname}'"
                    if pkt[DNS].qr == 1:
                        dns_info = f"DNS Response: {pkt[DNS].ancount} Answers"
                info_summary = dns_info
            elif src_port in (67, 68) or dst_port in (67, 68):
                protocol = "UDP"
                info_summary = "DHCP / BOOTP Address Allocation"
            else:
                protocol = "UDP"
                info_summary = f"UDP Datagram (Length: {pkt[UDP].len} bytes)"

        elif pkt.haslayer(ICMP):
            protocol = "ICMP"
            icmp_type = pkt[ICMP].type
            icmp_code = pkt[ICMP].code
            if icmp_type == 8:
                info_summary = "ICMP Echo Request (Ping Request)"
            elif icmp_type == 0:
                info_summary = "ICMP Echo Reply (Ping Reply)"
            elif icmp_type == 3:
                info_summary = f"ICMP Destination Unreachable [Code {icmp_code}]"
            else:
                info_summary = f"ICMP Control Message (Type={icmp_type}, Code={icmp_code})"

        # Create structured packet info
        p_info = PacketInfo(
            index=idx + 1,
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            length=length,
            info_summary=info_summary
        )
        parsed_packets.append(p_info)

    return parsed_packets

def generate_synthetic_pcap(filepath):
    """Generates an educational, standard-compliant synthetic PCAP file with various protocol flows."""
    packets = []
    
    # 1. Host Parameters
    client_ip = "192.168.1.50"
    server_ip = "104.244.42.1"       # Web Server
    dns_server = "8.8.8.8"          # DNS Server
    router_ip = "192.168.1.1"       # Gateway Router
    
    base_time = datetime.datetime.now().timestamp()
    
    def set_time(pkt, offset_sec):
        pkt.time = base_time + offset_sec
        return pkt

    # Flow A: DNS Lookup over UDP
    # Packet 1: DNS Query for "github.com"
    query_pkt = Ether()/IP(src=client_ip, dst=dns_server)/UDP(sport=53491, dport=53)/DNS(rd=1, qd=DNS.qd(qname="github.com"))
    packets.append(set_time(query_pkt, 0.0))
    
    # Packet 2: DNS Answer
    ans_pkt = Ether()/IP(src=dns_server, dst=client_ip)/UDP(sport=53, dport=53491)/DNS(qr=1, rd=1, ra=1, qd=DNS.qd(qname="github.com"), an=DNS.an(rdata=server_ip))
    packets.append(set_time(ans_pkt, 0.02))

    # Flow B: TCP Three-Way Handshake (Client to Web Server)
    # Packet 3: SYN
    syn_pkt = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=49152, dport=80, flags="S", seq=1000)
    packets.append(set_time(syn_pkt, 0.05))
    
    # Packet 4: SYN-ACK
    syn_ack_pkt = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=80, dport=49152, flags="SA", seq=5000, ack=1001)
    packets.append(set_time(syn_ack_pkt, 0.08))
    
    # Packet 5: ACK
    ack_pkt = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=49152, dport=80, flags="A", seq=1001, ack=5001)
    packets.append(set_time(ack_pkt, 0.10))

    # Flow C: HTTP Session
    # Packet 6: HTTP GET Request
    http_req = (Ether()/IP(src=client_ip, dst=server_ip)/
                TCP(sport=49152, dport=80, flags="PA", seq=1001, ack=5001)/
                Raw(load="GET / HTTP/1.1\r\nHost: github.com\r\nUser-Agent: Education-Packet-Analyzer/1.0\r\n\r\n"))
    packets.append(set_time(http_req, 0.12))
    
    # Packet 7: HTTP OK Response
    http_resp = (Ether()/IP(src=server_ip, dst=client_ip)/
                 TCP(sport=80, dport=49152, flags="PA", seq=5001, ack=1100)/
                 Raw(load="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: GitHub\r\n\r\n<html><body><h1>Educational Packet Analysis!</h1></body></html>"))
    packets.append(set_time(http_resp, 0.16))

    # Packet 8: Client ACK
    client_ack = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=49152, dport=80, flags="A", seq=1100, ack=5120)
    packets.append(set_time(client_ack, 0.18))

    # Flow D: HTTPS (TLS) Mock
    # Packet 9: Client Hello to HTTPS port
    https_syn = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=49153, dport=443, flags="S", seq=9000)
    packets.append(set_time(https_syn, 0.25))
    
    https_syn_ack = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=443, dport=49153, flags="SA", seq=20000, ack=9001)
    packets.append(set_time(https_syn_ack, 0.28))
    
    https_ack = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=49153, dport=443, flags="A", seq=9001, ack=20001)
    packets.append(set_time(https_ack, 0.30))

    https_client_hello = (Ether()/IP(src=client_ip, dst=server_ip)/
                          TCP(sport=49153, dport=443, flags="PA", seq=9001, ack=20001)/
                          Raw(load=b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x00" * 40)) # Simulated TLS Client Hello
    packets.append(set_time(https_client_hello, 0.32))

    # Flow E: ICMP Ping Session (Ping Local Gateway Router)
    # Packet 10: Echo Request
    ping_req = Ether()/IP(src=client_ip, dst=router_ip)/ICMP(type=8, code=0)/Raw(load="abcdefghijklmnopqrstuvwabcdefghi")
    packets.append(set_time(ping_req, 0.40))
    
    # Packet 11: Echo Reply
    ping_rep = Ether()/IP(src=router_ip, dst=client_ip)/ICMP(type=0, code=0)/Raw(load="abcdefghijklmnopqrstuvwabcdefghi")
    packets.append(set_time(ping_rep, 0.41))

    # Flow F: UDP Generic Traffic (Streaming simulation)
    # Packet 12: Media Packet
    udp_packet = Ether()/IP(src="192.168.1.60", dst="192.168.1.255")/UDP(sport=50005, dport=50005)/Raw(load="StreamingData"*10)
    packets.append(set_time(udp_packet, 0.50))

    # Ensure parent directory exists
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    
    # Save standard PCAP file
    wrpcap(filepath, packets)
    return len(packets)
