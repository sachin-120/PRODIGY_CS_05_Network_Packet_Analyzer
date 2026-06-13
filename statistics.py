from collections import Counter

class PacketStatistics:
    """Calculates network and traffic statistics from parsed packet structures."""
    def __init__(self, packet_list):
        self.packet_list = packet_list
        self.total_packets = len(packet_list)
        
        self.protocol_counts = Counter()
        self.src_ip_counts = Counter()
        self.dst_ip_counts = Counter()
        self.packet_sizes = []
        self.total_bytes = 0
        
        self.duration_seconds = 0.0
        self.avg_packet_size = 0.0
        self.bytes_per_second = 0.0
        
        self.size_categories = {
            "Small (<64 B)": 0,
            "Medium (64-512 B)": 0,
            "Large (512-1500 B)": 0,
            "Jumbo (>1500 B)": 0
        }
        
        if self.total_packets > 0:
            self._compute_statistics()

    def _compute_statistics(self):
        timestamps = []
        for pkt in self.packet_list:
            # 1. Update distributions
            self.protocol_counts[pkt.protocol] += 1
            self.src_ip_counts[pkt.src_ip] += 1
            self.dst_ip_counts[pkt.dst_ip] += 1
            self.packet_sizes.append(pkt.length)
            self.total_bytes += pkt.length
            
            # 2. Size categories
            if pkt.length < 64:
                self.size_categories["Small (<64 B)"] += 1
            elif pkt.length <= 512:
                self.size_categories["Medium (64-512 B)"] += 1
            elif pkt.length <= 1500:
                self.size_categories["Large (512-1500 B)"] += 1
            else:
                self.size_categories["Jumbo (>1500 B)"] += 1

            timestamps.append(pkt.timestamp)

        # Average Packet Size
        self.avg_packet_size = self.total_bytes / self.total_packets

        # Duration & Rates
        if len(timestamps) > 1:
            min_time = min(timestamps)
            max_time = max(timestamps)
            duration = (max_time - min_time).total_seconds()
            self.duration_seconds = max(duration, 0.001)  # Avoid division by zero
            self.bytes_per_second = self.total_bytes / self.duration_seconds
        else:
            self.duration_seconds = 0.0
            self.bytes_per_second = 0.0

    def get_protocol_distribution(self):
        """Returns percentage-based protocol distribution list."""
        if self.total_packets == 0:
            return []
        return [(proto, count, (count / self.total_packets) * 100) 
                for proto, count in self.protocol_counts.most_common()]

    def get_top_source_ips(self, limit=5):
        """Returns the top source IPs."""
        return self.src_ip_counts.most_common(limit)

    def get_top_destination_ips(self, limit=5):
        """Returns the top destination IPs."""
        return self.dst_ip_counts.most_common(limit)

    def get_summary_metrics(self):
        """Returns summary card dictionary."""
        # Convert bytes to human-readable format
        kb = self.total_bytes / 1024.0
        if kb > 1024:
            size_str = f"{kb/1024.0:.2f} MB"
        else:
            size_str = f"{kb:.2f} KB"
            
        rate_kbps = (self.bytes_per_second * 8) / 1000.0  # kilobits per second
        if rate_kbps > 1000:
            rate_str = f"{rate_kbps/1000.0:.2f} Mbps"
        else:
            rate_str = f"{rate_kbps:.2f} Kbps"

        return {
            "total_packets": self.total_packets,
            "total_bytes_str": size_str,
            "duration": f"{self.duration_seconds:.2f}s",
            "avg_packet_size": f"{self.avg_packet_size:.1f} B",
            "data_rate": rate_str,
            "unique_src_ips": len(self.src_ip_counts),
            "unique_dst_ips": len(self.dst_ip_counts)
        }
