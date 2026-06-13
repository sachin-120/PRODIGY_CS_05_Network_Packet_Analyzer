import os
import tempfile
import unittest
import datetime

from packet_parser import parse_pcap_file, generate_synthetic_pcap, PacketInfo
from statistics import PacketStatistics
from report_generator import ReportGenerator

class TestNetworkPacketAnalyzer(unittest.TestCase):
    
    def setUp(self):
        # Create a temporary directory and path for a test PCAP
        self.test_dir = tempfile.TemporaryDirectory()
        self.test_pcap_path = os.path.join(self.test_dir.name, "test_traffic.pcap")
        
        # Pre-generate synthetic PCAP for testing parser and stats
        self.packet_count = generate_synthetic_pcap(self.test_pcap_path)

    def tearDown(self):
        # Clean up temporary test files
        self.test_dir.cleanup()

    def test_synthetic_pcap_generation(self):
        """Verifies that synthetic PCAP generation creates a valid file on disk."""
        self.assertTrue(os.path.exists(self.test_pcap_path))
        self.assertGreater(self.packet_count, 0)
        self.assertGreater(os.path.getsize(self.test_pcap_path), 0)

    def test_pcap_parsing(self):
        """Verifies that Scapy successfully parses packets from the PCAP file."""
        parsed_packets = parse_pcap_file(self.test_pcap_path)
        
        self.assertEqual(len(parsed_packets), self.packet_count)
        
        # Validate properties of a parsed packet
        first_pkt = parsed_packets[0]
        self.assertEqual(first_pkt.index, 1)
        self.assertIsNotNone(first_pkt.timestamp)
        self.assertIsInstance(first_pkt.timestamp, datetime.datetime)
        self.assertTrue(first_pkt.src_ip)
        self.assertTrue(first_pkt.dst_ip)
        self.assertTrue(first_pkt.protocol)
        self.assertGreater(first_pkt.length, 0)
        self.assertTrue(first_pkt.info_summary)

    def test_packet_statistics_calculations(self):
        """Verifies calculations in the PacketStatistics processor."""
        parsed_packets = parse_pcap_file(self.test_pcap_path)
        stats = PacketStatistics(parsed_packets)
        
        # Check counts
        self.assertEqual(stats.total_packets, self.packet_count)
        self.assertEqual(sum(stats.size_categories.values()), self.packet_count)
        
        # Check metric summary mappings
        metrics = stats.get_summary_metrics()
        self.assertEqual(metrics["total_packets"], self.packet_count)
        self.assertTrue(metrics["total_bytes_str"])
        self.assertTrue(metrics["avg_packet_size"])
        self.assertGreater(metrics["unique_src_ips"], 0)
        self.assertGreater(metrics["unique_dst_ips"], 0)
        
        # Check protocols list
        proto_dist = stats.get_protocol_distribution()
        self.assertGreater(len(proto_dist), 0)
        protocols = [item[0] for item in proto_dist]
        self.assertIn("TCP", protocols)
        self.assertIn("UDP", protocols)
        self.assertIn("ICMP", protocols)

    def test_report_generation_csv(self):
        """Verifies that CSV reports are written and correctly structured."""
        parsed_packets = parse_pcap_file(self.test_pcap_path)
        csv_path = os.path.join(self.test_dir.name, "report.csv")
        
        success = ReportGenerator.generate_csv_report(parsed_packets, csv_path)
        self.assertTrue(success)
        self.assertTrue(os.path.exists(csv_path))
        self.assertGreater(os.path.getsize(csv_path), 0)

    def test_report_generation_markdown(self):
        """Verifies that textual Markdown summaries compile correct metrics."""
        parsed_packets = parse_pcap_file(self.test_pcap_path)
        stats = PacketStatistics(parsed_packets)
        
        summary = ReportGenerator.generate_markdown_summary(stats)
        self.assertTrue(summary)
        self.assertIn("🛡️ EDUCATIONAL NETWORK TRAFFIC SUMMARY REPORT", summary)
        self.assertIn("📊 EXECUTIVE METRICS", summary)
        self.assertIn("🌐 PROTOCOL DISTRIBUTION", summary)
        self.assertIn("Sachin", summary)

    def test_report_generation_pdf(self):
        """Verifies that ReportLab successfully builds the premium PDF report file."""
        parsed_packets = parse_pcap_file(self.test_pcap_path)
        stats = PacketStatistics(parsed_packets)
        pdf_path = os.path.join(self.test_dir.name, "report.pdf")
        
        success = ReportGenerator.generate_pdf_report(stats, parsed_packets, pdf_path)
        self.assertTrue(success)
        self.assertTrue(os.path.exists(pdf_path))
        self.assertGreater(os.path.getsize(pdf_path), 0)

if __name__ == "__main__":
    unittest.main()
