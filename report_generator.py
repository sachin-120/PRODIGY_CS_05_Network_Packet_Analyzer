import csv
import datetime
import os

# ReportLab Imports
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

class ReportGenerator:
    """Handles professional reporting systems for Network Packet Analysis."""
    
    @staticmethod
    def generate_csv_report(parsed_packets, filepath):
        """Exports parsed packets to a standard CSV file."""
        try:
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
        except:
            pass
            
        with open(filepath, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([
                "Index", "Timestamp", "Source IP", "Destination IP", 
                "Protocol", "Source Port", "Destination Port", 
                "Length (Bytes)", "Educational Summary"
            ])
            for pkt in parsed_packets:
                writer.writerow([
                    pkt.index,
                    pkt.timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                    pkt.src_ip,
                    pkt.dst_ip,
                    pkt.protocol,
                    pkt.src_port if pkt.src_port else "N/A",
                    pkt.dst_port if pkt.dst_port else "N/A",
                    pkt.length,
                    pkt.info_summary
                ])
        return True

    @staticmethod
    def generate_markdown_summary(stats):
        """Generates a detailed, copyable Markdown/Textual Traffic Summary."""
        m = stats.get_summary_metrics()
        
        summary = []
        summary.append("======================================================================")
        summary.append("             🛡️ EDUCATIONAL NETWORK TRAFFIC SUMMARY REPORT")
        summary.append("======================================================================")
        summary.append(f"Generated On   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        summary.append(f"Author Details : Sachin | Portfolio: github.com/sachin-120")
        summary.append("----------------------------------------------------------------------")
        summary.append("📊 EXECUTIVE METRICS")
        summary.append(f"  - Total Packets Processed: {m['total_packets']}")
        summary.append(f"  - Total Traffic Volume   : {m['total_bytes_str']}")
        summary.append(f"  - Captured Duration      : {m['duration']}")
        summary.append(f"  - Average Packet Size    : {m['avg_packet_size']}")
        summary.append(f"  - Data Throughput Rate   : {m['data_rate']}")
        summary.append(f"  - Unique Source IPs      : {m['unique_src_ips']}")
        summary.append(f"  - Unique Destination IPs : {m['unique_dst_ips']}")
        summary.append("----------------------------------------------------------------------")
        
        summary.append("🌐 PROTOCOL DISTRIBUTION")
        for proto, count, pct in stats.get_protocol_distribution():
            summary.append(f"  - {proto:<8}: {count:<4} packets ({pct:.2f}%)")
        summary.append("----------------------------------------------------------------------")
        
        summary.append("🔊 TOP TALKING SPEAKERS (Source IPs)")
        for ip, count in stats.get_top_source_ips(5):
            summary.append(f"  - {ip:<18}: {count} packets")
        summary.append("----------------------------------------------------------------------")
        
        summary.append("📥 TOP TRAFFIC DESTINATIONS (Destination IPs)")
        for ip, count in stats.get_top_destination_ips(5):
            summary.append(f"  - {ip:<18}: {count} packets")
        summary.append("----------------------------------------------------------------------")
        
        summary.append("📦 PACKET SIZE BUCKETS")
        for category, count in stats.size_categories.items():
            pct = (count / stats.total_packets * 100) if stats.total_packets > 0 else 0
            summary.append(f"  - {category:<18}: {count:<4} packets ({pct:.1f}%)")
        summary.append("======================================================================")
        
        return "\n".join(summary)

    @staticmethod
    def generate_pdf_report(stats, parsed_packets, filepath):
        """Generates a premium, highly formatted PDF report using ReportLab platypus."""
        try:
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
        except:
            pass

        doc = SimpleDocTemplate(
            filepath,
            pagesize=letter,
            rightMargin=54,
            leftMargin=54,
            topMargin=54,
            bottomMargin=54
        )

        styles = getSampleStyleSheet()
        
        # Color Palette Definition (Cool Slate / Navy Blue)
        c_primary = colors.HexColor("#1e272e")   # Slate Black
        c_secondary = colors.HexColor("#0f8096") # Educational Teal
        c_dark_accent = colors.HexColor("#2f3640")
        c_light_bg = colors.HexColor("#f5f6fa")
        
        # Custom Paragraph Typography Styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=22,
            leading=26,
            textColor=c_primary,
            spaceAfter=15
        )
        
        subtitle_style = ParagraphStyle(
            'ReportSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=11,
            leading=14,
            textColor=c_secondary,
            spaceAfter=25
        )
        
        heading_style = ParagraphStyle(
            'SectionHeading',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=14,
            leading=18,
            textColor=c_primary,
            spaceBefore=15,
            spaceAfter=10,
            keepWithNext=True
        )
        
        body_style = ParagraphStyle(
            'BodyNormal',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            leading=14,
            textColor=c_dark_accent,
            spaceAfter=8
        )
        
        code_style = ParagraphStyle(
            'CodeLabel',
            parent=styles['Normal'],
            fontName='Courier',
            fontSize=9,
            leading=11,
            textColor=c_primary
        )

        elements = []

        # Header Block
        elements.append(Paragraph("🛡️ Network Packet Analysis Report", title_style))
        elements.append(Paragraph(
            f"<b>Educational Security Portfolio Project</b> | Created by Sachin | Github: <u>github.com/sachin-120</u>", 
            subtitle_style
        ))
        
        # Executive Summary Intro
        elements.append(Paragraph("Executive Summary", heading_style))
        elements.append(Paragraph(
            "This document presents a structured cryptographic and routing analysis of network communications loaded from a PCAP packet capture file. "
            "The data was compiled locally using the Network Packet Analyzer for educational and cybersecurity evaluation purposes.", 
            body_style
        ))
        elements.append(Spacer(1, 10))

        # Metrics Summary Table
        m = stats.get_summary_metrics()
        metrics_data = [
            [Paragraph("<b>Metric Name</b>", body_style), Paragraph("<b>Recorded Value</b>", body_style), Paragraph("<b>Metric Significance</b>", body_style)],
            ["Total Packets Processed", str(m["total_packets"]), "The total number of IP/L2 frames observed."],
            ["Total Traffic Volume", m["total_bytes_str"], "The cumulative byte count of all frames."],
            ["Recorded Duration", m["duration"], "Span of time between the first and last packet."],
            ["Data Throughput Rate", m["data_rate"], "Average network band utilization during session."],
            ["Average Packet Size", m["avg_packet_size"], "Average payload size including encapsulation headers."],
            ["Unique Active IPs (Src/Dst)", f"{m['unique_src_ips']} / {m['unique_dst_ips']}", "Identifies total active host endpoints."]
        ]
        
        t_metrics = Table(metrics_data, colWidths=[150, 100, 250])
        t_metrics.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), c_light_bg),
            ('TEXTCOLOR', (0,0), (-1,0), c_primary),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('BOTTOMPADDING', (0,0), (-1,0), 6),
            ('TOPPADDING', (0,0), (-1,0), 6),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, c_light_bg]),
            ('FONTNAME', (0,0), (-1,-1), 'Helvetica'),
            ('FONTSIZE', (0,0), (-1,-1), 9),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('BOTTOMPADDING', (0,1), (-1,-1), 5),
            ('TOPPADDING', (0,1), (-1,-1), 5),
        ]))
        elements.append(t_metrics)
        elements.append(Spacer(1, 20))

        # Protocol Breakdown Section
        elements.append(Paragraph("Protocol Distribution Breakdown", heading_style))
        proto_data = [
            [Paragraph("<b>Protocol</b>", body_style), Paragraph("<b>Packet Count</b>", body_style), Paragraph("<b>Percentage</b>", body_style)]
        ]
        for proto, count, pct in stats.get_protocol_distribution():
            proto_data.append([proto, str(count), f"{pct:.2f}%"])
            
        t_proto = Table(proto_data, colWidths=[150, 150, 200])
        t_proto.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), c_light_bg),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, c_light_bg]),
            ('FONTNAME', (0,0), (-1,-1), 'Helvetica'),
            ('FONTSIZE', (0,0), (-1,-1), 9),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ('TOPPADDING', (0,0), (-1,-1), 5),
        ]))
        elements.append(t_proto)
        
        elements.append(PageBreak()) # Clean transition to page 2

        # Top Hosts Section
        elements.append(Paragraph("Top Talking Host Speakers", heading_style))
        elements.append(Paragraph(
            "This table identifies the highest broadcasting network endpoints (Source IP addresses) within the parsed session. "
            "In security analysis, identifying top talkers helps detect anomalous traffic behavior or broadcast storms.",
            body_style
        ))
        
        top_src_data = [
            [Paragraph("<b>Source IP Address</b>", body_style), Paragraph("<b>Packet Count</b>", body_style), Paragraph("<b>Role / Significance</b>", body_style)]
        ]
        for ip, count in stats.get_top_source_ips(5):
            role_desc = "Primary Host / Gateway Router" if "192.168" in ip or "10.0" in ip else "Remote Cloud / Server Web Node"
            top_src_data.append([ip, str(count), role_desc])
            
        t_src = Table(top_src_data, colWidths=[150, 100, 250])
        t_src.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), c_light_bg),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, c_light_bg]),
            ('FONTSIZE', (0,0), (-1,-1), 9),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ('TOPPADDING', (0,0), (-1,-1), 5),
        ]))
        elements.append(t_src)
        elements.append(Spacer(1, 20))

        # Sample Packets Reference
        elements.append(Paragraph("Packet Logs Reference (First 15 Packets)", heading_style))
        elements.append(Paragraph(
            "The following list contains reference rows extracted from the top of the loaded PCAP capture file.",
            body_style
        ))
        
        log_headers = [
            Paragraph("<b>#</b>", body_style),
            Paragraph("<b>Source IP</b>", body_style), 
            Paragraph("<b>Dest IP</b>", body_style), 
            Paragraph("<b>Proto</b>", body_style), 
            Paragraph("<b>Length</b>", body_style), 
            Paragraph("<b>Summary Details</b>", body_style)
        ]
        log_data = [log_headers]
        
        for pkt in parsed_packets[:15]:
            log_data.append([
                str(pkt.index),
                Paragraph(pkt.src_ip, code_style),
                Paragraph(pkt.dst_ip, code_style),
                pkt.protocol,
                f"{pkt.length} B",
                Paragraph(pkt.info_summary[:55] + "..." if len(pkt.info_summary) > 55 else pkt.info_summary, body_style)
            ])
            
        t_logs = Table(log_data, colWidths=[25, 100, 100, 45, 50, 180])
        t_logs.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), c_light_bg),
            ('GRID', (0,0), (-1,-1), 0.3, colors.grey),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, c_light_bg]),
            ('FONTSIZE', (0,0), (-1,-1), 8),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('TOPPADDING', (0,0), (-1,-1), 4),
        ]))
        elements.append(t_logs)
        elements.append(Spacer(1, 20))

        # Educational Footer Signature
        elements.append(Paragraph(
            "<i>Note: This document was compiled strictly for educational and instructional cybersecurity purposes. "
            "No active packet sniffing or network interception was executed. All calculations are performed on user-loaded captures offline.</i>", 
            body_style
        ))

        doc.build(elements)
        return True
