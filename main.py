import os
import sys
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# Matplotlib integration
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# Core Project Modules
from packet_parser import parse_pcap_file, generate_synthetic_pcap
from statistics import PacketStatistics
from visualization import create_protocol_pie_chart, create_ip_traffic_bar_chart, create_packet_size_chart
from report_generator import ReportGenerator

# Premium Color Theme
BG_MAIN = "#121214"       # Deep dark slate background
BG_PANEL = "#1a1a1e"      # Card/Panel background
FG_MAIN = "#e1e1e6"       # Soft white text
FG_MUTED = "#8f8f9d"      # Muted grey text
ACCENT_TEAL = "#00adb5"   # Primary Cyan Accent
ACCENT_PURPLE = "#6c5ce7" # Secondary Purple Accent
ACCENT_CORAL = "#ff7675"  # Muted Red Accent
BORDER_COLOR = "#2d2d35"  # Grid borders

class PacketAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🛡️ Educational Network Packet Analyzer - Portfolio Project")
        self.root.geometry("1280x768")
        self.root.minsize(1024, 700)
        self.root.configure(bg=BG_MAIN)
        
        # State Variables
        self.loaded_filepath = None
        self.all_packets = []
        self.filtered_packets = []
        self.stats = None
        self.is_loading = False

        # Apply Custom Styles
        self._setup_styles()
        
        # Setup Main UI Layout
        self._build_ui()
        
        # Auto-prompt to load sample or browse on startup
        self.root.after(200, self._show_initial_welcome)

    def _setup_styles(self):
        """Initializes and configures the Tkinter TTK styling engine to match our custom dark theme."""
        self.style = ttk.Style()
        self.style.theme_use("default")
        
        # Global Frame Styling
        self.style.configure(".", background=BG_MAIN, foreground=FG_MAIN)
        self.style.configure("TFrame", background=BG_MAIN)
        
        # Panel Styling
        self.style.configure("Panel.TFrame", background=BG_PANEL, borderwidth=1, relief="solid")
        
        # Notebook Styling (Tabs)
        self.style.configure("TNotebook", background=BG_MAIN, borderwidth=0)
        self.style.configure("TNotebook.Tab", background=BG_PANEL, foreground=FG_MUTED, 
                             padding=[18, 8], font=("Helvetica", 10, "bold"), borderwidth=0)
        self.style.map("TNotebook.Tab",
            background=[("selected", ACCENT_PURPLE), ("active", BORDER_COLOR)],
            foreground=[("selected", "#ffffff"), ("active", FG_MAIN)]
        )

        # Label Styling
        self.style.configure("TLabel", background=BG_MAIN, foreground=FG_MAIN, font=("Helvetica", 10))
        self.style.configure("Panel.TLabel", background=BG_PANEL, foreground=FG_MAIN, font=("Helvetica", 10))
        self.style.configure("Muted.TLabel", background=BG_PANEL, foreground=FG_MUTED, font=("Helvetica", 9))
        self.style.configure("Header.TLabel", background=BG_PANEL, foreground=ACCENT_TEAL, font=("Helvetica", 12, "bold"))
        self.style.configure("Title.TLabel", background=BG_MAIN, foreground="#ffffff", font=("Helvetica", 16, "bold"))

        # Button Styling
        self.style.configure("TButton", padding=[15, 6], font=("Helvetica", 9, "bold"), background=ACCENT_PURPLE, foreground="#ffffff", borderwidth=0)
        self.style.map("TButton",
            background=[("active", ACCENT_TEAL), ("disabled", BORDER_COLOR)],
            foreground=[("active", "#ffffff")]
        )
        self.style.configure("Accent.TButton", background=ACCENT_TEAL, foreground="#ffffff")
        self.style.map("Accent.TButton", background=[("active", ACCENT_PURPLE)])
        
        # Combobox / Entry styling
        self.style.configure("TEntry", fieldbackground=BG_MAIN, foreground=FG_MAIN, bordercolor=BORDER_COLOR)
        self.style.configure("TCombobox", fieldbackground=BG_MAIN, background=BG_MAIN, foreground=FG_MAIN, bordercolor=BORDER_COLOR)
        self.style.map("TCombobox", fieldbackground=[("readonly", BG_MAIN)], selectbackground=[("readonly", ACCENT_PURPLE)])

        # Treeview Custom Design
        self.style.configure("Treeview", 
            background=BG_PANEL, 
            fieldbackground=BG_PANEL, 
            foreground=FG_MAIN, 
            rowheight=26,
            font=("Helvetica", 9),
            borderwidth=0
        )
        self.style.configure("Treeview.Heading", 
            background=BG_MAIN, 
            foreground=FG_MAIN, 
            font=("Helvetica", 9, "bold"),
            borderwidth=1,
            relief="solid",
            bordercolor=BORDER_COLOR
        )
        self.style.map("Treeview", 
            background=[("selected", ACCENT_PURPLE)], 
            foreground=[("selected", "#ffffff")]
        )

    def _build_ui(self):
        """Constructs the window architecture with multi-tab notebook."""
        # --- Top Branding / File Loading Header Bar ---
        self.header_frame = ttk.Frame(self.root, padding=[20, 10])
        self.header_frame.pack(fill=tk.X, side=tk.TOP)
        
        # Icon / Title Frame
        title_frame = ttk.Frame(self.header_frame)
        title_frame.pack(side=tk.LEFT, fill=tk.Y)
        
        title_lbl = ttk.Label(title_frame, text="🛡️ Network Packet Analyzer", style="Title.TLabel")
        title_lbl.pack(side=tk.TOP, anchor=tk.W)
        
        subtitle_lbl = ttk.Label(title_frame, text="Educational Networking Dashboard", font=("Helvetica", 9), foreground=FG_MUTED)
        subtitle_lbl.pack(side=tk.TOP, anchor=tk.W)

        # File actions bar
        actions_frame = ttk.Frame(self.header_frame)
        actions_frame.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.load_btn = ttk.Button(actions_frame, text="📁 Browse PCAP File", command=self._browse_pcap)
        self.load_btn.pack(side=tk.RIGHT, padx=5)
        
        self.sample_btn = ttk.Button(actions_frame, text="⚡ Load Sample PCAP", style="Accent.TButton", command=self._load_educational_sample)
        self.sample_btn.pack(side=tk.RIGHT, padx=5)

        self.status_lbl = ttk.Label(actions_frame, text="No File Loaded", font=("Helvetica", 9, "italic"), foreground=FG_MUTED)
        self.status_lbl.pack(side=tk.RIGHT, padx=15)

        # Loading Spinner / Progress Bar
        self.progress_bar = ttk.Progressbar(self.root, mode="indeterminate", length=150)

        # --- Main Viewport Notebook Tabs ---
        self.notebook = ttk.Notebook(self.root, padding=10)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # Initialize the tabs
        self._build_dashboard_tab()
        self._build_packet_list_tab()
        self._build_education_hub_tab()

    def _build_dashboard_tab(self):
        """Builds Tab 1: The visual performance statistics dashboard."""
        self.tab_dash = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.tab_dash, text="📊 DASHBOARD")

        # Layout: Grid system (Left side columns for Cards, Right for Charts)
        self.tab_dash.columnconfigure(0, weight=1)
        self.tab_dash.columnconfigure(1, weight=3)
        self.tab_dash.rowconfigure(0, weight=1)

        # Left Column: Cards Dashboard Frame
        self.cards_frame = ttk.Frame(self.tab_dash)
        self.cards_frame.grid(row=0, column=0, sticky="nsew", padx=5)
        
        # Grid layout for individual metrics cards
        self.cards_frame.columnconfigure(0, weight=1)
        for i in range(5):
            self.cards_frame.rowconfigure(i, weight=1)

        # Create Metric Cards
        self.card_total_pkts = self._create_metric_card(self.cards_frame, 0, "TOTAL PACKETS", "0", ACCENT_TEAL)
        self.card_total_vol = self._create_metric_card(self.cards_frame, 1, "TOTAL TRAFFIC VOLUME", "0 KB", ACCENT_PURPLE)
        self.card_avg_size = self._create_metric_card(self.cards_frame, 2, "AVERAGE PACKET SIZE", "0 B", ACCENT_TEAL)
        self.card_active_ips = self._create_metric_card(self.cards_frame, 3, "ACTIVE ENDPOINT IPS", "0 / 0", ACCENT_PURPLE)
        self.card_data_rate = self._create_metric_card(self.cards_frame, 4, "SESSION BANDWIDTH RATE", "0 Kbps", ACCENT_TEAL)

        # Right Column: Matplotlib Charts Canvas Dashboard Grid
        self.charts_container = ttk.Frame(self.tab_dash)
        self.charts_container.grid(row=0, column=1, sticky="nsew", padx=10)
        
        # Charts Grid: 2 Columns, 2 Rows
        self.charts_container.columnconfigure(0, weight=1)
        self.charts_container.columnconfigure(1, weight=1)
        self.charts_container.rowconfigure(0, weight=1)
        self.charts_container.rowconfigure(1, weight=1)
        
        # Add Canvas Panels
        self.chart_panel_1 = ttk.Frame(self.charts_container, style="Panel.TFrame")
        self.chart_panel_1.grid(row=0, column=0, sticky="nsew", padx=5, pady=5)
        
        self.chart_panel_2 = ttk.Frame(self.charts_container, style="Panel.TFrame")
        self.chart_panel_2.grid(row=0, column=1, sticky="nsew", padx=5, pady=5)
        
        self.chart_panel_3 = ttk.Frame(self.charts_container, style="Panel.TFrame")
        self.chart_panel_3.grid(row=1, column=0, columnspan=2, sticky="nsew", padx=5, pady=5)

        # Place empty state messages in panels
        self.empty_label_1 = ttk.Label(self.chart_panel_1, text="Generate/Load PCAP to view distribution", style="Muted.TLabel")
        self.empty_label_1.pack(expand=True)
        
        self.empty_label_2 = ttk.Label(self.chart_panel_2, text="Generate/Load PCAP to view top speakers", style="Muted.TLabel")
        self.empty_label_2.pack(expand=True)
        
        self.empty_label_3 = ttk.Label(self.chart_panel_3, text="Generate/Load PCAP to view size categories", style="Muted.TLabel")
        self.empty_label_3.pack(expand=True)

    def _create_metric_card(self, parent, row, title, initial_val, color):
        """Creates a custom, high-fidelity metrics card widget."""
        card_frame = ttk.Frame(parent, style="Panel.TFrame", padding=15)
        card_frame.grid(row=row, column=0, sticky="nsew", pady=6)
        
        # Simulated Accent Stripe on Left
        stripe = tk.Frame(card_frame, bg=color, width=4)
        stripe.pack(side=tk.LEFT, fill=tk.Y)
        
        info_frame = ttk.Frame(card_frame, padding=[10, 0])
        info_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        title_lbl = ttk.Label(info_frame, text=title, style="Muted.TLabel", font=("Helvetica", 9, "bold"))
        title_lbl.pack(anchor=tk.W)

        val_lbl = ttk.Label(info_frame, text=initial_val, font=("Helvetica", 18, "bold"), foreground=FG_MAIN)
        val_lbl.pack(anchor=tk.W, pady=[2, 0])
        
        return val_lbl

    def _build_packet_list_tab(self):
        """Builds Tab 2: The packet explorer table with custom details frame and searches."""
        self.tab_list = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.tab_list, text="🔍 PACKET EXPLORER")

        # Split frame horizontally: Top is filter/search, middle is table, bottom is packet detail panel
        self.tab_list.rowconfigure(0, weight=0) # Search Bar
        self.tab_list.rowconfigure(1, weight=3) # Table
        self.tab_list.rowconfigure(2, weight=1) # Detail Panel
        self.tab_list.columnconfigure(0, weight=1)

        # --- Filter / Search Controls Panel ---
        filter_panel = ttk.Frame(self.tab_list, style="Panel.TFrame", padding=12)
        filter_panel.grid(row=0, column=0, sticky="ew", pady=[0, 10])

        # Filter Inputs Columns
        # Column 1: Search IP
        ttk.Label(filter_panel, text="IP Search:", style="Panel.TLabel").grid(row=0, column=0, sticky=tk.W, padx=[0, 5])
        self.search_ip_ent = ttk.Entry(filter_panel, width=16, font=("Helvetica", 10))
        self.search_ip_ent.grid(row=0, column=1, sticky=tk.W, padx=[0, 15])
        self.search_ip_ent.bind("<KeyRelease>", self._apply_filters)

        # Column 2: Protocol Selection
        ttk.Label(filter_panel, text="Protocol:", style="Panel.TLabel").grid(row=0, column=2, sticky=tk.W, padx=[0, 5])
        self.proto_combo = ttk.Combobox(filter_panel, values=["All", "TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS"], 
                                         state="readonly", width=10, font=("Helvetica", 10))
        self.proto_combo.set("All")
        self.proto_combo.grid(row=0, column=3, sticky=tk.W, padx=[0, 15])
        self.proto_combo.bind("<<ComboboxSelected>>", self._apply_filters)

        # Column 3: Port Search
        ttk.Label(filter_panel, text="Port:", style="Panel.TLabel").grid(row=0, column=4, sticky=tk.W, padx=[0, 5])
        self.search_port_ent = ttk.Entry(filter_panel, width=8, font=("Helvetica", 10))
        self.search_port_ent.grid(row=0, column=5, sticky=tk.W, padx=[0, 15])
        self.search_port_ent.bind("<KeyRelease>", self._apply_filters)

        # Buttons
        self.reset_btn = ttk.Button(filter_panel, text="🔄 Reset Filters", command=self._reset_filters)
        self.reset_btn.grid(row=0, column=6, sticky=tk.W, padx=[0, 20])
        
        # Right Side: Export Action Buttons
        export_frame = ttk.Frame(filter_panel)
        export_frame.grid(row=0, column=7, sticky=tk.E)
        filter_panel.columnconfigure(7, weight=1) # Push to right

        self.export_csv_btn = ttk.Button(export_frame, text="📊 Export CSV", command=self._export_csv)
        self.export_csv_btn.pack(side=tk.RIGHT, padx=5)

        self.export_pdf_btn = ttk.Button(export_frame, text="📄 Generate PDF Report", style="Accent.TButton", command=self._export_pdf)
        self.export_pdf_btn.pack(side=tk.RIGHT, padx=5)

        # --- Table Treeview Container ---
        tree_container = ttk.Frame(self.tab_list)
        tree_container.grid(row=1, column=0, sticky="nsew", pady=[0, 10])
        
        tree_container.columnconfigure(0, weight=1)
        tree_container.rowconfigure(0, weight=1)

        # Treeview Scrollbars
        vsb = ttk.Scrollbar(tree_container, orient="vertical")
        vsb.grid(row=0, column=1, sticky="ns")
        
        hsb = ttk.Scrollbar(tree_container, orient="horizontal")
        hsb.grid(row=1, column=0, sticky="ew")

        # Treeview Element
        columns = ("idx", "time", "src", "dst", "proto", "sport", "dport", "len", "summary")
        self.tree = ttk.Treeview(
            tree_container, 
            columns=columns, 
            show="headings", 
            yscrollcommand=vsb.set,
            xscrollcommand=hsb.set
        )
        self.tree.grid(row=0, column=0, sticky="nsew")
        
        vsb.configure(command=self.tree.yview)
        hsb.configure(command=self.tree.xview)

        # Heading titles & configurations
        headers = {
            "idx": ("No.", 45, tk.CENTER),
            "time": ("Timestamp", 160, tk.W),
            "src": ("Source IP", 120, tk.W),
            "dst": ("Destination IP", 120, tk.W),
            "proto": ("Protocol", 70, tk.CENTER),
            "sport": ("Src Port", 75, tk.CENTER),
            "dport": ("Dst Port", 75, tk.CENTER),
            "len": ("Length", 65, tk.E),
            "summary": ("Educational Packet Details / Activity Summary", 400, tk.W)
        }

        for col, config in headers.items():
            self.tree.heading(col, text=config[0], anchor=config[2])
            self.tree.column(col, width=config[1], stretch=True, anchor=config[2])

        # Alternating row color tags
        self.tree.tag_configure("even", background="#1e1e24")
        self.tree.tag_configure("odd", background=BG_PANEL)

        self.tree.bind("<<TreeviewSelect>>", self._on_packet_selected)

        # --- Dynamic Educational Packet Detail Panel ---
        self.detail_panel = ttk.Frame(self.tab_list, style="Panel.TFrame", padding=15)
        self.detail_panel.grid(row=2, column=0, sticky="nsew")
        
        self.detail_panel.columnconfigure(0, weight=1)
        self.detail_panel.rowconfigure(0, weight=1)
        
        self.detail_title = ttk.Label(self.detail_panel, text="🎓 Detailed Packet Analysis Hub", style="Header.TLabel")
        self.detail_title.pack(anchor=tk.W, pady=[0, 8])
        
        self.detail_text = tk.Text(
            self.detail_panel, 
            bg=BG_MAIN, 
            fg=FG_MAIN, 
            insertbackground=FG_MAIN,
            font=("Courier", 10), 
            relief="solid", 
            borderwidth=1,
            highlightcolor=ACCENT_PURPLE,
            padx=10, 
            pady=10
        )
        self.detail_text.pack(fill=tk.BOTH, expand=True)
        self.detail_text.insert(tk.END, "Select any packet row in the table above to perform an automated routing lookup, header parsing, and conceptual networking breakdown.")
        self.detail_text.configure(state="disabled")

    def _build_education_hub_tab(self):
        """Builds Tab 3: Interactive Networking Education Classroom."""
        self.tab_edu = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.tab_edu, text="🎓 NETWORKING EDUCATION HUB")

        self.tab_edu.columnconfigure(0, weight=1)  # Topic List Left
        self.tab_edu.columnconfigure(1, weight=3)  # Text Content Right
        self.tab_edu.rowconfigure(0, weight=1)

        # Left Listbox for topics
        topics_panel = ttk.Frame(self.tab_edu, style="Panel.TFrame", padding=10)
        topics_panel.grid(row=0, column=0, sticky="nsew", padx=[0, 10])
        topics_panel.rowconfigure(1, weight=1)
        topics_panel.columnconfigure(0, weight=1)

        ttk.Label(topics_panel, text="Networking Topics", style="Header.TLabel").grid(row=0, column=0, sticky=tk.W, pady=[0, 8])

        self.topics_listbox = tk.Listbox(
            topics_panel, 
            bg=BG_MAIN, 
            fg=FG_MAIN, 
            selectbackground=ACCENT_PURPLE, 
            selectforeground="#ffffff",
            font=("Helvetica", 10, "bold"), 
            borderwidth=1,
            highlightthickness=0
        )
        self.topics_listbox.grid(row=1, column=0, sticky="nsew")
        
        # Populate Topics
        self.topics_data = {
            "1. TCP 3-Way Handshake": self._get_tcp_handshake_edu_text(),
            "2. DNS Query-Response": self._get_dns_edu_text(),
            "3. ICMP Ping & Control": self._get_icmp_edu_text(),
            "4. Encapsulation & OSI": self._get_encapsulation_edu_text(),
            "5. Port Configurations": self._get_ports_edu_text()
        }

        for topic in self.topics_data.keys():
            self.topics_listbox.insert(tk.END, topic)

        self.topics_listbox.bind("<<ListboxSelect>>", self._on_topic_selected)

        # Right Text Editor frame
        content_panel = ttk.Frame(self.tab_edu, style="Panel.TFrame", padding=15)
        content_panel.grid(row=0, column=1, sticky="nsew")
        content_panel.rowconfigure(1, weight=1)
        content_panel.columnconfigure(0, weight=1)

        self.edu_title_lbl = ttk.Label(content_panel, text="Networking Interactive Classroom", style="Header.TLabel", font=("Helvetica", 14, "bold"))
        self.edu_title_lbl.grid(row=0, column=0, sticky=tk.W, pady=[0, 10])

        self.edu_text = tk.Text(
            content_panel, 
            bg=BG_MAIN, 
            fg=FG_MAIN, 
            font=("Courier", 10), 
            wrap="word", 
            borderwidth=1, 
            relief="solid",
            padx=15, 
            pady=15
        )
        self.edu_text.grid(row=1, column=0, sticky="nsew")
        self.edu_text.insert(tk.END, "Welcome to the Network Packet Analyzer Classroom!\n\nSelect a topic from the panel on the left to learn core concepts, see sequence diagrams, and understand protocol structures.\n\nAll summaries, headers, and sequence illustrations are tailored to help you build a solid understanding of cybersecurity and information routing.")
        self.edu_text.configure(state="disabled")

        # Select first topic by default
        self.topics_listbox.selection_set(0)
        self._on_topic_selected(None)

    # --- Initial Prompts & Welcome Screens ---
    def _show_initial_welcome(self):
        """Displays initial portfolio and educational instructions."""
        welcome_msg = (
            "Welcome to the Network Packet Analyzer!\n\n"
            "This application parses packet captures (PCAP) to extract protocol properties, IPs, ports, and data statistics.\n\n"
            "It is designed strictly for offline, educational learning and cybersecurity training. It performs no live or unauthorized network interception.\n\n"
            "Quick Actions:\n"
            "1. Click 'Browse PCAP File' to load an existing network capture.\n"
            "2. Click 'Load Sample PCAP' to dynamically generate a standard, compliant packet flow simulating a real network session (DNS lookup, TCP Handshake, HTTP Web Session, HTTPS TLS initialization, and ICMP Ping requests)."
        )
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert(tk.END, welcome_msg)
        self.detail_text.configure(state="disabled")

    # --- Core Application Operations & Threading ---
    def _browse_pcap(self):
        """Triggers Tkinter file picker to select a local PCAP file."""
        filepath = filedialog.askopenfilename(
            title="Open Packet Capture File",
            filetypes=[("PCAP Capture Files", "*.pcap *.pcapng"), ("All Files", "*.*")]
        )
        if filepath:
            self._load_and_process_pcap(filepath)

    def _load_educational_sample(self):
        """Generates a standard-compliant synthetic PCAP file and loads it."""
        # Use a safe location in the user's workspace
        sample_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "sample_pcaps")
        sample_path = os.path.join(sample_dir, "sample_traffic.pcap")
        
        self.status_lbl.configure(text="Generating Synthetic PCAP...")
        self.root.update_idletasks()
        
        try:
            count = generate_synthetic_pcap(sample_path)
            self._load_and_process_pcap(sample_path)
            messagebox.showinfo("Sample Generated", f"Successfully generated a standard-compliant PCAP with {count} packets representing active network flows inside assets/sample_pcaps/!")
        except Exception as e:
            messagebox.showerror("Generation Error", f"Failed to generate synthetic PCAP: {e}")
            self.status_lbl.configure(text="No File Loaded")

    def _load_and_process_pcap(self, filepath):
        """Loads and processes PCAP file asynchronously inside a background worker thread."""
        if self.is_loading:
            return
            
        self.is_loading = True
        self.loaded_filepath = filepath
        
        # Display progress status
        self.status_lbl.configure(text="Processing Packet Capture...", foreground=ACCENT_TEAL)
        self.progress_bar.pack(side=tk.TOP, fill=tk.X, padx=20, pady=[0, 10])
        self.progress_bar.start(10)
        
        # Disable action buttons while working
        self.load_btn.configure(state="disabled")
        self.sample_btn.configure(state="disabled")
        
        # Start Thread
        t = threading.Thread(target=self._pcap_worker_thread, args=(filepath,))
        t.daemon = True
        t.start()

    def _pcap_worker_thread(self, filepath):
        """Background thread operation executing PCAP load using Scapy."""
        try:
            packets = parse_pcap_file(filepath)
            stats = PacketStatistics(packets)
            # Schedule GUI update on main thread
            self.root.after(0, self._on_pcap_processed_successfully, packets, stats)
        except Exception as e:
            self.root.after(0, self._on_pcap_processing_failed, str(e))

    def _on_pcap_processed_successfully(self, packets, stats):
        """Main thread GUI handler updating components after parsing completes."""
        self.all_packets = packets
        self.filtered_packets = packets.copy()
        self.stats = stats
        
        # 1. Update Header Status
        filename = os.path.basename(self.loaded_filepath)
        self.status_lbl.configure(text=f"Loaded: {filename}", foreground=ACCENT_TEAL)
        
        # 2. Update Dashboard Summary Cards
        m = self.stats.get_summary_metrics()
        self.card_total_pkts.configure(text=f"{m['total_packets']:,}")
        self.card_total_vol.configure(text=m["total_bytes_str"])
        self.card_avg_size.configure(text=m["avg_packet_size"])
        self.card_active_ips.configure(text=f"{m['unique_src_ips']} / {m['unique_dst_ips']}")
        self.card_data_rate.configure(text=m["data_rate"])
        
        # 3. Render Dashboard Matplotlib Charts
        self._render_dashboard_charts()
        
        # 4. Populate Table List
        self._populate_packet_table(self.all_packets)
        
        # 5. Clean up progress loaders
        self._reset_loading_state()
        
        # 6. Inform user in details hub
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert(tk.END, f"Successfully parsed {len(packets)} frames from {filename}.\n\nNavigate to the 'PACKET EXPLORER' tab to apply network filters or select rows to view diagnostic breakdowns.")
        self.detail_text.configure(state="disabled")

    def _on_pcap_processing_failed(self, err_msg):
        """Main thread error handler."""
        self._reset_loading_state()
        self.status_lbl.configure(text="Processing Error", foreground=ACCENT_CORAL)
        messagebox.showerror("PCAP Parse Failure", f"An error occurred while attempting to parse the packet capture:\n\n{err_msg}")

    def _reset_loading_state(self):
        """Restores state variables and resets buttons."""
        self.is_loading = False
        self.progress_bar.stop()
        self.progress_bar.pack_forget()
        self.load_btn.configure(state="normal")
        self.sample_btn.configure(state="normal")

    # --- Chart Rendering Engine ---
    def _render_dashboard_charts(self):
        """Embeds Matplotlib figures into Tkinter dashboard frames."""
        # Clean current contents in frames
        for frame in (self.chart_panel_1, self.chart_panel_2, self.chart_panel_3):
            for child in frame.winfo_children():
                child.destroy()
                
        # 1. Chart 1: Protocol Donut Chart
        fig1 = create_protocol_pie_chart(self.stats)
        canvas1 = FigureCanvasTkAgg(fig1, master=self.chart_panel_1)
        canvas1.draw()
        canvas1.get_tk_widget().pack(fill=tk.BOTH, expand=True)

        # 2. Chart 2: Source IP Bar Chart
        fig2 = create_ip_traffic_bar_chart(self.stats)
        canvas2 = FigureCanvasTkAgg(fig2, master=self.chart_panel_2)
        canvas2.draw()
        canvas2.get_tk_widget().pack(fill=tk.BOTH, expand=True)

        # 3. Chart 3: Packet Size Distribution Chart
        fig3 = create_packet_size_chart(self.stats)
        canvas3 = FigureCanvasTkAgg(fig3, master=self.chart_panel_3)
        canvas3.draw()
        canvas3.get_tk_widget().pack(fill=tk.BOTH, expand=True)

    # --- Packet Table Operations ---
    def _populate_packet_table(self, packet_list):
        """Loads a list of packets into the Treeview list widget."""
        # Clear existing items
        for child in self.tree.get_children():
            self.tree.delete(child)
            
        for i, pkt in enumerate(packet_list):
            tag = "even" if i % 2 == 0 else "odd"
            self.tree.insert(
                "", 
                tk.END, 
                values=(
                    pkt.index,
                    pkt.timestamp.strftime("%H:%M:%S.%f")[:-3],
                    pkt.src_ip,
                    pkt.dst_ip,
                    pkt.protocol,
                    pkt.src_port if pkt.src_port else "N/A",
                    pkt.dst_port if pkt.dst_port else "N/A",
                    f"{pkt.length} B",
                    pkt.info_summary
                ),
                tags=(tag,)
            )

    # --- Search & Filter System ---
    def _apply_filters(self, event=None):
        """Applies dynamic filters to the packet table based on search controls."""
        if not self.all_packets:
            return
            
        ip_query = self.search_ip_ent.get().strip().lower()
        proto_query = self.proto_combo.get()
        port_query = self.search_port_ent.get().strip()

        self.filtered_packets = []
        for pkt in self.all_packets:
            # Match IP Filter (Source or Destination)
            if ip_query and (ip_query not in pkt.src_ip.lower() and ip_query not in pkt.dst_ip.lower()):
                continue
                
            # Match Protocol Filter
            if proto_query != "All" and pkt.protocol != proto_query:
                # Custom check: TCP can encompass HTTP/HTTPS/DNS in some headers, but here we enforce raw protocol tags
                continue
                
            # Match Port Filter
            if port_query:
                try:
                    pq = int(port_query)
                    if pkt.src_port != pq and pkt.dst_port != pq:
                        continue
                except ValueError:
                    # Non-integer port string -> ignore port filter block
                    pass
                    
            self.filtered_packets.append(pkt)

        self._populate_packet_table(self.filtered_packets)

    def _reset_filters(self):
        """Clears all search input controls and restores original dataset."""
        self.search_ip_ent.delete(0, tk.END)
        self.proto_combo.set("All")
        self.search_port_ent.delete(0, tk.END)
        self.filtered_packets = self.all_packets.copy()
        self._populate_packet_table(self.all_packets)

    # --- Selection Listeners ---
    def _on_packet_selected(self, event):
        """Listener responding to row selection inside the packet Treeview."""
        selected = self.tree.selection()
        if not selected:
            return
            
        # Get index of the selected row
        row_values = self.tree.item(selected[0], "values")
        idx = int(row_values[0])
        
        # Locate parsed PacketInfo object
        target_pkt = next((p for p in self.all_packets if p.index == idx), None)
        if not target_pkt:
            return
            
        self._render_packet_educational_details(target_pkt)

    def _render_packet_educational_details(self, pkt):
        """Renders an interactive educational breakdown of the selected packet."""
        d = []
        d.append(f"🎓 EDUCATIONAL HEADER & LAYER BREAKDOWN FOR PACKET #{pkt.index}")
        d.append("======================================================================")
        d.append(f"Timestamp   : {pkt.timestamp.strftime('%Y-%m-%d %H:%M:%S.%f')}")
        d.append(f"Frame Length: {pkt.length} bytes (Decapsulation payload size)")
        d.append(f"Routing     : {pkt.src_ip} ──► {pkt.dst_ip}")
        
        # Protocol Details
        d.append("----------------------------------------------------------------------")
        d.append(f"PROTO-LOOKUP: {pkt.protocol}")
        if pkt.src_port or pkt.dst_port:
            d.append(f"Ports Used  : Source Port = {pkt.src_port} | Destination Port = {pkt.dst_port}")
            
        d.append(f"Activity    : {pkt.info_summary}")
        d.append("----------------------------------------------------------------------")
        
        # Educational Concepts Context
        d.append("🔍 CONCEPTUAL NETWORKING WALKTHROUGH:")
        
        if pkt.protocol == "TCP":
            d.append("  - Transmission Control Protocol (TCP) is a connection-oriented, reliable L4 protocol.")
            d.append("  - Features include: 3-way handshakes, data ordering, flow control, and sliding windows.")
            d.append("  - Common Use: Web browsers, SSH terminals, file transfers (FTP/SFTP).")
        elif pkt.protocol == "UDP":
            d.append("  - User Datagram Protocol (UDP) is a connectionless, lightweight L4 protocol.")
            d.append("  - It performs no handshake, has no flow control, and cannot guarantee packet delivery.")
            d.append("  - Focus is purely on speed and low overhead.")
            d.append("  - Common Use: Video streaming, DNS queries, VoIP audio, online gaming.")
        elif pkt.protocol == "ICMP":
            d.append("  - Internet Control Message Protocol (ICMP) is an L3 diagnostics/control protocol.")
            d.append("  - It contains no ports. Instead, it uses Message Types (e.g. Type 8=Request, Type 0=Reply).")
            d.append("  - Commonly used by network diagnostics utilities such as 'ping' and 'traceroute'.")
        elif pkt.protocol == "DNS":
            d.append("  - Domain Name System (DNS) translates human names (example.com) to machine IP addresses.")
            d.append("  - Utilizes UDP/TCP Port 53. Queries contain question records; answers contain IP resolution.")
            d.append("  - Security: Standard DNS is unencrypted, exposing users to DNS spoofing and eavesdropping.")
        elif pkt.protocol == "HTTP":
            d.append("  - HyperText Transfer Protocol (HTTP) handles plain web routing over TCP Port 80.")
            d.append("  - Text-based standard: utilizes methods (GET, POST) and numeric status codes (200, 404).")
            d.append("  - Security WARNING: Transmitted clear-text, susceptible to passive sniffing intercepts.")
        elif pkt.protocol == "HTTPS":
            d.append("  - HyperText Transfer Protocol Secure (HTTPS) encrypts web traffic using TLS/SSL over Port 443.")
            d.append("  - Utilizes asymmetric cryptosystems (RSA/ECC) for handshakes and symmetric AES for payloads.")
            d.append("  - Content is fully scrambled; passive sniffers can only see IP metadata, not raw payload.")
        else:
            d.append("  - Standard network datagram. L3 IP headers wrap the inner transport layers.")
            d.append("  - Decapsulation parses layers from outside-in (Ethernet Header -> IP Header -> Data payload).")
            
        d.append("======================================================================")

        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert(tk.END, "\n".join(d))
        self.detail_text.configure(state="disabled")

    def _on_topic_selected(self, event):
        """Listener updating educational display box based on list selection."""
        selection = self.topics_listbox.curselection()
        if not selection:
            return
            
        topic = self.topics_listbox.get(selection[0])
        content = self.topics_data.get(topic, "")
        
        self.edu_title_lbl.configure(text=topic)
        
        self.edu_text.configure(state="normal")
        self.edu_text.delete("1.0", tk.END)
        self.edu_text.insert(tk.END, content)
        self.edu_text.configure(state="disabled")

    # --- Reports Export Systems ---
    def _export_csv(self):
        """Triggers parsing table export to CSV."""
        if not self.all_packets:
            messagebox.showwarning("No Data", "Please load a PCAP file or sample flow before exporting reports.")
            return
            
        filepath = filedialog.asksaveasfilename(
            title="Export CSV Analysis",
            defaultextension=".csv",
            filetypes=[("CSV Tables", "*.csv")],
            initialfile="network_traffic_export.csv"
        )
        if filepath:
            try:
                ReportGenerator.generate_csv_report(self.filtered_packets, filepath)
                messagebox.showinfo("Export Successful", f"Successfully exported {len(self.filtered_packets)} packet logs to:\n\n{filepath}")
            except Exception as e:
                messagebox.showerror("Export Failed", f"Failed to export CSV: {e}")

    def _export_pdf(self):
        """Triggers report compilation to stylized ReportLab PDF."""
        if not self.stats:
            messagebox.showwarning("No Data", "Please load a PCAP file or sample flow before exporting reports.")
            return
            
        filepath = filedialog.asksaveasfilename(
            title="Export PDF Report",
            defaultextension=".pdf",
            filetypes=[("PDF Reports", "*.pdf")],
            initialfile="Network_Packet_Analysis_Report.pdf"
        )
        if filepath:
            try:
                ReportGenerator.generate_pdf_report(self.stats, self.filtered_packets, filepath)
                messagebox.showinfo("Report Exported", f"Successfully generated a premium educational PDF report at:\n\n{filepath}")
            except Exception as e:
                messagebox.showerror("Export Failed", f"Failed to generate PDF report: {e}")

    # --- Educational Textbook Assets ---
    def _get_tcp_handshake_edu_text(self):
        return (
            "THE TCP THREE-WAY HANDSHAKE (CONNECTION INITIALIZATION)\n"
            "======================================================================\n"
            "The Transmission Control Protocol (TCP) is a connection-oriented L4\n"
            "protocol. Before any data can flow, TCP establishes a virtual socket\n"
            "circuit using a 3-way synchronization handshake to sync sequence numbers.\n\n"
            "SEQUENCE DIAGRAM:\n"
            "----------------------------------------------------------------------\n"
            "   CLIENT (Source)                                  SERVER (Dest)\n"
            "     |                                                 |\n"
            "     | -------- SYN (Seq=X, ACK=0, Flags=SYN) --------> | (1. Open request)\n"
            "     |                                                 |\n"
            "     | <--- SYN-ACK (Seq=Y, ACK=X+1, Flags=SYN/ACK) --- | (2. Confirm & open back)\n"
            "     |                                                 |\n"
            "     | -------- ACK (Seq=X+1, ACK=Y+1, Flags=ACK) ----> | (3. Establishes connection)\n"
            "     v                                                 v\n\n"
            "DETAILED STEPS:\n"
            "----------------------------------------------------------------------\n"
            "1. SYN: The client chooses an Initial Sequence Number (ISN) X and sends\n"
            "   a segment with the SYN flag set to request a connection state.\n"
            "2. SYN-ACK: The server responds, acknowledging the client's SYN by\n"
            "   setting ACK flag and setting the acknowledgment number to X+1.\n"
            "   The server also generates its own ISN Y and sets the SYN flag.\n"
            "3. ACK: The client acknowledges receipt of the server's handshake by\n"
            "   sending a final segment with ACK flag, with sequence X+1 and ACK Y+1.\n\n"
            "SECURITY SIGNIFICANCE:\n"
            "----------------------------------------------------------------------\n"
            "- SYN Flood Attack: A Denial of Service (DoS) vector where an attacker\n"
            "  sends thousands of SYN packets but never replies with the final ACK.\n"
            "  This forces the server to keep state structures open, exhaust resource\n"
            "  memory, and crash (prevented via SYN cookies)."
        )

    def _get_dns_edu_text(self):
        return (
            "DOMAIN NAME SYSTEM (DNS) RESOLUTION OVER UDP/TCP\n"
            "======================================================================\n"
            "DNS acts as the 'phone book' of the Internet, translating text domain\n"
            "names (e.g. google.com) into routing-compliant IP addresses. It\n"
            "predominantly operates over UDP Port 53 due to small packet overhead.\n\n"
            "TYPICAL FLOW:\n"
            "----------------------------------------------------------------------\n"
            "  [Client Web Browser] \n"
            "           │ \n"
            "           ▼ 1. DNS Query: 'Lookup github.com' (UDP Port 53)\n"
            "  [DNS Nameserver (e.g. 8.8.8.8)] \n"
            "           │ \n"
            "           ▼ 2. DNS Response: 'github.com is at 140.82.121.4' (Record A)\n"
            "  [Client Web Browser]\n\n"
            "KEY TECHNICAL CONCEPTS:\n"
            "----------------------------------------------------------------------\n"
            "- UDP Port 53: Used for fast, lightweight query-response transactions.\n"
            "- TCP Port 53: Reserved for zone transfers or large queries (>512 bytes).\n"
            "- Record Types:\n"
            "  - A Record: Maps Domain to IPv4 addresses.\n"
            "  - AAAA Record: Maps Domain to IPv6 addresses.\n"
            "  - MX Record: Directs mail exchanges to mail servers.\n"
            "  - CNAME: Canonical alias records pointing domains to other domains.\n\n"
            "SECURITY & CRYPTOGRAPHY ANALYSIS:\n"
            "----------------------------------------------------------------------\n"
            "- DNS Spoofing / Cache Poisoning: Since UDP performs no handshake,\n"
            "  an attacker can spoof a DNS response, tricking a client into visiting\n"
            "  a malicious phishing site. DNSSEC adds cryptographic signatures to prevent this.\n"
            "- Encrypted DNS: Traditional DNS is plain-text. Modern solutions like\n"
            "  DoH (DNS over HTTPS) and DoT (DNS over TLS) wrap queries in encryption\n"
            "  to maintain data privacy."
        )

    def _get_icmp_edu_text(self):
        return (
            "INTERNET CONTROL MESSAGE PROTOCOL (ICMP) ANALYSIS\n"
            "======================================================================\n"
            "ICMP is a Layer 3 network-layer protocol. Unlike TCP/UDP, it has no L4\n"
            "port concepts. It is used strictly for routing diagnostics, error\n"
            "reporting, and flow control signals.\n\n"
            "DIAGNOSTIC ECHO FLOW (PING):\n"
            "----------------------------------------------------------------------\n"
            "    HOST A                                            HOST B\n"
            "      |                                                 |\n"
            "      | ---- ICMP Echo Request (Type 8, Code 0) ------> | (Ping Request)\n"
            "      |                                                 |\n"
            "      | <--- ICMP Echo Reply (Type 0, Code 0) --------- | (Ping Reply)\n"
            "      v                                                 v\n\n"
            "COMMON ICMP CONTROL CODES:\n"
            "----------------------------------------------------------------------\n"
            "- Type 8 (Code 0): Echo Request (Diagnostic ping check).\n"
            "- Type 0 (Code 0): Echo Reply (Diagnostic ping confirmation).\n"
            "- Type 3 (Code 0-15): Destination Unreachable (e.g. Code 1 = Host\n"
            "  Unreachable, Code 3 = Port Unreachable).\n"
            "- Type 11 (Code 0): Time to Live Exceeded (Used by traceroute to map\n"
            "  router hops as TTL decrements to 0).\n\n"
            "SECURITY ANALYSIS:\n"
            "----------------------------------------------------------------------\n"
            "- Ping of Death: An legacy attack sending oversized ICMP datagrams\n"
            "  (>65,535 bytes) which crash operating system buffer structures.\n"
            "- ICMP Exfiltration / Tunneling: Attackers can encapsulate covert data\n"
            "  payloads inside the raw data section of benign ICMP echo requests\n"
            "  to bypass standard firewalls."
        )

    def _get_encapsulation_edu_text(self):
        return (
            "OSI MODEL & NETWORK DATA ENCAPSULATION\n"
            "======================================================================\n"
            "Decapsulation is the core process of peeling packet headers layer by\n"
            "layer down the OSI stack. When data is sent, it is wrapped in headers;\n"
            "when parsed by our analyzer, it is un-wrapped.\n\n"
            "VISUAL DATA WRAPPING MODEL:\n"
            "----------------------------------------------------------------------\n"
            "  OSI Layer                 Protocol Layer Data Wrapping\n"
            "  ------------------------- ----------------------------------------\n"
            "  [L7 Application]           [ HTTP / DNS Data Payload ]\n"
            "                                        │ (Wrapped in L4)\n"
            "                                        ▼\n"
            "  [L4 Transport]           [ TCP/UDP Header ][ Application Payload ]\n"
            "                                        │ (Wrapped in L3)\n"
            "                                        ▼\n"
            "  [L3 Network]         [ IP Header ][ Transport ][ Application Payload ]\n"
            "                                        │ (Wrapped in L2 Frame)\n"
            "                                        ▼\n"
            "  [L2 Data Link]   [Ethernet Header][ IP ][ Transport ][ Payload ][ FCS ]\n\n"
            "DECAPSULATION ANALYZER STEPS:\n"
            "----------------------------------------------------------------------\n"
            "1. L2 Link Layer: The analyzer parses the Ethernet Frame to locate the\n"
            "   MAC addresses and identify L3 routing protocols (EtherType: IPv4/v6).\n"
            "2. L3 Network Layer: Standard IP headers are read, revealing Source IP,\n"
            "   Destination IP, and inner protocol (TCP, UDP, ICMP).\n"
            "3. L4 Transport Layer: Identifies ports (Source/Destination Port) and\n"
            "   socket mappings.\n"
            "4. L7 Payload: The analyzer inspects bytes for plain-text data structure\n"
            "   (like HTTP commands or DNS query strings) for educational analysis."
        )

    def _get_ports_edu_text(self):
        return (
            "COMMON NETWORK PORTS & SERVICE MAPPINGS\n"
            "======================================================================\n"
            "Ports are virtual channels used by Transport Layer protocols (TCP/UDP)\n"
            "to direct traffic streams to correct applications inside an operating\n"
            "system. Ports range from 0 to 65,535.\n\n"
            "WELL-KNOWN PORT CATEGORIES (0 - 1,023):\n"
            "----------------------------------------------------------------------\n"
            "- Port 20/21: FTP (File Transfer Protocol - unencrypted files).\n"
            "- Port 22: SSH (Secure Shell - encrypted CLI administration).\n"
            "- Port 23: Telnet (Clear-text CLI terminal - highly insecure!).\n"
            "- Port 25: SMTP (Simple Mail Transfer Protocol - email routing).\n"
            "- Port 53: DNS (Domain Name System - UDP/TCP).\n"
            "- Port 80: HTTP (Hypertext Transfer Protocol - web plain).\n"
            "- Port 110: POP3 (Post Office Protocol v3 - email retrieval).\n"
            "- Port 143: IMAP (Internet Message Access Protocol - email sync).\n"
            "- Port 443: HTTPS (Hypertext Transfer Protocol Secure - TLS/SSL web).\n\n"
            "REGISTERED & DYNAMIC PORTS:\n"
            "----------------------------------------------------------------------\n"
            "- Registered Ports (1,024 - 49,151): Assigned to specific services\n"
            "  (e.g., Port 1433 for Microsoft SQL, Port 3306 for MySQL database).\n"
            "- Dynamic / Ephemeral Ports (49,152 - 65,535): Temporarily assigned to\n"
            "  outgoing client connections to serve as client sockets.\n\n"
            "SECURITY PORT SCANNING (RECONNAISSANCE):\n"
            "----------------------------------------------------------------------\n"
            "- In cybersecurity, an attacker runs port scans (using tools like Nmap)\n"
            "  to discover which ports are open. Open ports reveal running applications\n"
            "  and their vulnerabilities, serving as entrance vectors."
        )

if __name__ == "__main__":
    root = tk.Tk()
    app = PacketAnalyzerApp(root)
    root.mainloop()
