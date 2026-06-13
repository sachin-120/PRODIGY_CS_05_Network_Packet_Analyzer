# 🛡️ Cybersecurity Portfolio Task-05: Desktop Network Packet Analyzer

![Prodigy InfoTech Cybersecurity Internship - Task-05 Banner](https://raw.githubusercontent.com/sachin-120/PRODIGY_CS_05_Network_Packet_Analyzer/main/assets/task_banner.png)

---

[![Language: Python](https://img.shields.io/badge/Language-Python-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-success?style=for-the-badge)](LICENSE)
[![Internship: Prodigy InfoTech](https://img.shields.io/badge/Internship-Prodigy%20InfoTech-orange?style=for-the-badge&logo=securityscorecard&logoColor=white)](https://prodigyinfotech.dev/)
[![Focus: Cybersecurity Education](https://img.shields.io/badge/Focus-Cybersecurity%20Education-blueviolet?style=for-the-badge)](https://en.wikipedia.org/wiki/Information_security)
[![Testing: Pytest](https://img.shields.io/badge/Testing-Pytest-brightgreen?style=for-the-badge&logo=pytest&logoColor=white)](tests/test_analyzer.py)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Profile-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/sachin-sharma-b93345404)
[![GitHub](https://img.shields.io/badge/GitHub-Profile-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sachin-120)

Welcome to the official repository for **Task-05** of my **Cybersecurity Internship at Prodigy InfoTech**. This project is a complete, production-grade **Desktop Network Packet Analyzer** built using Python, Tkinter, Scapy, Matplotlib, and ReportLab. It is engineered strictly for educational demonstrations, cybersecurity training, and protocol analysis on user-supplied PCAP files offline—ensuring complete safety and requiring **no administrative or root privileges** to run.

---

## 📋 Table of Contents

1. [🎓 Internship Profile](#-internship-profile)
2. [🎯 Project Mission & Objective](#-project-mission--objective)
3. [🌐 Educational Networking Concepts](#-educational-networking-concepts)
   - [The TCP 3-Way Handshake](#the-tcp-3-way-handshake)
   - [Domain Name System (DNS) over UDP](#domain-name-system-dns-over-udp)
   - [Internet Control Message Protocol (ICMP)](#internet-control-message-protocol-icmp)
   - [Encapsulation & Decapsulation](#encapsulation--decapsulation)
4. [🛠️ Technical Architecture & Directory Layout](#%EF%B8%8F-technical-architecture--directory-layout)
5. [✨ High-Fidelity Application Features](#-high-fidelity-application-features)
6. [🖥️ Graphical User Interface (GUI) Walkthrough](#%EF%B8%8F-graphical-user-interface-gui-walkthrough)
7. [📥 Installation & Setup Instructions](#-installation--setup-instructions)
8. [🧪 Robust Regression Testing Suite](#-robust-regression-testing-suite)
9. [📊 Performance & Complexity Matrix](#-performance--complexity-matrix)
10. [📈 Professional Git Workflow & Commits](#-professional-git-workflow--commits)
11. [📢 Social Media & Portfolio Marketing](#-social-media--portfolio-marketing)
    - [GitHub Repository Metadata](#github-repository-metadata)
    - [LinkedIn Post Template](#linkedin-post-template)
12. [👤 Professional Author Profile](#-professional-author-profile)
13. [📄 License](#-license)

---

## 🎓 Internship Profile

* **Company:** Prodigy InfoTech
* **Role:** Cybersecurity Intern
* **Task Identifier:** Task-05 (Network Packet Analyzer)
* **Project Deliverable:** Desktop Network Packet Analyzer & Reporting System
* **Author:** Sachin (Sachin Sharma)

---

## 🎯 Project Mission & Objective

In cybersecurity and network engineering, understanding traffic flow is critical for discovering vulnerabilities, detecting reconnaissance attempts, and analyzing data exfiltration. However, traditional packet capture tools (like Wireshark) require root/admin privileges, install deep-level kernel drivers (Npcap/WinPcap), and can perform active sniffing that may violate organizational compliance policies.

This project delivers a **100% compliant, offline educational analyzer** that:
* **Decouples Analysis from Sniffing:** Strictly loads and parses pre-captured `.pcap` or `.pcapng` files in user-space.
* **Simplifies Learning:** Features an interactive **Networking Education Hub** inside the GUI showing protocol sequence diagrams and flow explanations.
* **Generates Synthetic Flows:** Generates complex, standard-compliant synthetic network sessions (DNS queries, TCP handshakes, HTTP GET requests, HTTPS TLS handshakes, and ICMP pings) programmatically to make learning immediately accessible.
* **Compiles Professional Reports:** Outputs PDF reports with tables and data visualizations using ReportLab, alongside CSV packet dumps.

---

## 🌐 Educational Networking Concepts

To maximize its utility as a learning platform, the application integrates educational walkthroughs for core networking concepts.

### The TCP 3-Way Handshake
TCP (Transmission Control Protocol) is a reliable, connection-oriented Transport Layer (L4) protocol that synchronizes state via a three-way handshake:

```text
  CLIENT (Source)                                  SERVER (Dest)
    |                                                 |
    | -------- SYN (Seq=X, ACK=0, Flags=SYN) --------> |  (1. Request socket connection)
    |                                                 |
    | <--- SYN-ACK (Seq=Y, ACK=X+1, Flags=SYN/ACK) --- |  (2. Confirm & request socket back)
    |                                                 |
    | -------- ACK (Seq=X+1, ACK=Y+1, Flags=ACK) ----> |  (3. Establish connection state)
    v                                                 v
```
* **SYN:** Client sends an Initial Sequence Number (ISN) `X` requesting synchronization.
* **SYN-ACK:** Server acknowledges receipt by responding with `ACK = X+1` and sends its own ISN `Y`.
* **ACK:** Client sends the final acknowledgment `ACK = Y+1` with Sequence `X+1` to transition the socket state to `ESTABLISHED`.

### Domain Name System (DNS) over UDP
DNS maps human-readable domains (e.g., `github.com`) to routing-compliant IP addresses. It uses **UDP Port 53** to perform speedy, single-transaction queries:

```text
  [Client Web Browser] ──(UDP Port 53 Query)──► [Nameserver (8.8.8.8)] 
  [Client Web Browser] ◄──(A-Record Response)─── [Nameserver (8.8.8.8)] 
```
* **A Record:** Contains the IPv4 mapping.
* **AAAA Record:** Contains the IPv6 mapping.
* **Security Implications:** Standard DNS is plain-text, exposing users to eavesdropping and **DNS Cache Poisoning**. Modern security utilizes **DNSSEC** (cryptographic signing) or **DoH / DoT** (encryption over HTTPS/TLS).

### Internet Control Message Protocol (ICMP)
ICMP is a Layer 3 network-layer protocol used for routing diagnostics, error signals, and echo loops:
* **Echo Request (Type 8, Code 0):** Sent by the client to check host reachability (ping).
* **Echo Reply (Type 0, Code 0):** Returned by the target host to verify availability.
* **Time to Live Exceeded (Type 11, Code 0):** Issued by intermediary routers if a packet's TTL field reaches zero, allowing utilities like `traceroute` to map routing hops.

### Encapsulation & Decapsulation
As data moves down the OSI network stack, it is wrapped in protocol headers (Encapsulation). When read by our analyzer, the headers are peeled away layer by layer (Decapsulation):

```text
  OSI Layer                 Protocol Layer Data Wrapping
  ------------------------- ----------------------------------------
  [L7 Application]           [ HTTP / DNS Plain Text Payload ]
                                        │ (Wrapped in L4)
                                        ▼
  [L4 Transport]           [ TCP/UDP Header ][ Application Payload ]
                                        │ (Wrapped in L3)
                                        ▼
  [L3 Network]         [ IP Header ][ Transport ][ Application Payload ]
                                        │ (Wrapped in L2 Frame)
                                        ▼
  [L2 Data Link]   [Ethernet Header][ IP ][ Transport ][ Payload ][ FCS ]
```

---

## 🛠️ Technical Architecture & Directory Layout

The codebase implements a modular, single-responsibility architecture that separates core packet processing, calculations, GUI orchestration, and report generation:

```text
PRODIGY_CS_05_Network_Packet_Analyzer/
│
├── main.py                 # Tkinter GUI orchestration, tabs, and styling
├── packet_parser.py        # Scapy L2-L7 decoder and synthetic PCAP generator
├── statistics.py           # Metrics calculation and protocol/IP counters
├── visualization.py        # Cohesive dark theme Matplotlib charting engine
├── report_generator.py     # CSV exports and stylized ReportLab PDF compilers
├── requirements.txt        # Package dependencies (Scapy, Matplotlib, ReportLab)
├── LICENSE                 # Legal licensing conditions (MIT License)
├── README.md               # Extensive professional documentation (This file)
│
├── assets/                 # Storage for visual media and generated flows
│   ├── screenshots/        # Application interface screens
│   └── sample_pcaps/       # Location of generated synthetic PCAP files
│
└── tests/                  # Robust unit and mock regression tests
    └── test_analyzer.py    # Test suite verifying parser, stats, and reports
```

---

## ✨ High-Fidelity Application Features

* **Advanced Decapsulation Engine:** Uses `scapy` to parse Ethernet, IPv4, IPv6, TCP, UDP, and ICMP layers. Auto-detects DNS, HTTP, and HTTPS securely.
* **Integrated Synthetic Generator:** Dynamically writes custom synthetic educational PCAP files demonstrating valid handshakes, query flows, web pages, and diagnostic pings.
* **Visual Dashboard Panel:** Embeds custom dark theme (`#121214` / `#1a1a1e` themed) Matplotlib charts into Tkinter showing donut protocol distributions, horizontal IP talker bars, and packet size histograms.
* **Custom Scrollable Treeview:** Displays network metrics in a responsive table, using high-contrast alternating row highlight styles.
* **Educational Analysis Box:** Selecting a packet row displays a formatted, dynamic, plain-English breakdown of its routing, L4 ports, and specific cybersecurity significance.
* **Comprehensive Search & Filters:** Filter thousands of packet rows instantly by IP (source/dest), port numbers, or protocol type.
* **ReportLab PDF Compiler:** Generates formatted multi-page PDF reports containing statistical tables, metric breakdowns, sample packet lists, and educational footers.

---

## 🖥️ Graphical User Interface (GUI) Walkthrough

### 1. Dashboard View
Displays high-fidelity summary cards (Total Packets, Total Volume, Average Packet Size, Unique IPs, and Session Rates) alongside interactive, dark theme Matplotlib charts that match the app's visual identity.

### 2. Packet Explorer & Table
Hosts the tabular packet list, filtering entries dynamically as you type in IP search or change protocol dropdowns. The bottom detail panel displays the detailed decapsulation breakdown of the selected packet.

### 3. Education Hub
Features a built-in virtual classroom with a selectable topic list. Renders high-quality summaries, sequence flows, and cybersecurity explanations for TCP handshakes, DNS records, pings, ports, and encapsulation.

---

## 📥 Installation & Setup Instructions

### Prerequisites
* **Python Runtime:** Python 3.8 or higher is required. Verify your installation with:
  ```powershell
  python --version
  ```

### Step-by-Step Installation
1. **Clone the Repository:**
   ```powershell
   git clone https://github.com/sachin-120/PRODIGY_CS_05_Network_Packet_Analyzer.git
   cd PRODIGY_CS_05_Network_Packet_Analyzer
   ```

2. **Establish a Virtual Environment:**
   Initialize a virtual environment to manage dependencies locally:
   ```powershell
   python -m venv venv
   venv\Scripts\activate
   ```

3. **Install Package Dependencies:**
   Install required packages using pip:
   ```powershell
   pip install -r requirements.txt
   ```

4. **Launch the Analyzer:**
   Run the Tkinter desktop application:
   ```powershell
   python main.py
   ```

---

## 🧪 Robust Regression Testing Suite

The testing suite uses `unittest` and `pytest` with simulated packet structures to verify parsing, statistics computations, and PDF/CSV report generation.

### Run Tests Natively
Execute the Python test runner:
```powershell
python -m unittest tests/test_analyzer.py
```

### Run Tests via PyTest
Execute tests with standard verbose formatting:
```powershell
pytest -v tests/test_analyzer.py
```

---

## 📊 Performance & Complexity Matrix

| Core Operation | Time Complexity | Space Complexity | Practical Significance |
| :--- | :--- | :--- | :--- |
| **PCAP File Parsing** | $\mathcal{O}(N)$ | $\mathcal{O}(N)$ | Parses thousands of packets efficiently in linear time. |
| **Filter Evaluation** | $\mathcal{O}(N)$ | $\mathcal{O}(M)$ | Filters tables instantaneously on a keystroke basis. |
| **Statistics Calculation** | $\mathcal{O}(N)$ | $\mathcal{O}(K)$ | Evaluates counters, protocols, and sizes on a single pass. |
| **Matplotlib Canvas Render** | $\mathcal{O}(1)$ | $\mathcal{O}(1)$ | Re-draws vector structures instantly. |

---

## 📈 Professional Git Workflow & Commits

This project follows the [Conventional Commits](https://www.conventionalcommits.org/) standards to maintain a highly readable, portfolio-ready commit history:
* `feat: ...` for adding new features (e.g., UI layout, Scapy integration).
* `fix: ...` for resolving bugs (e.g., scrollbar mappings, Matplotlib thread resets).
* `docs: ...` for updating documentation (e.g., README details, sequence diagrams).
* `test: ...` for expanding unit test cases.

---

## 📢 Social Media & Portfolio Marketing

To help market this project as part of your professional cybersecurity portfolio, use the following assets:

### GitHub Repository Metadata
* **Description:** 🛡️ A complete desktop Network Packet Analyzer in Python using Tkinter & Scapy. Features an educational protocol hub, dark theme Matplotlib statistics, and ReportLab PDF compilers.
* **Topics/Keywords:** `cybersecurity`, `network-security`, `packet-analyzer`, `scapy`, `tkinter`, `portfolio`, `data-visualization`, `packet-sniffer`, `education`, `python-gui`, `prodigy-infotech`

### LinkedIn Post Template
```text
🚀 Thrilled to share Task-05 of my Cybersecurity Internship at Prodigy InfoTech!

I have built a complete, production-grade Desktop Network Packet Analyzer using Python, Tkinter, Scapy, Matplotlib, and ReportLab. 

This desktop application is designed as a secure, offline educational dashboard. It parses packet capture (PCAP) files in user-space, decodes headers layer-by-layer, and visualizes network activity metrics without requiring administrator privileges or active network sniffing.

Key Accomplishments:
🛡️ Custom Decapsulation Engine: Parses Ethernet, IP, TCP, UDP, and ICMP frames, auto-detecting DNS, HTTP, and HTTPS.
📊 Theme-Matched Dashboards: Integrates dark-theme Matplotlib vector charts showing protocol distributions, host metrics, and packet sizes.
🎓 Interactive Education Hub: Built-in networking concepts viewer showing active ASCII sequence diagrams for TCP handshakes, DNS lookups, and OSI layers.
⚡ Synthetic PCAP Generator: Programmatically writes standard PCAP traces for instant offline testing and teaching.
📄 PDF & CSV Exporters: Generates structured, styled reports using ReportLab's styling engines.

Check out the repository here: https://github.com/sachin-120/PRODIGY_CS_05_Network_Packet_Analyzer

Special thanks to Prodigy InfoTech for the stellar security engineering roadmap! 💻

#cybersecurity #networking #networksecurity #python #scapy #tkinter #datavisualization #informationsecurity #portfolio #prodigyinfotech
```

---

## 👤 Professional Author Profile

* **Developer:** Sachin (Sachin Sharma)
* **LinkedIn Profile:** [Sachin on LinkedIn](https://www.linkedin.com/in/sachin-santosh-sharma-b93345404/)
* **GitHub Profile:** [@sachin-120](https://github.com/sachin-120)
* **Project Repository:** [PRODIGY_CS_05_Network_Packet_Analyzer](https://github.com/sachin-120/PRODIGY_CS_05_Network_Packet_Analyzer)

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
