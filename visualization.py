import matplotlib
matplotlib.use("TkAgg")
import matplotlib.pyplot as plt
from matplotlib.figure import Figure

# Harmonious Dark Theme Styling Parameters
THEME_BG = "#1a1a1e"
THEME_FG = "#e1e1e6"
THEME_MUTED = "#8f8f9d"
GRID_COLOR = "#2d2d35"

COLOR_PALETTE = ["#00adb5", "#6c5ce7", "#ff7675", "#00b894", "#f1c40f", "#a29bfe", "#ff7675", "#7f8c8d"]

def apply_dark_theme(fig, ax):
    """Applies a premium, highly cohesive dark theme styling to a Matplotlib axis and figure."""
    fig.patch.set_facecolor(THEME_BG)
    ax.set_facecolor(THEME_BG)
    
    # Text and label colors
    ax.title.set_color(THEME_FG)
    ax.xaxis.label.set_color(THEME_FG)
    ax.yaxis.label.set_color(THEME_FG)
    ax.tick_params(colors=THEME_MUTED, which='both')
    
    # Spine (border) visibility
    for spine in ax.spines.values():
        spine.set_color(GRID_COLOR)
        spine.set_linewidth(1.2)
        
    ax.grid(True, color=GRID_COLOR, linestyle="--", alpha=0.5)

def create_protocol_pie_chart(stats):
    """Generates a styled Pie Chart illustrating the Protocol Distribution."""
    fig = Figure(figsize=(4.5, 3.2), dpi=100)
    ax = fig.add_subplot(111)
    
    proto_dist = stats.get_protocol_distribution()
    
    if not proto_dist:
        # Empty placeholder state
        fig.patch.set_facecolor(THEME_BG)
        ax.set_facecolor(THEME_BG)
        ax.text(0.5, 0.5, "No Data Available", color=THEME_MUTED, 
                ha='center', va='center', fontsize=12)
        ax.axis('off')
        return fig
        
    labels = [item[0] for item in proto_dist]
    sizes = [item[1] for item in proto_dist]
    
    # Custom color matching for slices
    colors = COLOR_PALETTE[:len(labels)]
    
    wedges, texts, autotexts = ax.pie(
        sizes, 
        labels=labels, 
        autopct='%1.1f%%',
        startangle=140, 
        colors=colors,
        textprops=dict(color=THEME_FG, fontsize=9),
        wedgeprops=dict(width=0.4, edgecolor=THEME_BG, linewidth=2)  # Elegant Donut shape
    )
    
    # Customize percentage texts inside wedges
    for autotext in autotexts:
        autotext.set_color(THEME_FG)
        autotext.set_fontsize(8)
        autotext.set_weight('bold')
        
    ax.title.set_text("Protocol Distribution")
    ax.title.set_color(THEME_FG)
    ax.title.set_fontsize(11)
    ax.title.set_weight('bold')
    
    fig.patch.set_facecolor(THEME_BG)
    return fig

def create_ip_traffic_bar_chart(stats):
    """Generates a horizontal Bar Chart showing top active IP speakers."""
    fig = Figure(figsize=(4.5, 3.2), dpi=100)
    ax = fig.add_subplot(111)
    
    top_ips = stats.get_top_source_ips(5)
    
    if not top_ips:
        fig.patch.set_facecolor(THEME_BG)
        ax.set_facecolor(THEME_BG)
        ax.text(0.5, 0.5, "No Data Available", color=THEME_MUTED, 
                ha='center', va='center', fontsize=12)
        ax.axis('off')
        return fig
        
    ips = [item[0] for item in top_ips]
    counts = [item[1] for item in top_ips]
    
    # Reversing for top-down descending layout
    ips.reverse()
    counts.reverse()
    
    bars = ax.barh(ips, counts, color="#6c5ce7", edgecolor=THEME_BG, height=0.6)
    
    # Add counts to the right of bars
    for bar in bars:
        width = bar.get_width()
        ax.text(
            width + max(1, int(width * 0.05)), 
            bar.get_y() + bar.get_height()/2, 
            f'{int(width)}', 
            va='center', 
            ha='left', 
            color=THEME_FG, 
            fontsize=8, 
            weight='bold'
        )
        
    ax.set_title("Top Talkers (Source IPs)", fontsize=11, fontweight='bold', pad=10)
    apply_dark_theme(fig, ax)
    
    # Clean visual margins
    ax.set_xlabel("Packet Count", fontsize=9)
    ax.spines['top'].set_visible(False)
    ax.spines['right'].set_visible(False)
    
    return fig

def create_packet_size_chart(stats):
    """Generates a Bar Chart representing the distribution of packet sizes."""
    fig = Figure(figsize=(4.5, 3.2), dpi=100)
    ax = fig.add_subplot(111)
    
    categories = list(stats.size_categories.keys())
    counts = list(stats.size_categories.values())
    
    if stats.total_packets == 0:
        fig.patch.set_facecolor(THEME_BG)
        ax.set_facecolor(THEME_BG)
        ax.text(0.5, 0.5, "No Data Available", color=THEME_MUTED, 
                ha='center', va='center', fontsize=12)
        ax.axis('off')
        return fig
        
    bars = ax.bar(categories, counts, color="#00adb5", edgecolor=THEME_BG, width=0.5)
    
    # Add packet counts on top of bars
    for bar in bars:
        height = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width()/2.,
            height + max(0.2, int(height * 0.02)),
            f'{int(height)}',
            ha='center', 
            va='bottom', 
            color=THEME_FG, 
            fontsize=8, 
            weight='bold'
        )

    ax.set_title("Packet Size Distribution", fontsize=11, fontweight='bold', pad=10)
    apply_dark_theme(fig, ax)
    
    # Wrap x-labels nicely
    ax.set_xticklabels(["Small\n(<64B)", "Medium\n(64-512B)", "Large\n(512-1.5KB)", "Jumbo\n(>1.5KB)"], fontsize=8)
    ax.set_ylabel("Packet Count", fontsize=9)
    ax.spines['top'].set_visible(False)
    ax.spines['right'].set_visible(False)
    
    return fig
