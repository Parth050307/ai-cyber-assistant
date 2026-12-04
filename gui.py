
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import re

from agent_engine import run_agent


# ==========================================
# CONFIGURATION
# ==========================================

root = tk.Tk()
root.title("AI Cybersecurity Assistant")
root.geometry("1150x820")
root.minsize(900, 680)
root.configure(bg="#0b1220")

current_report = ""

BG = "#0b1220"
PANEL = "#172438"
CARD = "#1d2e45"
INPUT = "#24364d"
ACCENT = "#2696e8"
TEXT = "#f1f5f9"
MUTED = "#9aacc2"
GREEN = "#35c98b"
RED = "#ff6464"
YELLOW = "#f4bd50"


# ==========================================
# STYLING
# ==========================================

style = ttk.Style()
style.theme_use("clam")

style.configure(
    "TButton",
    font=("Segoe UI", 10, "bold"),
    padding=9
)

style.configure(
    "TEntry",
    padding=8
)

style.configure(
    "Vertical.TScrollbar",
    background=CARD,
    troughcolor=BG
)


# ==========================================
# HEADER
# ==========================================

header = tk.Frame(root, bg=BG)
header.pack(fill="x", padx=25, pady=(20, 12))

tk.Label(
    header,
    text="AI CYBERSECURITY ASSISTANT",
    font=("Segoe UI", 23, "bold"),
    fg=TEXT,
    bg=BG
).pack(anchor="w")

tk.Label(
    header,
    text="AGENTIC SECURITY MONITORING AND INCIDENT ASSESSMENT",
    font=("Segoe UI", 9, "bold"),
    fg=ACCENT,
    bg=BG
).pack(anchor="w", pady=(5, 0))


# ==========================================
# SYSTEM STATUS
# ==========================================

status_frame = tk.Frame(root, bg=PANEL)
status_frame.pack(fill="x", padx=25, pady=8)

tk.Label(
    status_frame,
    text="SYSTEM STATUS",
    font=("Segoe UI", 9, "bold"),
    fg=MUTED,
    bg=PANEL
).pack(side="left", padx=15, pady=12)

status_label = tk.Label(
    status_frame,
    text="READY | OFFLINE DEMO MODE",
    font=("Segoe UI", 9, "bold"),
    fg=GREEN,
    bg=PANEL
)
status_label.pack(side="left", padx=5)


# ==========================================
# INCIDENT INPUT
# ==========================================

input_panel = tk.Frame(root, bg=PANEL)
input_panel.pack(fill="x", padx=25, pady=10)

tk.Label(
    input_panel,
    text="SECURITY INCIDENT DESCRIPTION",
    font=("Segoe UI", 10, "bold"),
    fg=TEXT,
    bg=PANEL
).pack(anchor="w", padx=16, pady=(14, 7))

incident_box = tk.Text(
    input_panel,
    height=3,
    font=("Segoe UI", 10),
    bg=INPUT,
    fg=TEXT,
    insertbackground=TEXT,
    relief="flat",
    wrap="word",
    padx=10,
    pady=10
)
incident_box.pack(fill="x", padx=16, pady=(0, 12))

tk.Label(
    input_panel,
    text="SECURITY LOG FILE (OPTIONAL)",
    font=("Segoe UI", 10, "bold"),
    fg=TEXT,
    bg=PANEL
).pack(anchor="w", padx=16, pady=(0, 7))

file_frame = tk.Frame(input_panel, bg=PANEL)
file_frame.pack(fill="x", padx=16, pady=(0, 15))

log_path = tk.StringVar()

file_entry = ttk.Entry(
    file_frame,
    textvariable=log_path
)
file_entry.pack(
    side="left",
    fill="x",
    expand=True,
    padx=(0, 10)
)


def browse_file():

    filename = filedialog.askopenfilename(
        title="Select Security Log",
        filetypes=[
            ("Log and text files", "*.log *.txt"),
            ("All files", "*.*")
        ]
    )

    if filename:
        log_path.set(filename)


ttk.Button(
    file_frame,
    text="BROWSE FILE",
    command=browse_file
).pack(side="right")


# ==========================================
# OVERALL RISK INDICATOR
# ==========================================

risk_panel = tk.Frame(root, bg=PANEL)
risk_panel.pack(fill="x", padx=25, pady=8)

tk.Label(
    risk_panel,
    text="OVERALL SECURITY RISK",
    font=("Segoe UI", 10, "bold"),
    fg=TEXT,
    bg=PANEL
).pack(side="left", padx=15, pady=13)

risk_label = tk.Label(
    risk_panel,
    text="NOT ASSESSED",
    font=("Segoe UI", 11, "bold"),
    fg=MUTED,
    bg=CARD,
    padx=15,
    pady=7
)
risk_label.pack(side="left", padx=10, pady=8)


# ==========================================
# ANALYZER CARDS
# ==========================================

cards_frame = tk.Frame(root, bg=BG)
cards_frame.pack(fill="x", padx=25, pady=10)


def create_analyzer_card(parent, title):

    card = tk.Frame(
        parent,
        bg=CARD,
        highlightbackground="#30445e",
        highlightthickness=1
    )

    card.pack(
        side="left",
        fill="both",
        expand=True,
        padx=5
    )

    tk.Label(
        card,
        text=title,
        font=("Segoe UI", 10, "bold"),
        fg=TEXT,
        bg=CARD
    ).pack(pady=(13, 5))

    result = tk.Label(
        card,
        text="NOT RUN",
        font=("Segoe UI", 9, "bold"),
        fg=MUTED,
        bg=CARD
    )

    result.pack(pady=(0, 13))

    return result


threat_status = create_analyzer_card(
    cards_frame,
    "THREAT ANALYZER"
)

log_status = create_analyzer_card(
    cards_frame,
    "LOG ANALYZER"
)

ip_status = create_analyzer_card(
    cards_frame,
    "IP INTELLIGENCE"
)


# ==========================================
# CONTROL BUTTONS
# IMPORTANT: BUTTONS ARE PACKED BEFORE
# THE EXPANDING REPORT PANEL.
# ==========================================

button_frame = tk.Frame(root, bg=BG)
button_frame.pack(
    fill="x",
    padx=25,
    pady=8
)


# ==========================================
# REPORT PANEL
# ==========================================

report_panel = tk.Frame(root, bg=PANEL)
report_panel.pack(
    fill="both",
    expand=True,
    padx=25,
    pady=(8, 15)
)

tk.Label(
    report_panel,
    text="SECURITY ASSESSMENT REPORT",
    font=("Segoe UI", 11, "bold"),
    fg=TEXT,
    bg=PANEL
).pack(anchor="w", padx=15, pady=12)

output_frame = tk.Frame(report_panel, bg=PANEL)
output_frame.pack(
    fill="both",
    expand=True,
    padx=15,
    pady=(0, 15)
)

output_box = tk.Text(
    output_frame,
    font=("Consolas", 9),
    bg="#080f1b",
    fg="#dce7f5",
    insertbackground=TEXT,
    relief="flat",
    wrap="word",
    padx=13,
    pady=13,
    state="disabled"
)

scrollbar = ttk.Scrollbar(
    output_frame,
    orient="vertical",
    command=output_box.yview
)

output_box.configure(
    yscrollcommand=scrollbar.set
)

output_box.pack(
    side="left",
    fill="both",
    expand=True
)

scrollbar.pack(side="right", fill="y")


# ==========================================
# DISPLAY REPORT
# ==========================================

def display_report(report):

    output_box.config(state="normal")

    output_box.delete("1.0", "end")

    output_box.insert("1.0", report)

    output_box.config(state="disabled")

    output_box.see("1.0")


# ==========================================
# UPDATE ANALYZER CARDS
# ==========================================

def update_card(label, report, tool_name):

    if f"[{tool_name}]" in report:

        label.config(
            text="COMPLETED",
            fg=GREEN
        )

    elif f"{tool_name} skipped" in report:

        label.config(
            text="SKIPPED",
            fg=YELLOW
        )

    elif tool_name == "Log Analyzer" and "Log Analyzer:" in report:

        label.config(
            text="CHECK INPUT",
            fg=YELLOW
        )

    else:

        label.config(
            text="NOT RUN",
            fg=MUTED
        )


# ==========================================
# UPDATE OVERALL RISK
# ==========================================

def update_risk(report):

    match = re.search(
        r"Overall Severity:\s*(Low|Medium|High|Critical)",
        report,
        re.IGNORECASE
    )

    if not match:

        risk_label.config(
            text="NOT DETERMINED",
            fg=MUTED
        )

        return

    severity = match.group(1).capitalize()

    colors = {
        "Low": GREEN,
        "Medium": YELLOW,
        "High": "#ff914d",
        "Critical": RED
    }

    risk_label.config(
        text=severity.upper(),
        fg=colors[severity]
    )


# ==========================================
# RUN SECURITY ASSESSMENT
# ==========================================

def analyze_security():

    global current_report

    incident = incident_box.get(
        "1.0",
        "end"
    ).strip()

    selected_file = log_path.get().strip()

    if not incident and not selected_file:

        messagebox.showwarning(
            "Missing Input",
            "Enter an incident description or select a log file."
        )

        return

    status_label.config(
        text="ANALYSIS IN PROGRESS...",
        fg=YELLOW
    )

    root.update_idletasks()

    try:

        current_report = run_agent(
            incident=incident,
            log_file_path=selected_file
        )

        display_report(current_report)

        update_risk(current_report)

        update_card(
            threat_status,
            current_report,
            "Threat Analyzer"
        )

        update_card(
            log_status,
            current_report,
            "Log Analyzer"
        )

        update_card(
            ip_status,
            current_report,
            "IP Intelligence Analyzer"
        )

        status_label.config(
            text="ASSESSMENT COMPLETED | DEMO MODE",
            fg=GREEN
        )

    except Exception as error:

        current_report = ""

        display_report(
            "An unexpected error occurred:\n\n"
            + str(error)
        )

        status_label.config(
            text="ANALYSIS ERROR",
            fg=RED
        )

        messagebox.showerror(
            "Analysis Error",
            str(error)
        )


# ==========================================
# SAVE REPORT
# ==========================================

def save_report():

    if not current_report:

        messagebox.showwarning(
            "No Report",
            "Run an assessment before saving."
        )

        return

    filename = filedialog.asksaveasfilename(
        title="Save Security Report",
        defaultextension=".txt",
        filetypes=[
            ("Text files", "*.txt"),
            ("All files", "*.*")
        ],
        initialfile="Security_Assessment_Report.txt"
    )

    if not filename:
        return

    try:

        with open(
            filename,
            "w",
            encoding="utf-8"
        ) as file:

            file.write(current_report)

        messagebox.showinfo(
            "Success",
            "Security report saved successfully."
        )

    except OSError as error:

        messagebox.showerror(
            "Save Error",
            str(error)
        )


# ==========================================
# CLEAR DASHBOARD
# ==========================================

def clear_all():

    global current_report

    incident_box.delete("1.0", "end")

    log_path.set("")

    current_report = ""

    display_report(
        "AI CYBERSECURITY ASSISTANT\n\n"
        "Welcome to the security monitoring dashboard.\n\n"
        "Enter an incident description or select a security log.\n"
        "Click RUN ASSESSMENT to begin.\n\n"
        "AVAILABLE ANALYZERS:\n"
        "1. Threat Analyzer\n"
        "2. Security Log Analyzer\n"
        "3. IP Intelligence Analyzer\n\n"
        "System Mode: Offline Demo Mode\n"
    )

    risk_label.config(
        text="NOT ASSESSED",
        fg=MUTED
    )

    for label in [
        threat_status,
        log_status,
        ip_status
    ]:

        label.config(
            text="NOT RUN",
            fg=MUTED
        )

    status_label.config(
        text="READY | OFFLINE DEMO MODE",
        fg=GREEN
    )


# ==========================================
# BUTTONS
# ==========================================

ttk.Button(
    button_frame,
    text="CLEAR",
    command=clear_all
).pack(side="right", padx=5)

ttk.Button(
    button_frame,
    text="SAVE REPORT",
    command=save_report
).pack(side="right", padx=5)

ttk.Button(
    button_frame,
    text="RUN ASSESSMENT",
    command=analyze_security
).pack(side="right", padx=5)


# ==========================================
# START APPLICATION
# ==========================================

clear_all()

root.mainloop()
