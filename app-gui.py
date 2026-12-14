import customtkinter as ctk
import threading
import queue
import time
import json
import os
from collections import defaultdict, deque

# Scapy is optional. Without it, the app runs in demonstration mode.
try:
    from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


CONFIG_FILE = "config.json"


class ThreatDetectorApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("NetGuard | Home Network Threat Detector")
        self.geometry("1180x760")
        self.minsize(900, 600)

        ctk.set_appearance_mode("System")
        ctk.set_default_color_theme("blue")

        self.is_monitoring = False
        self.event_queue = queue.Queue()
        self.config_data = self.load_config()

        self.packet_counts = defaultdict(int)
        self.port_history = defaultdict(lambda: deque())
        self.alert_count = 0
        self.packet_total = 0
        self.dns_total = 0

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        self.build_sidebar()
        self.build_pages()
        self.show_page("dashboard")

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(150, self.process_events)

    # ---------------- CONFIGURATION ----------------

    def load_config(self):
        defaults = {"interface": "", "threshold": 50}
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, "r", encoding="utf-8") as file:
                    saved = json.load(file)
                defaults.update(saved)
            except (OSError, json.JSONDecodeError):
                pass
        return defaults

    def save_config(self, show_message=True):
        try:
            threshold = int(self.threshold_entry.get())
            if threshold < 1:
                raise ValueError("Threshold must be greater than zero.")

            self.config_data = {
                "interface": self.interface_entry.get().strip(),
                "threshold": threshold
            }
            with open(CONFIG_FILE, "w", encoding="utf-8") as file:
                json.dump(self.config_data, file, indent=4)

            if show_message:
                self.add_log("[INFO] Configuration saved.")
                self.config_status.configure(
                    text="Configuration saved successfully.",
                    text_color="#16a34a"
                )
        except ValueError:
            self.config_status.configure(
                text="Enter a valid positive packet threshold.",
                text_color="#dc2626"
            )
        except OSError as error:
            self.config_status.configure(
                text=f"Could not save configuration: {error}",
                text_color="#dc2626"
            )

    # ---------------- MAIN LAYOUT ----------------

    def build_sidebar(self):
        self.sidebar = ctk.CTkFrame(self, width=220, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        self.sidebar.grid_rowconfigure(8, weight=1)

        ctk.CTkLabel(
            self.sidebar,
            text="🛡  NetGuard",
            font=ctk.CTkFont(size=23, weight="bold")
        ).grid(row=0, column=0, padx=18, pady=(25, 8), sticky="w")

        ctk.CTkLabel(
            self.sidebar,
            text="HOME NETWORK SECURITY",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=("gray40", "gray65")
        ).grid(row=1, column=0, padx=20, pady=(0, 25), sticky="w")

        navigation = [
            ("Dashboard", "dashboard"),
            ("Unknown Devices", "devices"),
            ("Traffic & Ports", "traffic"),
            ("DNS Monitor", "dns"),
            ("Alert History", "alerts"),
            ("Configuration", "config"),
        ]

        self.nav_buttons = {}
        for row, (label, page) in enumerate(navigation, start=2):
            button = ctk.CTkButton(
                self.sidebar,
                text=label,
                anchor="w",
                height=40,
                corner_radius=8,
                fg_color="transparent",
                text_color=("gray15", "gray90"),
                hover_color=("gray85", "gray25"),
                command=lambda p=page: self.show_page(p)
            )
            button.grid(row=row, column=0, padx=12, pady=4, sticky="ew")
            self.nav_buttons[page] = button

        self.sidebar_status = ctk.CTkLabel(
            self.sidebar,
            text="●  Monitoring stopped",
            text_color="#dc2626",
            font=ctk.CTkFont(size=12, weight="bold")
        )
        self.sidebar_status.grid(
            row=9, column=0, padx=16, pady=(10, 8), sticky="w"
        )

        self.appearance_menu = ctk.CTkOptionMenu(
            self.sidebar,
            values=["System", "Light", "Dark"],
            command=ctk.set_appearance_mode
        )
        self.appearance_menu.grid(
            row=10, column=0, padx=15, pady=(5, 20), sticky="ew"
        )

    def build_pages(self):
        self.content = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.content.grid(row=0, column=1, sticky="nsew", padx=22, pady=22)
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)

        self.pages = {}
        builders = {
            "dashboard": self.build_dashboard,
            "devices": self.build_devices,
            "traffic": self.build_traffic,
            "dns": self.build_dns,
            "alerts": self.build_alerts,
            "config": self.build_config,
        }

        for name, builder in builders.items():
            frame = ctk.CTkFrame(self.content, fg_color="transparent")
            frame.grid(row=0, column=0, sticky="nsew")
            self.pages[name] = frame
            builder(frame)

    def show_page(self, name):
        self.pages[name].tkraise()
        for page, button in self.nav_buttons.items():
            button.configure(
                fg_color=("gray82", "gray28") if page == name else "transparent"
            )
        if name == "alerts":
            self.refresh_alerts()

    def page_title(self, parent, title, subtitle=None):
        ctk.CTkLabel(
            parent, text=title,
            font=ctk.CTkFont(size=26, weight="bold")
        ).pack(anchor="w", pady=(0, 5))
        if subtitle:
            ctk.CTkLabel(
                parent, text=subtitle,
                font=ctk.CTkFont(size=13),
                text_color=("gray40", "gray65")
            ).pack(anchor="w", pady=(0, 18))

    # ---------------- DASHBOARD ----------------

    def build_dashboard(self, parent):
        self.page_title(
            parent,
            "Security Overview",
            "Monitor activity and review potential threats on your home network."
        )

        self.status_card = ctk.CTkFrame(
            parent, corner_radius=10, fg_color=("#dcfce7", "#14532d")
        )
        self.status_card.pack(fill="x", pady=(0, 18))

        self.status_label = ctk.CTkLabel(
            self.status_card,
            text="●  Monitoring stopped",
            text_color=("#166534", "#bbf7d0"),
            font=ctk.CTkFont(size=15, weight="bold")
        )
        self.status_label.pack(anchor="w", padx=18, pady=15)

        metrics = ctk.CTkFrame(parent, fg_color="transparent")
        metrics.pack(fill="x", pady=(0, 18))
        for col in range(3):
            metrics.grid_columnconfigure(col, weight=1)

        self.metric_values = {}
        for col, (key, title, value) in enumerate([
            ("packets", "Packets Observed", "0"),
            ("alerts", "Security Alerts", "0"),
            ("dns", "DNS Queries", "0"),
        ]):
            card = ctk.CTkFrame(metrics, corner_radius=10)
            card.grid(row=0, column=col, padx=(0 if col == 0 else 8, 0),
                      sticky="nsew")
            ctk.CTkLabel(
                card, text=title, font=ctk.CTkFont(size=12)
            ).pack(anchor="w", padx=15, pady=(13, 4))
            value_label = ctk.CTkLabel(
                card, text=value,
                font=ctk.CTkFont(size=25, weight="bold")
            )
            value_label.pack(anchor="w", padx=15, pady=(0, 13))
            self.metric_values[key] = value_label

        controls = ctk.CTkFrame(parent, fg_color="transparent")
        controls.pack(fill="x", pady=(0, 15))

        self.monitor_button = ctk.CTkButton(
            controls, text="Start Monitoring", height=38,
            command=self.toggle_monitoring
        )
        self.monitor_button.pack(side="left")

        self.engine_label = ctk.CTkLabel(
            controls,
            text=("Scapy engine available" if SCAPY_AVAILABLE
                  else "Simulation mode — Scapy not installed"),
            text_color=("#15803d" if SCAPY_AVAILABLE else "#b45309")
        )
        self.engine_label.pack(side="left", padx=14)

        ctk.CTkLabel(
            parent, text="Real-Time Event Stream",
            font=ctk.CTkFont(size=16, weight="bold")
        ).pack(anchor="w", pady=(5, 8))

        self.dashboard_log = ctk.CTkTextbox(parent, corner_radius=8)
        self.dashboard_log.pack(fill="both", expand=True)
        self.dashboard_log.insert(
            "end", "[INFO] NetGuard initialized.\n"
                   "[INFO] Configure your interface before starting capture.\n"
        )

    # ---------------- DEVICE VIEW ----------------

    def build_devices(self, parent):
        self.page_title(
            parent,
            "Unknown Device Detection",
            "Review discovered devices and identify MAC addresses that need investigation."
        )

        self.device_table = ctk.CTkTextbox(parent, corner_radius=8)
        self.device_table.pack(fill="both", expand=True)
        self.device_table.insert(
            "end",
            "IP ADDRESS       MAC ADDRESS          VENDOR             STATUS\n"
            + "-" * 82 + "\n"
            "192.168.1.1      00:11:22:33:44:55    Router/Gateway     Example\n"
            "192.168.1.15     AA:BB:CC:DD:EE:FF    Apple Inc.         Example\n"
            "192.168.1.42     DE:AD:BE:EF:12:34    Unknown            Review\n\n"
            "NOTE: These are sample records, not results from a live ARP scan.\n"
        )

        ctk.CTkButton(
            parent,
            text="Refresh Device View",
            command=lambda: self.add_log(
                "[NOTICE] Device view refreshed. Live ARP discovery is not yet implemented."
            )
        ).pack(anchor="e", pady=12)

    # ---------------- TRAFFIC VIEW ----------------

    def build_traffic(self, parent):
        self.page_title(
            parent,
            "Traffic & Port Monitoring",
            "Review packet-rate alerts and unusual network activity."
        )

        self.traffic_tabs = ctk.CTkTabview(parent)
        self.traffic_tabs.pack(fill="both", expand=True)

        self.port_log = self.traffic_tabs.add("Port Scanning Alerts")
        self.anomaly_log = self.traffic_tabs.add("Traffic Events")

        self.port_text = ctk.CTkTextbox(self.port_log)
        self.port_text.pack(fill="both", expand=True, padx=8, pady=8)
        self.port_text.insert(
            "end", "Port-scan alerts will appear here when detected.\n"
        )

        self.traffic_text = ctk.CTkTextbox(self.anomaly_log)
        self.traffic_text.pack(fill="both", expand=True, padx=8, pady=8)
        self.traffic_text.insert(
            "end", "Packet-rate and traffic events will appear here.\n"
        )

    # ---------------- DNS VIEW ----------------

    def build_dns(self, parent):
        self.page_title(
            parent,
            "DNS Query Monitor",
            "Observe DNS requests captured on the selected network interface."
        )

        self.dns_text = ctk.CTkTextbox(parent, corner_radius=8)
        self.dns_text.pack(fill="both", expand=True)
        self.dns_text.insert(
            "end",
            "TIME       SOURCE IP        REQUESTED DOMAIN                  STATUS\n"
            + "-" * 82 + "\n"
            "Waiting for DNS packets...\n"
        )

        ctk.CTkLabel(
            parent,
            text="DNS capture requires Scapy and permission to capture on the selected interface.",
            text_color=("gray40", "gray65")
        ).pack(anchor="w", pady=8)

    # ---------------- ALERT HISTORY ----------------

    def build_alerts(self, parent):
        self.page_title(
            parent,
            "Alert History",
            "Security events generated by the monitoring engine."
        )
        self.alert_text = ctk.CTkTextbox(parent, corner_radius=8)
        self.alert_text.pack(fill="both", expand=True)
        self.alert_records = []

    def refresh_alerts(self):
        self.alert_text.delete("1.0", "end")
        self.alert_text.insert(
            "end", "TIME       SEVERITY   SOURCE IP        DESCRIPTION\n"
                   + "-" * 82 + "\n"
        )
        for timestamp, severity, source, description in reversed(self.alert_records):
            self.alert_text.insert(
                "end",
                f"{timestamp:<10} {severity:<10} {source:<16} {description}\n"
            )

    # ---------------- CONFIGURATION ----------------

    def build_config(self, parent):
        self.page_title(
            parent,
            "Configuration",
            "Set the network interface and packet-rate alert threshold."
        )

        form = ctk.CTkFrame(parent, corner_radius=10)
        form.pack(fill="x", anchor="n", pady=10)

        ctk.CTkLabel(
            form, text="Network Interface",
            font=ctk.CTkFont(size=13, weight="bold")
        ).pack(anchor="w", padx=20, pady=(20, 5))

        self.interface_entry = ctk.CTkEntry(
            form, placeholder_text="Leave blank for Scapy default interface",
            width=350
        )
        self.interface_entry.pack(anchor="w", padx=20, pady=(0, 15))
        self.interface_entry.insert(0, str(self.config_data.get("interface", "")))

        ctk.CTkLabel(
            form, text="Packet Threshold (packets per second)",
            font=ctk.CTkFont(size=13, weight="bold")
        ).pack(anchor="w", padx=20, pady=(5, 5))

        self.threshold_entry = ctk.CTkEntry(form, width=180)
        self.threshold_entry.pack(anchor="w", padx=20, pady=(0, 18))
        self.threshold_entry.insert(0, str(self.config_data.get("threshold", 50)))

        ctk.CTkButton(
            form, text="Save Configuration",
            command=self.save_config
        ).pack(anchor="w", padx=20, pady=(0, 18))

        self.config_status = ctk.CTkLabel(form, text="")
        self.config_status.pack(anchor="w", padx=20, pady=(0, 15))

    # ---------------- MONITORING ENGINE ----------------

    def toggle_monitoring(self):
        if self.is_monitoring:
            self.is_monitoring = False
            self.monitor_button.configure(text="Start Monitoring")
            self.sidebar_status.configure(
                text="●  Monitoring stopped", text_color="#dc2626"
            )
            self.status_label.configure(
                text="●  Monitoring stopped",
                text_color=("#166534", "#bbf7d0")
            )
            self.add_log("[INFO] Monitoring stopped by user.")
            return

        self.save_config(show_message=False)
        try:
            threshold = int(self.config_data["threshold"])
            if threshold < 1:
                raise ValueError
        except (ValueError, KeyError):
            self.add_log("[ERROR] Invalid packet threshold. Check Configuration.")
            return

        self.is_monitoring = True
        self.monitor_button.configure(text="Stop Monitoring")
        self.sidebar_status.configure(
            text="●  Monitoring active", text_color="#16a34a"
        )
        self.status_label.configure(
            text="●  Monitoring active",
            text_color=("#166534", "#bbf7d0")
        )

        threading.Thread(target=self.run_detector, daemon=True).start()

    def run_detector(self):
        interface = self.config_data.get("interface") or None
        threshold = int(self.config_data.get("threshold", 50))

        self.event_queue.put((
            "log",
            f"[INFO] Monitoring started. Interface: {interface or 'default'}; "
            f"threshold: {threshold} packets/sec."
        ))

        if not SCAPY_AVAILABLE:
            self.event_queue.put((
                "log",
                "[NOTICE] Scapy is unavailable. Running in simulation mode; "
                "no live packets are being captured."
            ))
            while self.is_monitoring:
                self.event_queue.put((
                    "log",
                    f"[{time.strftime('%H:%M:%S')}] Simulation heartbeat."
                ))
                time.sleep(3)
            return

        while self.is_monitoring:
            try:
                sniff(
                    iface=interface,
                    prn=lambda packet: self.inspect_packet(packet, threshold),
                    store=False,
                    timeout=1
                )
            except Exception as error:
                self.event_queue.put((
                    "log",
                    f"[ERROR] Packet capture failed: {error}"
                ))
                self.event_queue.put((
                    "log",
                    "[NOTICE] Switching to simulation mode."
                ))
                while self.is_monitoring:
                    self.event_queue.put((
                        "log",
                        f"[{time.strftime('%H:%M:%S')}] Simulation heartbeat."
                    ))
                    time.sleep(3)
                break

    def inspect_packet(self, packet, threshold):
        if not self.is_monitoring or IP not in packet:
            return

        now = time.time()
        timestamp = time.strftime("%H:%M:%S")
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        self.event_queue.put(("packet", None))

        # Packet-rate threshold by source IP.
        second = int(now)
        key = (src_ip, second)
        self.packet_counts[key] += 1

        if self.packet_counts[key] == threshold + 1:
            self.event_queue.put((
                "alert",
                (timestamp, "HIGH", src_ip, "High packet rate detected")
            ))
            self.event_queue.put((
                "log",
                f"[{timestamp}] ALERT: High packet rate from {src_ip}"
            ))

        # Track unique destination ports in a short rolling window.
        if TCP in packet or UDP in packet:
            transport = packet[TCP] if TCP in packet else packet[UDP]
            dst_port = int(transport.dport)
            history = self.port_history[src_ip]
            history.append((now, dst_port))
            while history and now - history[0][0] > 10:
                history.popleft()

            unique_ports = {port for _, port in history}
            if len(unique_ports) >= 15 and len(unique_ports) == 15:
                self.event_queue.put((
                    "alert",
                    (timestamp, "MEDIUM", src_ip,
                     "Possible port sweep: 15 unique destination ports")
                ))
                self.event_queue.put((
                    "port",
                    f"[{timestamp}] Possible port sweep from {src_ip} "
                    f"({len(unique_ports)} destination ports in 10 seconds)"
                ))

        # DNS query visibility. This logs queries; it does not classify domains.
        if DNS in packet and packet[DNS].qd is not None:
            try:
                query = packet[DNS].qd
                if DNSQR in query:
                    domain = query[DNSQR].qname.decode(
                        "utf-8", errors="replace"
                    ).rstrip(".")
                    self.event_queue.put((
                        "dns",
                        f"{timestamp:<10} {src_ip:<16} {domain}"
                    ))
            except (AttributeError, UnicodeDecodeError):
                pass

    # ---------------- UI EVENT QUEUE ----------------

    def process_events(self):
        try:
            while True:
                event_type, payload = self.event_queue.get_nowait()

                if event_type == "log":
                    self.add_log(payload)
                elif event_type == "packet":
                    self.packet_total += 1
                    self.metric_values["packets"].configure(
                        text=str(self.packet_total)
                    )
                elif event_type == "alert":
                    self.alert_records.append(payload)
                    self.alert_count += 1
                    self.metric_values["alerts"].configure(
                        text=str(self.alert_count)
                    )
                    self.add_log(
                        f"[{payload[1]}] {payload[3]} — {payload[2]}"
                    )
                elif event_type == "dns":
                    self.dns_total += 1
                    self.metric_values["dns"].configure(
                        text=str(self.dns_total)
                    )
                    self.dns_text.insert("end", payload + "\n")
                    self.dns_text.see("end")
                elif event_type == "port":
                    self.port_text.insert("end", payload + "\n")
                    self.port_text.see("end")
                elif event_type == "traffic":
                    self.traffic_text.insert("end", payload + "\n")
                    self.traffic_text.see("end")

        except queue.Empty:
            pass

        if self.winfo_exists():
            self.after(150, self.process_events)

    def add_log(self, message):
        if hasattr(self, "dashboard_log"):
            self.dashboard_log.insert("end", message + "\n")
            self.dashboard_log.see("end")

    def on_close(self):
        self.is_monitoring = False
        self.destroy()


if __name__ == "__main__":
    app = ThreatDetectorApp()
    app.mainloop()
