import argparse
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

from mac_vendor_lookup import MacLookup, VendorNotFoundError
from scapy.all import ARP, Ether, conf, srp

# Default Configuration
DEFAULT_SUBNET = "192.168.1.0/24"
DEFAULT_INTERVAL = 60
ALERT_COOLDOWN_SECONDS = 900  # Re-alert on the same MAC after 15 mins if still unknown

RAW_TRUSTED_DEVICES = {
    "aa:bb:cc:dd:ee:ff": "Gateway Router",
    "11:22:33:44:55:66": "Admin Laptop",
}
TRUSTED_DEVICES = {mac.lower(): label for mac, label in RAW_TRUSTED_DEVICES.items()}


def setup_logger(log_file: str | None) -> logging.Logger:
    logger = logging.getLogger("net_monitor")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def init_mac_lookup(logger: logging.Logger, update_vendors: bool = False) -> MacLookup | None:
    """Initialize the MAC vendor database safely."""
    try:
        lookup = MacLookup()
        if update_vendors:
            logger.info("Updating MAC vendor OUI database...")
            lookup.update_vendors()
        return lookup
    except Exception as exc:
        logger.warning("Could not initialize MAC vendor database: %s", exc)
        return None


def get_vendor(mac: str, mac_lookup: MacLookup | None) -> str:
    """Fetch vendor name safely without raising on unknown MACs."""
    if not mac_lookup:
        return "Unknown Vendor"
    try:
        return mac_lookup.lookup(mac)
    except (VendorNotFoundError, Exception):
        return "Unknown Vendor"


def scan_network(subnet: str, iface: str | None = None, timeout: int = 2) -> list[dict[str, str]]:
    """Send ARP requests across the subnet and return deduplicated active devices."""
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
    answered, _ = srp(packet, timeout=timeout, inter=0.05, iface=iface, verbose=False)

    seen_macs: dict[str, dict[str, str]] = {}
    for _, received in answered:
        mac = received.hwsrc.lower()
        ip = received.psrc
        # Keep the first observed IP per MAC in a scan pass
        if mac not in seen_macs:
            seen_macs[mac] = {"ip": ip, "mac": mac}

    return list(seen_macs.values())


def append_alert_record(alert_path: Path, payload: dict) -> None:
    alert_path.parent.mkdir(parents=True, exist_ok=True)
    with alert_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload) + "\n")


def monitor_network(
    subnet: str,
    interval: int,
    iface: str | None,
    log_file: str | None,
    alerts_jsonl: str | None,
    update_vendors: bool,
) -> None:
    logger = setup_logger(log_file)
    conf.verb = 0

    mac_lookup = init_mac_lookup(logger, update_vendors=update_vendors)
    alert_history: dict[str, tuple[float, str]] = {}  # mac -> (last_alert_ts, last_ip)
    alert_file_path = Path(alerts_jsonl) if alerts_jsonl else None

    logger.info("Starting Network Rogue Device Monitor on %s (interval=%ss). Press Ctrl+C to stop.", subnet, interval)

    while True:
        devices = scan_network(subnet=subnet, iface=iface)
        logger.info("Scan complete: found %d active device(s).", len(devices))

        now = time.monotonic()

        for device in devices:
            mac = device["mac"]
            ip = device["ip"]
            vendor = get_vendor(mac, mac_lookup)

            if mac in TRUSTED_DEVICES:
                logger.debug("Trusted: %s (%s) - %s [%s]", ip, mac, TRUSTED_DEVICES[mac], vendor)
                continue

            prev = alert_history.get(mac)
            ip_changed = prev is not None and prev[1] != ip
            cooldown_expired = prev is None or (now - prev[0]) >= ALERT_COOLDOWN_SECONDS

            if ip_changed or cooldown_expired:
                reason = "IP changed" if ip_changed else "New/unseen device"
                logger.warning(
                    "ALERT (%s): Unknown device | IP=%s | MAC=%s | Vendor=%s",
                    reason,
                    ip,
                    mac,
                    vendor,
                )
                alert_history[mac] = (now, ip)

                if alert_file_path:
                    append_alert_record(
                        alert_file_path,
                        {
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "reason": reason,
                            "subnet": subnet,
                            "ip": ip,
                            "mac": mac,
                            "vendor": vendor,
                        },
                    )

        time.sleep(interval)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Monitor a local subnet for unknown devices via ARP.")
    parser.add_argument("--subnet", default=DEFAULT_SUBNET, help="Target CIDR subnet (default: %(default)s)")
    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, help="Seconds between scans (default: %(default)s)")
    parser.add_argument("--iface", default=None, help="Network interface name (optional)")
    parser.add_argument("--log-file", default=None, help="Path to write human-readable logs (optional)")
    parser.add_argument("--alerts-jsonl", default=None, help="Path to append structured alert events in JSONL (optional)")
    parser.add_argument("--update-vendors", action="store_true", help="Refresh MAC vendor OUI cache on startup")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    try:
        monitor_network(
            subnet=args.subnet,
            interval=args.interval,
            iface=args.iface,
            log_file=args.log_file,
            alerts_jsonl=args.alerts_jsonl,
            update_vendors=args.update_vendors,
        )
    except KeyboardInterrupt:
        print("\n[!] Monitoring stopped by user.")
