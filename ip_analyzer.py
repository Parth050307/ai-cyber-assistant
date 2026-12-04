
import re
import ipaddress


def extract_ip_addresses(log_text):
    """Extract unique, valid IPv4 addresses from log text."""

    candidates = re.findall(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        log_text
    )

    valid_ips = []

    for candidate in candidates:
        try:
            address = ipaddress.ip_address(candidate)

            if address.version == 4 and candidate not in valid_ips:
                valid_ips.append(candidate)

        except ValueError:
            continue

    return valid_ips


def classify_ip(ip):
    """Classify an IP address using built-in network information."""

    address = ipaddress.ip_address(ip)

    if address.is_loopback:
        return "Loopback", "Used by a device to communicate with itself."

    elif address.is_link_local:
        return "Link-local", "Used for communication on a local network link."

    elif address.is_multicast:
        return "Multicast", "Used to send data to a group of devices."

    elif address.is_unspecified:
        return "Unspecified", "Represents an unspecified network address."

    elif address.is_reserved:
        return "Reserved", "Reserved for special networking purposes."

    elif address.is_private:
        return "Private", "Used within private networks; not publicly routable."

    elif address.is_global:
        return "Public", "Globally routable address; reputation is not yet verified."

    else:
        return "Special-purpose", "Not classified as a normal public address."


def analyze_ip_addresses(log_text):
    """Analyze IP addresses found in security logs."""

    ip_addresses = extract_ip_addresses(log_text)

    report = "\n===== IP ADDRESS INTELLIGENCE =====\n\n"

    if not ip_addresses:
        report += "No valid IPv4 addresses were found in the logs.\n"
        report += "\n===================================\n"
        return report

    public_count = 0
    private_count = 0

    report += f"Unique IP addresses found: {len(ip_addresses)}\n\n"

    for ip in ip_addresses:
        category, explanation = classify_ip(ip)

        report += f"IP Address: {ip}\n"
        report += f"Classification: {category}\n"
        report += f"Details: {explanation}\n"

        if category == "Public":
            public_count += 1
            report += "Next step: Check this address with a threat-intelligence service.\n"

        elif category == "Private":
            private_count += 1
            report += "Next step: Investigate the device or system on the local network.\n"

        report += "\n"

    report += "SUMMARY:\n"
    report += f"- Public IP addresses: {public_count}\n"
    report += f"- Private IP addresses: {private_count}\n"
    report += (
        "- This offline module classifies addresses only. "
        "It does not confirm whether an IP is malicious.\n"
    )

    report += "\n===================================\n"

    return report


if __name__ == "__main__":
    sample_logs = """
    Failed login detected from 192.168.1.50
    Failed login detected from 192.168.1.50
    Connection detected from 8.8.8.8
    Connection detected from 127.0.0.1
    """

    print(analyze_ip_addresses(sample_logs))

