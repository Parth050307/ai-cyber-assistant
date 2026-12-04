
import re
import ipaddress


def extract_ip_addresses(log_line):
    """Find valid IPv4 addresses in one log line."""
    candidates = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", log_line)

    valid_ips = []

    for candidate in candidates:
        try:
            ipaddress.IPv4Address(candidate)
            valid_ips.append(candidate)
        except ipaddress.AddressValueError:
            pass

    return valid_ips


def analyze_log(log_text):
    lines = log_text.splitlines()

    failed_by_ip = {}
    successful_after_failures = set()
    total_failed = 0
    total_successful = 0
    unknown_ip_failures = 0

    for line in lines:
        line_lower = line.lower()
        ips = extract_ip_addresses(line)

        is_failed = any(
            phrase in line_lower
            for phrase in [
                "failed login",
                "login failed",
                "failed password",
                "authentication failure",
                "invalid password"
            ]
        )

        is_successful = any(
            phrase in line_lower
            for phrase in [
                "successful login",
                "login successful",
                "accepted password",
                "user logged in"
            ]
        )

        if is_failed:
            total_failed += 1

            if ips:
                for ip in ips:
                    failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1
            else:
                unknown_ip_failures += 1

        elif is_successful:
            total_successful += 1

            for ip in ips:
                if failed_by_ip.get(ip, 0) >= 3:
                    successful_after_failures.add(ip)

    suspicious_ips = [
        ip for ip, count in failed_by_ip.items()
        if count >= 3
    ]

    severity = "Low"
    detection_basis = "No suspicious login pattern detected"

    if successful_after_failures:
        severity = "High"
        detection_basis = (
            "Three or more failed attempts followed by a successful "
            "login from the same IP address"
        )

        risk = "Possible account compromise after repeated login attempts"

        explanation = (
            "The logs show repeated failed login attempts followed by "
            "a successful login from the same IP address. This pattern "
            "may indicate a brute-force attempt that eventually succeeded."
        )

        actions = [
            "Verify whether the successful login was authorized.",
            "Review the affected account for unusual activity.",
            "If the login is unauthorized, reset the account password.",
            "Revoke unknown active sessions and enable multi-factor authentication.",
            "Investigate and consider blocking the suspicious IP address."
        ]

    elif suspicious_ips:
        severity = "Medium"
        detection_basis = (
            "Three or more failed login attempts detected from the same IP"
        )

        risk = "Possible brute-force login attempt"

        explanation = (
            "The logs contain repeated failed login attempts from "
            "the following IP address(es): "
            + ", ".join(suspicious_ips)
            + ". This pattern may indicate someone repeatedly trying "
            "to guess an account password."
        )

        actions = [
            "Review the source IP address and affected account.",
            "Check whether the attempts were expected.",
            "Enable multi-factor authentication.",
            "Monitor for further login attempts.",
            "Consider rate-limiting repeated login attempts."
        ]

    elif total_failed > 0:
        severity = "Low"
        detection_basis = "Failed login activity detected"

        risk = "Unsuccessful login attempts detected"

        explanation = (
            f"The logs contain {total_failed} failed login attempt(s). "
            "There is not enough evidence in these logs to identify "
            "a repeated-attempt pattern."
        )

        actions = [
            "Check whether the failed attempts were expected.",
            "Review available source IP addresses.",
            "Monitor the account for additional suspicious activity.",
            "Enable multi-factor authentication."
        ]

    else:
        risk = "No recognized suspicious login activity"

        explanation = (
            "The logs did not contain any of the login patterns "
            "currently recognized by this analyzer."
        )

        actions = [
            "Continue monitoring the system.",
            "Review additional logs if suspicious activity is suspected."
        ]

    if total_successful > 0:
        explanation += (
            f" The logs also contain {total_successful} "
            "successful login event(s)."
        )

    if unknown_ip_failures > 0:
        explanation += (
            f" Source IP information was unavailable for "
            f"{unknown_ip_failures} failed attempt(s)."
        )

    explanation += (
        f" Total failed attempts: {total_failed}. "
        f"Total successful login events: {total_successful}."
    )

    return risk, severity, detection_basis, explanation, actions


if __name__ == "__main__":
    test_log = """
    Failed login detected from 192.168.1.50
    Failed login detected from 192.168.1.50
    Failed login detected from 192.168.1.50
    Successful login detected from 192.168.1.50
    """

    result = analyze_log(test_log)

    print("\n===== LOG ANALYSIS =====")
    print("Risk:", result[0])
    print("Severity:", result[1])
    print("Detection basis:", result[2])
    print("Explanation:", result[3])
    print("Recommended actions:")

    for action in result[4]:
        print("-", action)
