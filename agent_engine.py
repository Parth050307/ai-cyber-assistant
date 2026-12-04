
from pathlib import Path
import re

from analyzer import analyze_cybersecurity_question
from log_analyzer import analyze_log
from ip_analyzer import analyze_ip_addresses, extract_ip_addresses


def is_ip_only_input(text):
    ips = extract_ip_addresses(text)

    if not ips:
        return False

    remaining = text

    for ip in ips:
        remaining = remaining.replace(ip, " ")

    allowed_words = {
        "check", "analyze", "analyse", "ip",
        "address", "addresses", "please",
        "this", "these", "the"
    }

    words = re.findall(r"[a-zA-Z]+", remaining.lower())

    return all(word in allowed_words for word in words)


def deduplicate_actions(actions):
    """Remove duplicate recommendations while preserving distinct actions."""

    unique_actions = []
    seen_keys = set()

    for action in actions:

        normalized = re.sub(
            r"[^a-z0-9]+", " ", action.lower()
        ).strip()

        # Group password change/reset recommendations.
        if (
            "password" in normalized
            and "reused" not in normalized
            and any(
                word in normalized
                for word in ["change", "reset", "update"]
            )
        ):
            key = "change_affected_password"

        # Group MFA recommendations.
        elif (
            ("multi factor" in normalized or "mfa" in normalized)
            and not any(
                word in normalized
                for word in ["session", "revoke", "sign out"]
            )
        ):
            key = "enable_mfa"

        # Group active-session security recommendations.
        elif (
            any(word in normalized for word in [
                "session", "sign out", "log out"
            ])
            and any(word in normalized for word in [
                "revoke", "unknown", "unfamiliar",
                "active", "sign out"
            ])
        ):
            key = "secure_active_sessions"

        else:
            key = normalized

        if key not in seen_keys:
            seen_keys.add(key)
            unique_actions.append(action)

    return unique_actions


def prioritize_actions(actions):

    immediate = []
    short_term = []
    preventive = []

    for action in actions:

        action_lower = action.lower()

        if any(word in action_lower for word in [
            "immediately",
            "do not",
            "disconnect",
            "enable multi-factor",
            "enable mfa",
            "change the affected",
            "reset the account",
            "preserve evidence",
            "avoid opening"
        ]):
            immediate.append(action)

        elif any(word in action_lower for word in [
            "review",
            "revoke",
            "verify",
            "investigate",
            "report",
            "check",
            "scan",
            "contact"
        ]):
            short_term.append(action)

        else:
            preventive.append(action)

    return immediate, short_term, preventive


def run_agent(incident="", log_file_path=""):

    results = []
    errors = []
    plan = []
    ip_text_parts = []
    combined_actions = []

    incident = incident.strip()
    log_file_path = log_file_path.strip().strip('"').strip("'")

    # STEP 1: Analyze incident description.

    if incident:

        if is_ip_only_input(incident):

            plan.append(
                "Threat Analyzer skipped: input contains only IP information."
            )

        else:

            plan.append(
                "Threat Analyzer selected: incident description provided."
            )

            result = analyze_cybersecurity_question(incident)

            results.append({
                "tool": "Threat Analyzer",
                "result": result
            })

        ip_text_parts.append(incident)

    # STEP 2: Analyze security log file.

    if log_file_path:

        path = Path(log_file_path)

        if path.suffix.lower() not in [".log", ".txt"]:

            errors.append(
                "Only .log and .txt files are supported."
            )

        elif not path.is_file():

            errors.append(
                f"Log file not found: {path}"
            )

        else:

            try:

                log_text = path.read_text(
                    encoding="utf-8",
                    errors="replace"
                )

                if not log_text.strip():

                    errors.append("The selected log file is empty.")

                else:

                    plan.append(
                        "Log Analyzer selected: security log file provided."
                    )

                    result = analyze_log(log_text)

                    results.append({
                        "tool": "Log Analyzer",
                        "result": result
                    })

                    ip_text_parts.append(log_text)

            except OSError as error:

                errors.append(
                    f"Could not read log file: {error}"
                )

    # STEP 3: Discover and classify IP addresses.

    combined_ip_text = "\n".join(ip_text_parts)

    found_ips = extract_ip_addresses(combined_ip_text)

    ip_report = None

    if found_ips:

        plan.append(
            "IP Intelligence Analyzer selected: IP addresses discovered."
        )

        ip_report = analyze_ip_addresses(combined_ip_text)

    else:

        plan.append(
            "IP Intelligence Analyzer skipped: no valid IPv4 addresses found."
        )

    # STEP 4: Prepare report.

    report = "\n========================================\n"
    report += "       SECURITY INCIDENT REPORT\n"
    report += "========================================\n"

    # 1. Agent decision plan.

    report += "\n1. AGENT DECISION PLAN\n"

    for step in plan:
        report += f"- {step}\n"

    # 2. Incident summary.

    report += "\n2. INCIDENT SUMMARY\n"

    if incident:
        report += f"User description: {incident}\n"
    else:
        report += "No incident description was supplied.\n"

    if log_file_path:
        report += f"Log file: {log_file_path}\n"

    if results:
        report += (
            "The supplied information was processed by the selected "
            "security analysis tools. Findings are listed below.\n"
        )

    elif ip_report:
        report += (
            "IP address classification was performed. "
            "No incident severity was assigned.\n"
        )

    else:
        report += "No analysis results were generated.\n"

    # 3. Analysis findings and evidence.

    report += "\n3. ANALYSIS FINDINGS AND EVIDENCE\n"

    for item in results:

        risk, severity, basis, explanation, actions = item["result"]

        report += f"\n[{item['tool']}]\n"
        report += f"Finding: {risk}\n"
        report += f"Severity: {severity}\n"
        report += f"Evidence basis: {basis}\n"
        report += f"Explanation: {explanation}\n"

        combined_actions.extend(actions)

    if ip_report:

        report += "\n[IP Intelligence Analyzer]\n"
        report += ip_report

    # 4. Overall risk assessment.

    severity_levels = {
        "Low": 1,
        "Medium": 2,
        "High": 3,
        "Critical": 4
    }

    report += "\n4. OVERALL RISK ASSESSMENT\n"

    if results:

        overall_severity = max(
            (item["result"][1] for item in results),
            key=lambda level: severity_levels.get(level, 0)
        )

        report += f"Overall Severity: {overall_severity}\n"

        report += (
            "The overall severity is based on the highest severity "
            "returned by the Threat Analyzer and Log Analyzer.\n"
        )

    elif ip_report:

        report += "Overall Severity: Not determined\n"

        report += (
            "IP classification alone does not establish whether "
            "an address is malicious.\n"
        )

    else:

        report += "Overall Severity: Not determined\n"

    # 5. Deduplicate and prioritize recommendations.

    combined_actions = deduplicate_actions(combined_actions)

    immediate, short_term, preventive = prioritize_actions(
        combined_actions
    )

    report += "\n5. PRIORITIZED RESPONSE PLAN\n"

    report += "\nIMMEDIATE ACTIONS:\n"

    if immediate:
        for action in immediate:
            report += f"- {action}\n"
    else:
        report += "- No immediate action identified by the current rules.\n"

    report += "\nSHORT-TERM ACTIONS:\n"

    if short_term:
        for action in short_term:
            report += f"- {action}\n"
    else:
        report += "- No additional short-term action identified.\n"

    report += "\nPREVENTIVE ACTIONS:\n"

    if preventive:
        for action in preventive:
            report += f"- {action}\n"
    else:
        report += "- No additional preventive action identified.\n"

    # 6. Tool errors (only when present).

    if errors:

        report += "\n6. TOOL ERRORS\n"

        for error in errors:
            report += f"- {error}\n"

    # Final section numbering.

    limitations_section = 7 if errors else 6

    report += f"\n{limitations_section}. ANALYSIS LIMITATIONS\n"

    report += (
        "- This version uses offline, rule-based analysis.\n"
        "- Results depend on the patterns and rules implemented in the tools.\n"
        "- IP classification does not verify malicious reputation.\n"
        "- Log patterns indicate possible suspicious activity, not "
        "confirmed unauthorized access.\n"
        "- Findings should be reviewed by a human security analyst.\n"
    )

    report += "\n========================================\n"
    report += "[DEMO MODE] No API request was made.\n"
    report += "========================================\n"

    return report


if __name__ == "__main__":

    sample_incident = (
        "I received a phishing email and entered my password "
        "on the fake website."
    )

    sample_log_path = "sample_security.log"

    print(run_agent(sample_incident, sample_log_path))
