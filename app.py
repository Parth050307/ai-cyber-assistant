
DEMO_MODE = True

from pathlib import Path
from datetime import datetime

from analyzer import analyze_cybersecurity_question
from log_analyzer import analyze_log
from agent_engine import run_agent


def generate_report(result, title):
    risk, severity, detection_basis, explanation, actions = result

    response = "\n"
    response += f"===== {title} =====\n\n"

    response += "Risk:\n"
    response += f"- {risk}\n\n"

    response += "Severity:\n"
    response += f"- {severity}\n\n"

    response += "Detection basis:\n"
    response += f"- {detection_basis}\n\n"

    response += "What happened:\n"
    response += f"- {explanation}\n\n"

    response += "Recommended actions:\n"

    for action in actions:
        response += f"- {action}\n"

    response += "\n==================================\n"

    if DEMO_MODE:
        response += "[DEMO MODE]\n"
        response += "No API request was made.\n"

    return response


def save_report(report, report_type):
    answer = input("\nWould you like to save this report? (y/n): ").strip().lower()

    if answer != "y":
        print("\nReport was not saved.")
        return

    try:
        reports_folder = Path("reports")
        reports_folder.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{report_type}_{timestamp}.txt"

        report_path = reports_folder / filename
        report_path.write_text(report, encoding="utf-8")

        print("\nReport saved successfully!")
        print("Location:", report_path.resolve())

    except OSError as error:
        print("\nCould not save the report.")
        print("Error:", error)


def display_and_save(report, report_type):
    print(report)

    if "=====" in report:
        save_report(report, report_type)


def threat_analysis():
    question = input("\nDescribe your cybersecurity problem: ")

    if not question.strip():
        return "\nNo cybersecurity problem was provided.\n"

    result = analyze_cybersecurity_question(question)

    return generate_report(result, "CYBERSECURITY ANALYSIS")


def log_analysis():
    print("\nPaste your security logs below.")
    print("Press Enter on an empty line when finished.\n")

    log_lines = []

    while True:
        line = input()

        if line == "":
            break

        log_lines.append(line)

    log_text = "\n".join(log_lines)

    if not log_text.strip():
        return "\nNo log data was provided.\n"

    result = analyze_log(log_text)

    return generate_report(result, "SECURITY LOG ANALYSIS")


def log_file_analysis():
    print("\n===== LOG FILE ANALYSIS =====")
    print("Supported formats: .log and .txt")

    file_path = input("\nEnter the full path of your log file: ").strip()
    file_path = file_path.strip('"').strip("'")

    path = Path(file_path)

    if path.suffix.lower() not in [".log", ".txt"]:
        return "\nError: Only .log and .txt files are supported.\n"

    if not path.is_file():
        return "\nError: File not found. Please check the file path.\n"

    try:
        log_text = path.read_text(encoding="utf-8", errors="replace")

        if not log_text.strip():
            return "\nError: The selected log file is empty.\n"

        result = analyze_log(log_text)

        report = generate_report(result, "LOG FILE SECURITY ANALYSIS")

        return f"\nFile analyzed: {path.name}\n" + report

    except OSError as error:
        return f"\nError: Could not read the file. Details: {error}\n"


def agentic_assessment():
    print("\n===== AGENTIC SECURITY ASSESSMENT =====")
    print("Provide an incident description, a log file path, or both.")
    print("Leave either field empty if you do not need that analysis.")

    incident = input("\nDescribe the security incident: ").strip()

    log_file_path = input(
        "\nEnter a .log or .txt file path (or press Enter to skip): "
    ).strip()

    if not incident and not log_file_path:
        return "\nNo information provided. No analysis was performed.\n"

    return run_agent(incident, log_file_path)


def main():
    while True:
        print("\n===================================")
        print("     AI CYBERSECURITY ASSISTANT")
        print("===================================")

        print("\n1. Threat Analysis")
        print("2. Manual Security Log Analysis")
        print("3. Analyze a Log File")
        print("4. Agentic Security Assessment")
        print("5. Exit")

        choice = input("\nSelect an option (1-5): ")

        if choice == "1":
            report = threat_analysis()
            display_and_save(report, "THREAT_ANALYSIS")

        elif choice == "2":
            report = log_analysis()
            display_and_save(report, "SECURITY_LOG_ANALYSIS")

        elif choice == "3":
            report = log_file_analysis()
            display_and_save(report, "LOG_FILE_ANALYSIS")

        elif choice == "4":
            report = agentic_assessment()
            display_and_save(report, "AGENTIC_ASSESSMENT")

        elif choice == "5":
            print("\nExiting Cybersecurity Assistant.")
            break

        else:
            print("\nInvalid option. Please select 1, 2, 3, 4, or 5.")


if __name__ == "__main__":
    main()
