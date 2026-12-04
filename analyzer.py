
import re


# ==========================================
# HELPER FUNCTION
# ==========================================

def contains_any(text, terms):
    """Check whether the text contains any supplied threat indicators."""

    for term in terms:
        pattern = r"(?<!\w)" + re.escape(term) + r"(?!\w)"

        if re.search(pattern, text):
            return True

    return False


# ==========================================
# MAIN THREAT ANALYZER
# ==========================================

def analyze_cybersecurity_question(question):

    text = " ".join(question.lower().split())

    # --------------------------------------
    # 1. PHISHING INDICATORS
    # --------------------------------------

    phishing_terms = [
        "phishing",
        "suspicious email",
        "fake website",
        "fake login",
        "suspicious link",
        "fraud email",
        "fraudulent email",
        "fake email",
        "impersonation email",
        "email scam",
        "text message scam",
        "sms scam",
        "asked me to verify my account",
        "asked me to verify my password",
        "urgent account verification"
    ]

    # --------------------------------------
    # 2. CREDENTIAL EXPOSURE INDICATORS
    # --------------------------------------

    credential_terms = [
        "entered my password",
        "typed my password",
        "shared my password",
        "submitted my password",
        "gave my password",
        "provided my password",
        "entered my credentials",
        "shared my credentials",
        "submitted my credentials",
        "entered login details",
        "shared login details",
        "entered my login details",
        "gave away my password",
        "revealed my password",
        "entered my otp",
        "shared my otp",
        "shared my one time password"
    ]

    # --------------------------------------
    # 3. PASSWORD COMPROMISE INDICATORS
    # --------------------------------------

    compromise_terms = [
        "password was stolen",
        "password stolen",
        "password compromised",
        "password leaked",
        "password exposed",
        "password was exposed",
        "credentials stolen",
        "credentials leaked",
        "credentials compromised",
        "account credentials stolen",
        "someone knows my password",
        "someone has my password",
        "password found in a data breach"
    ]

    # --------------------------------------
    # 4. UNAUTHORIZED ACCOUNT ACCESS
    # --------------------------------------

    account_access_terms = [
        "unauthorized login",
        "unauthorised login",
        "unknown login",
        "someone accessed my account",
        "someone logged into my account",
        "someone hacked my account",
        "account was hacked",
        "account hacked",
        "unknown device logged in",
        "unrecognized login",
        "unrecognised login",
        "account taken over",
        "account takeover",
        "unauthorized access",
        "unauthorised access"
    ]

    # --------------------------------------
    # 5. MALWARE INDICATORS
    # --------------------------------------

    malware_terms = [
        "virus",
        "malware",
        "trojan",
        "spyware",
        "keylogger",
        "computer infected",
        "system infected",
        "infected file",
        "malicious software",
        "suspicious software",
        "suspicious download",
        "malicious attachment"
    ]

    # --------------------------------------
    # 6. RANSOMWARE INDICATORS
    # --------------------------------------

    ransomware_terms = [
        "ransomware",
        "files encrypted",
        "file encryption attack",
        "files locked",
        "computer files locked",
        "ransom demand",
        "asked me to pay a ransom",
        "demanding cryptocurrency to unlock"
    ]

    # --------------------------------------
    # DETECT THREAT INDICATORS
    # --------------------------------------

    phishing_detected = contains_any(
        text, phishing_terms
    )

    credential_exposed = contains_any(
        text, credential_terms
    )

    compromise_detected = contains_any(
        text, compromise_terms
    )

    account_access_detected = contains_any(
        text, account_access_terms
    )

    malware_detected = contains_any(
        text, malware_terms
    )

    ransomware_detected = contains_any(
        text, ransomware_terms
    )

    # ======================================
    # CASE 1: RANSOMWARE
    # ======================================

    if ransomware_detected:

        risk = "Possible ransomware attack"
        severity = "Critical"

        detection_basis = (
            "Ransomware, file encryption or ransom demand indicators"
        )

        explanation = (
            "The description contains indicators of possible ransomware. "
            "Files or systems may have been encrypted or made inaccessible."
        )

        actions = [
            "Disconnect the affected device from the network to help prevent further spread.",
            "Do not pay the ransom or contact the attacker without guidance from a qualified incident response professional.",
            "Preserve evidence and record the ransom message.",
            "Contact your organization's IT or security team if applicable.",
            "Scan and investigate affected systems using trusted security tools.",
            "Restore files only from verified clean backups after the system is secured."
        ]

    # ======================================
    # CASE 2: PHISHING WITH CREDENTIAL EXPOSURE
    # ======================================

    elif phishing_detected and credential_exposed:

        risk = "Possible phishing attack with credential exposure"
        severity = "High"

        detection_basis = (
            "Phishing indicators + credentials entered or shared"
        )

        explanation = (
            "The user may have submitted login credentials or an OTP "
            "to a fraudulent source. The affected account may be at risk."
        )

        actions = [
            "Immediately change the affected account password using its official website or app.",
            "Sign out of all active sessions and revoke unfamiliar sessions.",
            "Enable multi-factor authentication (MFA).",
            "Change reused passwords on other accounts.",
            "Check recent account activity for unauthorized access.",
            "Contact the service provider if an OTP or financial information was shared.",
            "Do not revisit the suspicious website or click its links.",
            "Report the phishing message to the relevant service provider."
        ]

    # ======================================
    # CASE 3: CONFIRMED-REPORTED CREDENTIAL
    # COMPROMISE OR UNAUTHORIZED ACCESS
    # ======================================

    elif compromise_detected or account_access_detected:

        risk = "Possible account compromise"
        severity = "High"

        detection_basis = (
            "Password compromise or unauthorized account access indicators"
        )

        explanation = (
            "The description suggests that account credentials may have "
            "been exposed or that an unknown person may have accessed "
            "the account."
        )

        actions = [
            "Change the affected account password using its official website or app.",
            "Revoke unfamiliar active sessions and devices.",
            "Enable multi-factor authentication (MFA).",
            "Change reused passwords on other accounts.",
            "Review recent login history and account activity.",
            "Contact the service provider if unauthorized access continues."
        ]

    # ======================================
    # CASE 4: CREDENTIALS SHARED OR ENTERED
    # ======================================

    elif credential_exposed:

        risk = "Possible credential exposure"
        severity = "High"

        detection_basis = (
            "Indicators that login credentials or an OTP were shared or entered"
        )

        explanation = (
            "The user reports entering or sharing sensitive authentication "
            "information. The safety of the receiving website or person "
            "could not be verified."
        )

        actions = [
            "If the receiving source was untrusted, immediately change the affected password.",
            "Revoke unfamiliar active sessions.",
            "Enable multi-factor authentication.",
            "Change reused passwords on other accounts.",
            "Review recent account activity.",
            "If an OTP was shared, contact the relevant service provider immediately."
        ]

    # ======================================
    # CASE 5: GENERAL MALWARE
    # ======================================

    elif malware_detected:

        risk = "Possible malware infection"
        severity = "Medium"

        detection_basis = (
            "Malware, virus or suspicious software indicators"
        )

        explanation = (
            "The description contains indicators of possible malicious "
            "software on a device. An actual infection has not been verified."
        )

        actions = [
            "Avoid opening or running the suspicious file.",
            "Disconnect the affected device from the network if active compromise is suspected.",
            "Run a scan using trusted security software.",
            "Update the operating system and security software.",
            "Do not connect backup drives until the device has been checked.",
            "Seek technical assistance if the infection persists."
        ]

    # ======================================
    # CASE 6: PHISHING WITHOUT CREDENTIAL EXPOSURE
    # ======================================

    elif phishing_detected:

        risk = "Possible phishing attack"
        severity = "Medium"

        detection_basis = (
            "Phishing-related keywords and suspicious message indicators"
        )

        explanation = (
            "The description contains indicators of a possible phishing "
            "message designed to trick someone into revealing information "
            "or interacting with a suspicious link."
        )

        actions = [
            "Do not click suspicious links or download attachments.",
            "Do not enter passwords, OTPs or personal information.",
            "Verify the sender through an official source.",
            "Report the suspicious message if possible.",
            "Delete or quarantine the message after reporting it."
        ]

    # ======================================
    # CASE 7: UNKNOWN OR UNCLASSIFIED ISSUE
    # ======================================

    else:

        risk = "Unknown cybersecurity risk"
        severity = "Low"

        detection_basis = (
            "No recognized threat indicators were found"
        )

        explanation = (
            "The system could not identify a recognized threat pattern "
            "from the supplied description. This does not guarantee "
            "that the activity is safe."
        )

        actions = [
            "Provide more details about the suspicious activity.",
            "Avoid interacting with unknown links or files.",
            "Monitor the affected account or device.",
            "Contact a trusted IT professional if suspicious activity continues."
        ]

    return (
        risk,
        severity,
        detection_basis,
        explanation,
        actions
    )


# ==========================================
# DIRECT TESTING
# ==========================================

if __name__ == "__main__":

    question = input(
        "Describe your cybersecurity problem: "
    )

    result = analyze_cybersecurity_question(question)

    risk, severity, basis, explanation, actions = result

    print("\n===== CYBERSECURITY ANALYSIS =====")

    print("\nRisk:", risk)
    print("\nSeverity:", severity)
    print("\nDetection basis:", basis)
    print("\nWhat happened:", explanation)

    print("\nRecommended actions:")

    for action in actions:
        print("-", action)
