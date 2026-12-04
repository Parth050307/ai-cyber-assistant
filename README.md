\# AI Cybersecurity Assistant



A Python-based cybersecurity assessment tool designed to analyze potential security incidents, examine security logs, classify IP addresses and generate prioritized response recommendations through a desktop dashboard.



\## Application Screenshots



\### Dashboard

!\[Dashboard](screenshots/Dashboard.png)



\### Phishing Detection

!\[Phishing Detection](screenshots/phishing-detection.png)



\### Ransomware Detection

!\[Ransomware Detection](screenshots/ransomware-detection.png)



\### Combined Agent Assessment

!\[Agent Assessment](screenshots/agent-assessment.png)



\## Key Features



\- \*\*Threat Analyzer:\*\* Identifies potential phishing, credential exposure, malware, ransomware and unauthorized account access using rule-based detection.

\- \*\*Security Log Analyzer:\*\* Examines login activity and identifies repeated failed login attempts and suspicious login patterns.

\- \*\*IP Intelligence Analyzer:\*\* Extracts IPv4 addresses and classifies them as public, private, loopback and other address categories.

\- \*\*Agent Engine:\*\* Selects relevant analysis modules, combines their findings and prioritizes recommended response actions.

\- \*\*Graphical Dashboard:\*\* Provides a Tkinter interface for incident descriptions, log file uploads and assessment results.

\- \*\*Report Generation:\*\* Generates and saves security assessment reports.



\## Technology Stack



\- Python 3

\- Tkinter

\- Regular Expressions

\- IP Address Processing

\- File Handling



\## Project Architecture



```text

User Input / Security Log

&#x20;         |

&#x20;         v

&#x20;    Agent Engine

&#x20;         |

&#x20;   +-----+-----+

&#x20;   |     |     |

&#x20;   v     v     v

&#x20;Threat  Log   IP Intelligence

Analyzer Analyzer Analyzer

&#x20;   |     |     |

&#x20;   +-----+-----+

&#x20;         |

&#x20;         v

&#x20; Findings \& Risk Assessment

&#x20;         |

&#x20;         v

&#x20;Prioritized Recommendations

&#x20;         |

&#x20;         v

&#x20;   Tkinter Dashboard

&#x20;         |

&#x20;         v

&#x20;   Saved Text Report

```



\## Project Structure



```text

ai-cyber-assistant/

│

├── analyzer.py

├── log\_analyzer.py

├── ip\_analyzer.py

├── agent\_engine.py

├── app.py

├── gui.py

├── sample\_security.log

├── requirements.txt

├── .gitignore

├── README.md

│

├── screenshots/

│   ├── Dashboard.png

│   ├── phishing-detection.png

│   ├── ransomware-detection.png

│   └── agent-assessment.png

│

└── reports/

```



\## Installation and Setup



\### 1. Clone the repository



```bash

git clone https://github.com/Parth050307/ai-cyber-assistant.git

```



\### 2. Navigate to the project directory



```bash

cd ai-cyber-assistant

```



\### 3. Create a virtual environment



```bash

python -m venv venv

```



\### 4. Activate the virtual environment



Windows:



```bash

venv\\Scripts\\activate

```



\### 5. Run the application



```bash

python gui.py

```



\## Testing



The application has been tested with the following scenarios:



| Test Scenario | Expected Detection |

|---|---|

| Phishing with exposed password | High |

| Ransomware and encrypted files | Critical |

| Unauthorized account access | High |

| Suspicious Trojan infection | Medium |

| Repeated failed login attempts | Medium |

| Repeated failures followed by successful login | High |

| IPv4 address classification | Correct address category |

| Combined incident and log assessment | Combined findings |



\## Current Mode



The current version operates in offline Demo Mode. It uses predefined rule-based detection logic and does not send requests to an external AI API.



\## Limitations



\- Detection depends on predefined patterns and matching rules.

\- IP classification does not determine whether an address is malicious.

\- No live threat-intelligence reputation service is integrated.

\- Results are preliminary security indicators and do not confirm an actual cyberattack.

\- Natural language interpretation and complex log analysis are limited.



\## Future Improvements



\- Optional LLM-assisted incident explanations.

\- Integration with external threat-intelligence services.

\- Improved detection accuracy and log parsing.

\- Additional security analysis modules.



\## Author



\*\*Parth Jethwa\*\*



B.E. Computer Engineering Student



GitHub: \[Parth050307](https://github.com/Parth050307)



\---



\*Built as a cybersecurity and software development portfolio project.\*

