# 🛡️ CYBERGUARD-AI 🤖
### Integrated Defensive Cybersecurity Assessment & Monitoring Platform

## Basic Details

**Project Name:** CyberGuard-AI

**Project Type:** AI-Powered Cybersecurity Assessment & SOC Monitoring Platform

**Developer:** Athul Krishna Biju

**Institution:** Sree Narayana Gurukulam College of Engineering, Kadayiruppu, Ernakulam, Kerala

**GitHub:** [AthulKrishna56](https://github.com/AthulKrishna56)

**Repository:** [CyberGuard-AI](https://github.com/AthulKrishna56/CyberGuard-AI)

**Development Environment:** Kali Linux (WSL 2 on Windows 11)

---

## Project Description

**CyberGuard-AI** is an integrated, AI-assisted defensive cybersecurity assessment and monitoring platform designed to identify security weaknesses, analyze vulnerabilities, monitor network activity and provide intelligent security recommendations.

Instead of using multiple independent cybersecurity tools and manually analyzing their outputs, CyberGuard-AI brings different security assessment capabilities together into a centralized SOC dashboard.

The platform combines:

- 🌐 Website Security Assessment
- 📡 Wi-Fi Security Assessment
- 🔍 Network Security Monitoring
- 🦠 Static Malware Analysis
- 🛡️ Vulnerability Identification and Management
- 🤖 AI-Powered Security Analysis
- 📊 SOC Monitoring Dashboard
- 📄 Automated Security Reporting

The AI assistant helps users understand identified vulnerabilities, their possible causes, severity and recommended remediation measures.

The system also integrates NVD and CISA Known Exploited Vulnerabilities (KEV) intelligence to provide additional context for security findings.

---

## The Problem

Cybersecurity assessment is often complicated because different security activities require different tools.

For example:

- How do you identify weaknesses in a website? 🌐
- How do you inspect the security configuration of a Wi-Fi network? 📡
- How do you identify suspicious files? 🦠
- How do you monitor network activity? 🔍
- How do you understand whether a vulnerability is critical or minor? ⚠️
- How do you convert raw scan results into understandable reports? 📄
- How do you identify the appropriate way to fix a security weakness? 🤔

Security tools frequently produce technical outputs that beginners find difficult to understand.

Managing scan results, vulnerability history, severity levels and remediation information separately also makes security assessment less efficient.

---

## The Solution

We created **CyberGuard-AI**.

It is a centralized cybersecurity platform that combines security assessment tools, vulnerability management, AI assistance and monitoring into one application.

Instead of switching between multiple terminal windows and applications, users can access different defensive security modules through a unified dashboard.

Behind the scenes, the platform performs:

- Website security assessment.
- Authorized Wi-Fi configuration auditing.
- Network discovery and monitoring.
- Static malware analysis.
- Vulnerability identification.
- CVE intelligence enrichment.
- AI-assisted vulnerability explanation.
- Security severity classification.
- Vulnerability lifecycle tracking.
- Automated security report generation.

Because cybersecurity findings should not simply be displayed, CyberGuard-AI also helps users understand why a weakness matters and how it can be addressed.

---

## Technical Details

### Technologies/Components Used

**For Software:**

**Programming Language:**
- Python 3.10+

**Frontend / Dashboard:**
- Streamlit
- HTML
- CSS

**Backend:**
- FastAPI
- Uvicorn

**Database:**
- SQLite
- SQLAlchemy

**AI Integration:**
- Google Gemini API
- Ollama (Local LLM)

**Data Processing:**
- Pandas
- Requests

**Reporting:**
- ReportLab
- CSV
- JSON

**System Monitoring:**
- Psutil

**Security & Networking Tools:**

**Website Security:**
- Nmap
- Nikto
- OWASP ZAP
- Burp Suite

**Wireless Security Assessment:**
- NetworkManager (nmcli)
- iw
- Kismet
- Aircrack-ng
- Wifite

**Network Monitoring:**
- Wireshark
- TShark
- Scapy

**Static Malware Analysis:**
- YARA

**Development Tools:**
- Kali Linux
- Windows 11
- WSL 2
- Visual Studio Code
- Git
- GitHub
- Docker

**For Hardware:**

No dedicated hardware required.

This is a completely software-based cybersecurity platform. 🛡️💻

---

## Implementation

The project uses a modular Python architecture with a Streamlit dashboard, backend services, security assessment modules, an AI assistant and a database.

### 1. Website Security Assessment

The website security module integrates authorized security assessment utilities.

**Tools:**
- Nmap
- Nikto
- OWASP ZAP
- Burp Suite

**Features:**
- Website and service discovery.
- HTTP security header inspection.
- HTTPS/TLS configuration assessment.
- Identification of common misconfigurations.
- Security assessment result collection.
- Vulnerability reporting.

### 2. Wi-Fi Security Assessment

The wireless security module focuses on inspecting authorized wireless environments.

**Tools:**
- nmcli
- iw
- Kismet
- Aircrack-ng
- Wifite
- TShark

**Features:**
- Wireless interface inspection.
- Network configuration analysis.
- Encryption and security configuration inspection.
- Wireless network monitoring.
- Identification of potential configuration weaknesses.
- Security recommendations.

### 3. Network Monitoring

The network monitoring module uses system and network analysis libraries.

**Tools:**
- Scapy
- TShark
- Psutil

**Features:**
- Network activity monitoring.
- Host information collection.
- Process monitoring.
- System resource monitoring.
- Protocol observations.
- Network traffic analysis.

### 4. Static Malware Analysis

The malware analysis module provides defensive file inspection.

**Tool:** YARA

**Features:**
- Static file inspection.
- File hash identification.
- Pattern-based detection.
- Suspicious file indicator identification.
- Security analysis results.

The module focuses on static analysis rather than executing potentially harmful files.

### 5. Vulnerability Assessment Engine

**File:** `modules/vulnerability_engine.py`

The vulnerability engine manages security findings from different assessment modules.

**Features:**
- Vulnerability identification.
- Severity classification.
- CVE information lookup.
- NVD integration.
- CISA KEV integration.
- Vulnerability categorization.
- Remediation tracking.
- Security finding history.

**Supported Categories:**
- Website
- Network
- Wi-Fi
- Operating System
- API / Application

**Vulnerability Lifecycle:**

- Open
- In Progress
- Resolved
- Accepted Risk

### 6. AI Security Assistant

**Directory:** `ai/`

The AI assistant integrates Google Gemini or Ollama to provide intelligent explanations of cybersecurity findings.

**Features:**
- Explain identified vulnerabilities.
- Summarize security assessment results.
- Explain CVE information.
- Analyze potential security risks.
- Recommend remediation measures.
- Provide beginner-friendly technical explanations.
- Assist with security report interpretation.

### 7. SOC Monitoring Dashboard

**Files:** `app.py` and `ui/`

The Streamlit dashboard provides a centralized interface for the complete application.

**Features:**
- Security overview.
- System monitoring.
- Assessment summaries.
- Vulnerability tables.
- Severity filters.
- Ethical Hacking Toolkit interface.
- AI chatbot.
- Security finding history.
- Interactive dashboard metrics.

### 8. Database and Reporting

**Directories:** `backend/` and `reports/`

The database stores security findings and assessment history.

**Technologies:**
- SQLite
- SQLAlchemy
- ReportLab
- Pandas

**Features:**
- Scan history management.
- Vulnerability storage.
- Security finding management.
- PDF report generation.
- CSV export.
- JSON export.

---

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/AthulKrishna56/CyberGuard-AI.git

cd CyberGuard-AI
```

### 2. Install System Dependencies

```bash
sudo apt update

sudo apt install -y python3-pip python3-venv git
```

### 3. Create a Python Virtual Environment

```bash
python3 -m venv .venv
```

Activate the environment:

```bash
source .venv/bin/activate
```

### 4. Install Python Dependencies

```bash
pip install --upgrade pip

pip install streamlit fastapi uvicorn requests psutil reportlab pandas sqlalchemy scapy python-dotenv
```

Install any additional dependencies required by individual modules.

### 5. Configure Environment Variables

```bash
cp .env.example .env
```

Configure the required API keys and application settings inside `.env`.

### 6. Initialize the Database

```bash
python3 -c "from backend.database import init_db; init_db()"
```

### 7. Run the Application

```bash
streamlit run app.py
```

Open the application in your browser:

```text
http://localhost:8501
```

---

## Project Documentation

### For Software:

### System Architecture

```text
                  🛡️ CYBERGUARD-AI
                         |
                         ▼
               ┌─────────────────┐
               │    Streamlit    │
               │  SOC Dashboard  │
               │   app.py / ui/  │
               └────────┬────────┘
                        |
        ┌───────────────┼────────────────┐
        ▼               ▼                ▼
 ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
 │  Security    │ │      AI      │ │   Reports    │
 │   Modules    │ │  Assistant   │ │              │
 │              │ │              │ │ PDF / CSV /  │
 │ Website      │ │ Gemini /     │ │ JSON         │
 │ Wi-Fi        │ │ Ollama       │ │              │
 │ Network      │ │              │ │              │
 │ Malware      │ │              │ │              │
 │ Vulnerability│ │              │ │              │
 └──────┬───────┘ └──────────────┘ └──────────────┘
        |
        ▼
 ┌─────────────────┐
 │    Backend      │
 │                 │
 │   SQLAlchemy    │
 │                 │
 │    SQLite DB    │
 └─────────────────┘
```

### Assessment Workflow

```text
START
  |
  ▼
Launch CyberGuard-AI
  |
  ▼
Open SOC Dashboard
  |
  ▼
Select Security Assessment Module
  |
  ▼
Enter Authorized Testing Target
  |
  ▼
Run Security Assessment
  |
  ▼
Collect Assessment Results
  |
  ▼
Identify Security Weaknesses
  |
  ▼
Categorize Vulnerabilities
  |
  ▼
Assign Severity Levels
  |
  ▼
NVD / CISA KEV Intelligence Lookup
  |
  ▼
AI Security Analysis
  |
  ▼
Generate Remediation Recommendations
  |
  ▼
Store Results in SQLite
  |
  ▼
Review Findings on SOC Dashboard
  |
  ▼
Export Security Report
  |
  ▼
END
```

---

## Vulnerability Management Workflow

Every identified security weakness is processed through a structured vulnerability management workflow.

```text
       Security Assessment
                |
                ▼
       Vulnerability Found
                |
                ▼
       Identify Vulnerability
                |
                ▼
        Severity Classification
                |
                ▼
         CVE Identification
                |
                ▼
       NVD / CISA KEV Lookup
                |
                ▼
        AI Security Analysis
                |
                ▼
       Remediation Recommendation
                |
                ▼
        Save to Database
                |
                ▼
       Track Vulnerability Status
                |
        ┌───────┴────────┐
        ▼                ▼
     Resolved          Unresolved
        |                |
        ▼                ▼
   Close Finding    Continue Tracking
```

---

## Screenshots

### 1. SOC Dashboard

![SOC Dashboard](screenshots/dashboard.png)

The main dashboard displaying security overview, system metrics and vulnerability information.

### 2. Ethical Hacking Toolkit

![Ethical Hacking Toolkit](screenshots/ethical-toolkit.png)

The security assessment interface for authorized website, network and Wi-Fi testing.

### 3. Vulnerability Management

![Vulnerability Management](screenshots/vulnerability-management.png)

Displays identified security weaknesses, categories, severity levels and lifecycle states.

### 4. AI Security Assistant

![AI Security Assistant](screenshots/ai-assistant.png)

AI-powered security analysis and vulnerability remediation recommendations.

### 5. Security Reports

![Security Reports](screenshots/reports.png)

Structured security assessment reports in PDF, CSV and JSON formats.

*Replace the screenshot paths with actual screenshots from your application.*

---

## Project Demo

### Video

[Add your demo video link here]

The demonstration video covers:

- Launching CyberGuard-AI in Kali Linux.
- Opening the SOC dashboard.
- Running authorized website security assessments.
- Inspecting wireless security configurations.
- Monitoring network activity.
- Reviewing vulnerability findings.
- Using the AI Security Assistant.
- Generating security reports.

### Additional Demos

- [GitHub Repository](https://github.com/AthulKrishna56/CyberGuard-AI)
- Add application demonstration GIF.
- Add project presentation slides.
- Add dashboard screenshots.
- Add vulnerability assessment demonstration.
- Add AI assistant demonstration.

---

## Team Contributions

**Developer: Athul Krishna Biju**

Project contributions:

- Project architecture and development.
- Python application development.
- Streamlit SOC dashboard.
- Ethical Hacking Toolkit integration.
- Website security assessment module.
- Wi-Fi security assessment module.
- Network monitoring integration.
- Static malware analysis.
- Vulnerability Assessment Engine.
- NVD and CISA KEV intelligence integration.
- AI Security Assistant integration.
- SQLite and SQLAlchemy database management.
- PDF, CSV and JSON reporting.
- Integration and testing.

---

## ⚠️ Disclaimer

CyberGuard-AI is developed strictly for educational purposes and authorized defensive cybersecurity assessments.

The platform is intended to help users identify security weaknesses, understand vulnerabilities, monitor systems and learn appropriate remediation techniques.

Only assess websites, networks, wireless interfaces and applications that you own or have explicit permission to test.

Unauthorized scanning, access or testing of external systems may violate applicable laws and service terms.

The project does not encourage malicious activity or unauthorized access.

---

## Future Improvements

🤖 Advanced AI-powered vulnerability correlation and analysis.

📊 Interactive historical security analytics and risk heatmaps.

⏱️ Scheduled security assessments and automated alerts.

🔌 Expanded OWASP ZAP and Burp Suite integration.

🔐 Multi-user authentication and role-based access control.

🐳 Docker Compose deployment.

🌐 Secure cloud deployment.

📡 Advanced wireless security configuration monitoring.

🦠 Enhanced static malware analysis and YARA rule management.

📄 Automated scheduled security report generation.

🔍 Expanded threat intelligence integration.

🛡️ Improved security remediation tracking.

---

## 🛡️ Final Thought

**See the surface.**

**Track the risk.**

**Understand the weakness.**

**Fix it before it's exploited.**

Made with ❤️ for cybersecurity learning and defensive security innovation.
