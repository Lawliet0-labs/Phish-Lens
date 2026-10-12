## How to Use PhishLens AI Analyzer

### Step 1: Open the Website

Visit the PhishLens AI Analyzer web application:

https://phishlens-ai.hatchable.site/?_hbpvclear=1

### Step 2: Request Access

The application is managed by the project administrator. Contact the administrator and request verification and approval if you do not have access.

### Step 3: Enter the Web Interface

After your access is approved, open the website and navigate to the email analysis interface.

### Step 4: Submit an Email

Enter or paste the suspicious email content into the available input field. Include relevant details such as the sender, subject, and email body when supported by the interface.

### Step 5: Start the Analysis

Click the Analyze Email button to begin processing the submitted email.

### Step 6: Review the Risk Report

Wait for the analysis to finish. Review the generated report, including the identified phishing indicators, potential threats, and risk assessment.

### Step 7: Review the CERT Email Draft

If a CERT incident email draft is generated, review its contents and correct any inaccurate details before using it for reporting.

### Step 8: Take Appropriate Action

If the email appears suspicious, avoid clicking its links or opening its attachments. Follow your organization's security procedures and report the incident to the appropriate cybersecurity response team when necessary.

## Important Notes

•⁠  ⁠AI-generated results are not always accurate.
•⁠  ⁠A low-risk result does not guarantee that an email is safe.
•⁠  ⁠Do not submit passwords, confidential information, or sensitive personal data.
•⁠  ⁠If the analysis does not complete or an error occurs, contact the project administrator.
Features

AI-powered email analysis

Phishing risk assessment

CERT incident email draft generation

Web-based interface

## Multi-engine scanning

PhishLens runs Gemini and GPT-family AI assessments concurrently when each provider is configured in Hatchable's AI Setup. It can optionally query URLhaus and Google Safe Browsing, but only when the analyst explicitly opts in to sharing URLs with external reputation services. A configured ClamAV REST adapter can scan the original uploaded PDF/image/QR file bytes; without an adapter, the engine reports Unavailable and does not claim the file was scanned.

Configure supported AI provider connections in Hatchable Setup. Optional secrets are declared for `GOOGLE_SAFE_BROWSING_API_KEY`, `CLAMAV_REST_URL`, and `CLAMAV_REST_API_KEY`. The ClamAV adapter must accept a multipart POST field named `file` and return JSON with an explicit clean/infected verdict. Keep all credentials server-side; the browser no longer accepts provider API keys.

Each engine returns its own status and verdict. A missing result or no known threat match is not proof of safety; the combined score is a conservative triage aid, not a probability.

## Technology

AI models: Google Gemini and OpenAI GPT-family (when configured)
Threat intelligence: URLhaus and Google Safe Browsing (optional, opt-in)
Antivirus: ClamAV REST adapter (optional)
Hosting Platform: Hatchable




