# Phishing Detector for Gmail (Google Workspace Add-on)

A robust Google Workspace Add-on that analyzes incoming emails for phishing indicators using a hybrid approach of rule-based heuristics and Machine Learning.

## Features

-   **Real-time Analysis**: Scans emails as soon as you open them.
-   **Hybrid Detection**:
    -   **Rule-Based**: Checks for suspicious links (IPs, typosquatting), urgent language, sensitive info requests, and bad attachments.
    -   **AI/ML Integration**: Connects to an external ML model (Google Cloud Run) for advanced threat prediction.
-   **Detailed Risk Report**: Provides a clear risk score (0-100) and level (Safe, Low, Medium, High) with specific red flags.
-   **User Feedback**: Allows users to "Mark as Safe" or "Report Phishing".
    -   **Persistent Overrides**: If you mark a High Risk email as safe, the system remembers this preference for that specific message.
-   **Centralized Configuration**: All detection rules and API settings are managed in `Config.gs` without needing to touch code.

## Project Structure

-   `Main.gs`: Entry point and triggers.
-   `API.gs`: Facade for UI and logic interaction.
-   `PhishingAnalyzer.gs`: Core logic for risk scoring (Rule-based).
-   `MLIntegration.gs`: Handles communication with the AI model.
-   `EmailExtractor.gs`: Helper for parsing email bodies, links, and headers.
-   `UI.gs`: Builds the Gmail Add-on card interface.
-   `Config.gs`: **[NEW]** Centralized configuration and detection rules.
-   `FeedbackOverride.gs`: **[NEW]** Manages user overrides for risk verdicts.
-   `Tests.gs`: **[NEW]** Unit tests for verifying logic.

## Setup & Installation

1.  **Open Google Apps Script**:
    -   Go to [script.google.com](https://script.google.com/) or create a new script attached to a Google Sheet/Doc.
2.  **Copy Files**:
    -   Copy the contents of all `.gs` files and `appsscript.json` into your project.
    -   **Note**: `appsscript.json` (Manifest) must be updated in the Project Settings > "Show 'appsscript.json' manifest file in editor".
3.  **Deploy**:
    -   Deploy as a **Google Workspace Add-on**.
    -   Install it for your own account to test.

## Configuration

All settings are managed in `Config.gs`.

### key Settings
-   `API_ENDPOINT`: URL for your external ML model (default provided).
-   `ENABLE_ML`: Toggle `true/false` to enable AI features.
-   `DEBUG_MODE`: Enable for detailed logs in the Apps Script Execution Transcript.

### Modifying Detection Rules
You can tweak detection sensitivity in `Config.gs` under `Config.RULES`:
-   **URGENCY_PHRASES**: Add new keywords like "act immediately".
-   **SAFE_DOMAINS**: Whitelist trusted domains.
-   **SUSPICIOUS_EXTENSIONS**: Block additional file types.

## Testing

A unit test suite `Tests.gs` is included to verify the logic without sending real emails.

1.  Open the Apps Script Editor.
2.  Select the `runAllTests` function from the dropdown.
3.  Click **Run**.
4.  View the **Execution Log** to see Pass/Fail results.

## AI Integration

The add-on is configured to use a Google Cloud Run endpoint (`https://phishing-detector...`).
-   If the API is unreachable, the system automatically falls back to a robust "Mock Mode" for demonstration purposes.
-   To use your own model, update `API_ENDPOINT` in `Config.gs`.
