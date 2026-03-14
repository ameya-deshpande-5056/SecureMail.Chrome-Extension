# SecureMail Browser Extension

A Chrome browser extension that provides real-time phishing and spam detection for emails in Outlook Web (Office 365 & Outlook.com). The extension integrates with AI-powered threat analysis and automatically reports scan results to a Dataverse table via Power Automate.

## Features

- **Real-time Email Scanning**: Automatically scans emails when opened in Outlook Web
- **AI-Powered Threat Detection**: Uses GPT-5-nano (or similar AI model) for advanced threat analysis
- **Visual Notifications**: Displays toast notifications with scan results (Safe, Suspicious, High-Risk)
- **OAuth2 Authentication**: Secure authentication with Microsoft Azure AD using PKCE flow
- **Microsoft Graph Integration**: Fetches email metadata from Outlook via Microsoft Graph API
- **Power Automate Integration**: Automatically sends scan results to Dataverse 'EmailReport' table
- **Scan Statistics**: Tracks and displays scan counters in the extension popup
- **Secure Token Management**: Handles access token refresh and secure storage

## Architecture

The extension consists of several key components:

### Content Script (`content.js`)

- Injects into Outlook Web pages
- Detects when emails are opened
- Displays toast notifications with scan results
- Communicates with the background script

### Background Script (`background.js`)

- Service worker handling all background operations
- Manages OAuth2 authentication flow with Azure AD
- Fetches email metadata via Microsoft Graph API
- Sends data to threat analysis API
- Reports results to Power Automate endpoint
- Maintains scan counters and token storage

### Popup Interface (`popup.html`, `popup.js`)

- Displays scan statistics (total scanned, safe, suspicious, high-risk emails)
- Provides logout functionality
- Shows extension status

### Configuration (`config.js`)

- Contains Azure AD app registration details
- API endpoint URLs for threat scanning and reporting
- OAuth2 scopes and endpoints

## Prerequisites

- Chrome browser (or Chromium-based browser)
- Microsoft Azure AD app registration
- .NET API endpoint for threat scanning
- Power Automate flow for Dataverse integration

## Installation

1. **Clone the repository**:

   ```bash
   git clone https://github.com/ameya-deshpande-5056/SecureMail.Chrome-Extension.git
   cd email-threat-detector-chrome-extension
   ```

2. **Load the extension in Chrome**:

   - Open Chrome and navigate to `chrome://extensions/`
   - Enable "Developer mode" in the top right
   - Click "Load unpacked" and select the extension directory

3. **Configure the extension**:
   - Create `config.js` with your Azure AD and API details (see Configuration section)

## Configuration

### Azure AD App Registration

1. Go to [Azure Portal](https://portal.azure.com)
2. Navigate to Azure Active Directory > App registrations
3. Create a new registration or use existing one
4. Note the Application (client) ID and Directory (tenant) ID
5. Add the following redirect URI: `https://[extension-id].chromiumapp.org/`
6. Configure API permissions:
   - `Mail.Read`
   - `User.Read`
   - `openid`
   - `profile`
   - `offline_access`

### API Endpoints

Add the following in `config.js`:

```javascript
// I recommend setting TENANT to "common" for maximum compatibility across multiple tenants and even personal Microsoft accounts
export const TENANT = "your-tenant-id-or-common";
export const CLIENT_ID = "your-azure-ad-client-id";
export const SCOPES = [
  "openid",
  "profile",
  "offline_access",
  "Mail.Read",
  "User.Read",
];
export const AUTH_ENDPOINT = `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/authorize`;
export const TOKEN_ENDPOINT = `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`;
export const AI_SCAN_URL = "https://your-api-endpoint/api/EmailScan/scan";
export const REPORT_URL = "your-power-automate-flow-url";
```

### Threat Analysis API

The extension expects a POST endpoint that accepts email metadata and returns threat analysis:

**Request Body**:

```json
{
  "from": "sender@example.com",
  "to": "receiver@example.com",
  "subject": "Email Subject",
  "bodyPreview": "Email body preview...",
  "receivedAt": "2023-12-01T10:00:00Z"
}
```

**Response**:

```json
{
  "category": "Safe|Suspicious|High-Risk",
  "explanation": "Brief explanation of the analysis",
  "risk_score": 85
}
```

### Power Automate Flow

Create a flow that accepts POST requests and inserts data into the 'EmailReport' Dataverse table:

**Expected Payload**:

```json
{
  "Subject": "Email Subject",
  "Sender": "sender@example.com",
  "BodyPreview": "Email body preview...",
  "ReceivedAt": "2023-12-01T10:00:00Z",
  "RiskScore": 85
}
```

## Usage

1. **Install and configure** the extension as described above
2. **Open Outlook Web** (outlook.office.com or outlook.live.com)
3. **Click the extension icon** in the browser toolbar to view scan statistics
4. **Open any email** - the extension will automatically:
   - Scan the email for threats
   - Display a toast notification with results
   - Send metadata and risk score to Dataverse

### Toast Notifications

- 🟢 **Safe**: Green notification for clean emails
- 🟡 **Suspicious**: Yellow warning for potentially risky emails
- 🔴 **High-Risk**: Red alert for dangerous emails

## Development

### Project Structure

```
email-threat-detector-extension/
├── manifest.json          # Extension manifest
├── background.js          # Service worker
├── content.js             # Content script
├── popup.html             # Popup interface
├── popup.js               # Popup logic
├── config.js              # Configuration constants
├── pkce.js                # PKCE utilities
├── style.css              # Toast styling
├── icons/                 # Extension icons
│   └── icon128.png
├── .gitignore             # Git ignore rules
└── README.md              # This file
```

### Building and Testing

1. **Make changes** to the source files
2. **Reload the extension** in `chrome://extensions/`
3. **Test in Outlook Web** with various email scenarios
4. **Check browser console** for debugging information

### Debugging

- Use `console.log` statements in background.js and content.js
- Check the browser's developer tools for network requests
- Monitor the extension's service worker logs

## API Integration Details

### Microsoft Graph API

The extension uses the following Graph API endpoint to fetch email metadata:

```
GET https://graph.microsoft.com/v1.0/me/mailFolders('Inbox')/messages?$filter=conversationId eq '{messageId}'&$top=1&$select=subject,from,toRecipients,receivedDateTime,bodyPreview,internetMessageId,hasAttachments,importance
```

### Authentication Flow

1. **PKCE Challenge Generation**: Creates code verifier and challenge
2. **Authorization Request**: Redirects to Azure AD login
3. **Token Exchange**: Exchanges authorization code for access token
4. **Token Refresh**: Automatically refreshes expired tokens

## Security Considerations

- All sensitive data is stored using Chrome's secure storage APIs
- OAuth2 tokens are encrypted and have automatic expiration
- Network requests use HTTPS only
- Content Security Policy restricts script execution
- Sensitive information (like GUIDs, Passcodes) are redacted before the metadata is sent to the scanning engine API endpoint

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## Troubleshooting

### Common Issues

1. **Authentication fails**: Check Azure AD app configuration and redirect URIs
2. **No scan results**: Verify API endpoints are accessible and returning correct format
3. **Extension not loading**: Ensure all required permissions are granted
4. **Power Automate errors**: Check flow configuration and Dataverse table schema
5. **Token failed to fetch**: If you see a generic "Something went wrong" toast message a few seconds after the "Scanning email" loading indicator, it most likely indicates that the extension failed to fetch a valid Token for Graph API authentication, which can also likely mean that it used an expired or an invalid token. To remove tokens from cache, open the popup menu by clicking the extension icon on the browser taskbar (if not visible, open the extensions menu from the same taskbar, you'll see it there, click it), click on "Logout" and "Refresh" (do this at least twice), then refresh the Outlook page, wait for a few seconds for the extension to fetch and store the token, and then click on an email message inside the inbox.

### Logs and Debugging

- Check browser console for JavaScript errors
- Monitor network tab for API request failures
- Use Chrome's extension developer tools for service worker debugging
