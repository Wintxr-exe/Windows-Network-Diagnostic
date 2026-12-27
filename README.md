# Windows Network Diagnostic

**Free and open source | MIT Licence**

A free, one-click Windows network diagnostic tool designed to identify potential network issues, narrow down their underlying cause and help users troubleshoot them.

It analyses network performance, adapter health, drivers, Windows event logs and network configuration, generating a comprehensive report without modifying system settings.

## Why I Created This Project

I started developing this tool after experiencing random Ethernet disconnections while gaming. My Ethernet adapter would suddenly stop working entirely, and the connection would not recover until I restarted my PC, only for the problem to eventually happen again.

I tried reinstalling and completely removing drivers, replacing Ethernet cables and using different network ports. Even after moving back home from university and connecting to an entirely different network, the problem followed me.

After investigating further, I discovered 86 recorded disconnections over just two months. I eventually narrowed the problem down to a suspected issue involving my ASUS motherboard and Intel Ethernet controller.

What frustrated me most was the lack of a simple, comprehensive diagnostic tool. Many alternatives were locked behind paywalls, filled with unnecessary features or required multiple programs to gather the information I needed.

Using my amateur programming skills and the assistance of AI, I decided to develop my own solution.

My goal was to create a free, lightweight and portable tool that anyone could use without installing unnecessary software, changing system settings or having extensive technical knowledge.

I'm sharing this project in the hope that it saves others the countless hours and frustration I experienced.

And, of course, in memory of the countless competitive games and ranked points I lost along the way.

## How to Use

1. Download `Windows_Network_Diagnostic.cmd` from the latest release.
2. Double-click the downloaded file.
3. Accept the administrator prompt.
4. Wait for the diagnostic to complete.
5. Open and review the generated TXT report on your Desktop.
6. Optionally, upload the TXT report to an AI assistant for analysis. The troubleshooting prompt is already included at the end of the generated report on your Desktop, so there is no need to write your own.

I personally recommend ChatGPT for its ability to present diagnostic results through clear graphs, charts, tables and visual summaries, alongside detailed explanations and troubleshooting recommendations.

No installation, manual PowerShell commands or extensive technical knowledge are required.

The diagnostic typically takes approximately 1–2 minutes, depending on your hardware and network conditions.

## What It Checks

- Network stability, latency, jitter and packet loss.
- Ethernet and Wi-Fi adapter health.
- Driver configuration and Device Manager errors.
- Windows event logs and historical disconnections.
- DNS, DHCP, TCP/IP and connectivity.
- Network routing and MTU.
- Adapter power management and advanced settings.
- Firewall, proxy and network service configuration.
- Network-related hardware errors.
- Changes in network performance compared with previous reports.

## AI-Assisted Troubleshooting

Every generated report includes built-in AI analysis instructions. Simply upload the TXT report to your preferred AI assistant.

I personally recommend ChatGPT, as it can present diagnostic results through clear graphs, charts, tables and visual summaries, alongside explanations of potential issues and step-by-step troubleshooting recommendations.

The included instructions encourage the AI to provide:

- An overall assessment of network health.
- Latency, packet loss and historical disconnect graphs.
- Evidence-based root cause analysis.
- Prioritised troubleshooting recommendations.
- Comparisons between previous diagnostic reports.
- Technical summaries for your ISP or IT support, where appropriate.

Other AI assistants, such as Gemini and Claude, can also be used, although the quality and availability of visual analysis may vary.

No detailed prompt or extensive technical knowledge is required.

This feature is entirely optional. The diagnostic does not connect to any AI service or automatically upload your report.

## System Requirements

- Windows 10 or Windows 11.
- Built-in Windows PowerShell.
- Administrator access for complete diagnostic coverage.

The diagnostic engine has been successfully tested on Windows 11. Broader compatibility testing is ongoing.

## Privacy and Security

The diagnostic is read-only with respect to system and network configuration.

- No system or network configuration changes.
- No additional software installation.
- No persistent background monitoring.
- No automatic report uploads.
- No advertisements, subscriptions or telemetry collection.
- Common sensitive network identifiers are redacted.

All diagnostic reports are stored locally. Reports should still be reviewed before being shared publicly or uploaded to third-party AI services.

Administrator privileges are requested to access protected diagnostic information. The temporary PowerShell execution policy bypass does not permanently alter system settings.

## Limitations

The diagnostic provides a snapshot of network conditions alongside available historical event logs. It cannot guarantee detection of every intermittent issue, measure sustained bandwidth or automatically repair problems.

Diagnostic findings and AI-generated recommendations should be treated as troubleshooting guidance rather than a guaranteed diagnosis.

## Development

My aim is to keep this project free, lightweight, portable and accessible without introducing unnecessary features, dependencies or paywalls.

Feedback, bug reports, suggestions and contributions are welcome through GitHub Issues and Pull Requests.

## Licence

Distributed under the MIT Licence. See the LICENSE file for details.

The software is provided as is, without warranty.
