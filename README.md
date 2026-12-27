# Windows Network Diagnostic

**Free and open source | MIT Licence**

A free, one-click Windows network diagnostic tool designed to identify potential network issues, narrow down their underlying cause and help users troubleshoot them.

It analyses network performance, adapter health, drivers, Windows event logs, hardware information and network configuration, generating a comprehensive report without modifying system settings.

## Why I Created This Project

I started developing this tool after experiencing random Ethernet disconnections while gaming. My Ethernet adapter would suddenly stop working entirely, and the connection would not recover until I restarted my PC, only for the problem to eventually happen again.

I tried reinstalling and completely removing drivers, replacing Ethernet cables and using different network ports. Even after moving back home from university and connecting to an entirely different network, the problem followed me.

After investigating further, I discovered 86 recorded disconnections over just two months. I eventually identified the Ethernet driver supplied through ASUS DriverHub for my Intel I226-V Ethernet controller as the cause of my issue. Switching to a compatible driver distributed by Microsoft resolved the problem.

What frustrated me most was the lack of a simple, comprehensive diagnostic tool. Many alternatives were locked behind paywalls, filled with unnecessary features or required multiple programs to gather the information I needed.

Much of the troubleshooting advice I received also repeatedly suggested basic solutions that I had already attempted, without helping me identify the underlying issue.

As a mechanical engineering student with amateur programming skills and the assistance of AI, I decided to develop my own solution.

My goal was to create a free, lightweight and portable tool that anyone could use without installing unnecessary software, changing system settings or having extensive technical knowledge, while still providing the technical depth needed to investigate complicated network problems.

I'm sharing this project in the hope that it saves others the countless hours and frustration I experienced.

And, of course, in memory of the countless competitive games and ranked points I lost along the way.

## How to Use

1. Download `Windows_Network_Diagnostic.cmd` from the [latest release](https://github.com/Wintxr-exe/Windows-Network-Diagnostic/releases/latest).
2. Double-click the downloaded file.
3. Accept the administrator prompt.
4. Wait for the diagnostic to complete.
5. Open and review the generated TXT report on your Desktop.
6. Optionally, upload the TXT report to an AI assistant for analysis. The troubleshooting prompt is already included at the end of the generated report on your Desktop, so there is no need to write your own.

I personally recommend ChatGPT for its ability to present diagnostic results through clear graphs, charts, tables and visual summaries, alongside detailed explanations and troubleshooting recommendations.

No installation, manual PowerShell commands or extensive technical knowledge are required.

The diagnostic typically takes approximately 1–2 minutes, depending on your hardware and network conditions.

Keep previous diagnostic reports on your Desktop to enable automatic comparisons between runs.

## What It Checks

### Network Performance

- Network stability, latency, jitter and packet loss.
- Simultaneous 60-round testing of the local gateway, Cloudflare and Google.
- Latency spikes, consecutive timeouts and shared connectivity interruptions.
- Network traffic, packet errors, discards and TCP retransmissions.
- DNS, DHCP, TCP/IP, HTTPS and IPv6 connectivity.
- Network routing, MTU and fragmentation.

### Network Adapters and Hardware

- Ethernet and Wi-Fi adapter health.
- Negotiated link speeds and wireless connection information.
- Device Manager errors and hardware identification.
- Driver versions, providers, signatures and INF packages.
- Motherboard, BIOS and hardware subsystem information.
- Adapter power management and advanced driver settings.
- Network offloading configuration.
- USB network adapter and parent-device health.
- Network-related hardware errors and system-wide interrupt indicators.

### Historical Events and Driver Analysis

- Windows event logs covering up to 60 days, subject to log availability.
- Historical Ethernet and Wi-Fi disconnections.
- Network adapter resets and device errors.
- Driver installation and configuration history.
- Windows Update driver records.
- Locally available matching driver packages.
- Correlation between driver changes, disconnects and sleep/wake events.
- Historical disconnect summaries organised by date.

### Windows Network Configuration

- IP address assignment and duplicate address detection.
- Default gateways, routing tables and route metrics.
- TCP/IP settings and Winsock catalog information.
- Firewall, proxy and network service configuration.
- VPN, virtual adapters and network filter bindings.
- Wired and wireless authentication events.
- TLS and captive portal checks.

### Diagnostic Comparisons

When previous compatible reports are available on the Desktop, the tool automatically compares network performance, driver versions, adapter settings and other relevant configuration changes.

This can help determine whether troubleshooting or configuration changes have produced measurable improvements.

## AI-Assisted Troubleshooting

Every generated report includes built-in AI analysis instructions designed to help identify the underlying cause of network problems.

The included instructions encourage the AI to provide:

- An overall assessment of network health.
- Useful latency and historical disconnect graphs based on recorded measurements.
- An interactive checklist of troubleshooting steps already attempted.
- Evidence-based root cause investigation.
- Hardware-specific and driver-specific research.
- Prioritised solutions with step-by-step instructions.
- Comparisons between previous diagnostic reports.
- Guidance on verifying whether a proposed solution has resolved the issue.
- Technical summaries for your ISP or IT support, where appropriate.

The aim is to avoid repeating unsuccessful generic troubleshooting steps and help users investigate the actual cause of their problems.

Other AI assistants, such as Gemini and Claude, can also be used, although the quality and availability of visual analysis may vary.

This feature is entirely optional. The diagnostic does not connect to any AI service or automatically upload your report.

## System Requirements

- Windows 10 or Windows 11.
- Built-in Windows PowerShell.
- Administrator access for complete diagnostic coverage.
- Internet connectivity for external network tests. Local diagnostic checks can still operate without internet access.

The diagnostic has been successfully tested on Windows 11. Broader compatibility testing is ongoing.

## Privacy and Security

The diagnostic is read-only with respect to system and network configuration.

- No system or network configuration changes.
- No automatic repairs or driver installations.
- No additional software installation.
- No persistent background monitoring.
- No automatic report uploads.
- No advertisements, subscriptions or telemetry collection.
- Common sensitive network identifiers are redacted.

The tool performs connectivity tests against public endpoints, including Google, Cloudflare and Microsoft.

All diagnostic reports are stored locally. Reports should still be reviewed before being shared publicly or uploaded to third-party AI services.

Administrator privileges are requested to access protected diagnostic information. The temporary, process-scoped PowerShell execution policy bypass does not permanently alter system settings.

## Limitations

The diagnostic provides a snapshot of network conditions alongside available historical event logs. It cannot guarantee detection of every intermittent fault, measure sustained bandwidth or bufferbloat, or automatically repair problems.

Some diagnostic information may be unavailable depending on hardware, drivers, Windows configuration and event log retention.

AI-generated interpretations should be treated as troubleshooting guidance rather than guaranteed diagnoses.

## Development

My aim is to keep this project free, lightweight, portable and accessible without introducing unnecessary features, dependencies or paywalls.

I believe that diagnosing a problem with your own computer should not require purchasing expensive software or installing unnecessary applications.

Feedback, bug reports, suggestions and contributions are welcome through GitHub Issues and Pull Requests.

## Licence

Distributed under the MIT Licence. See the LICENSE file for details.

The software is provided as is, without warranty.
