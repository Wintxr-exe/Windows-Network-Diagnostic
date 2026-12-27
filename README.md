# Windows Network Diagnostic

**Free and open source | MIT Licence**

A free, one-click Windows network diagnostic tool designed to identify potential network issues, narrow down their underlying cause and help users resolve them.

It analyses network performance, adapter health, driver history, Windows event logs, hardware information and network configuration, generating a comprehensive diagnostic report without modifying system settings.

## Why I Created This Project

I started developing this tool after experiencing random Ethernet disconnections while gaming. My Ethernet adapter would suddenly stop working entirely, and the connection would not recover until I restarted the adapter or my PC, only for the problem to eventually happen again.

I tried reinstalling and completely removing drivers, replacing Ethernet cables and using different network ports. Even after moving back home from university and connecting to an entirely different network, the problem followed me.

After investigating further, I discovered 86 recorded disconnections over just two months. I eventually identified the Ethernet driver supplied through ASUS DriverHub for my Intel I226-V Ethernet controller as the cause of my issue. Switching to a compatible driver distributed by Microsoft resolved the problem.

What frustrated me most was the lack of a simple, comprehensive diagnostic tool. Many alternatives were locked behind paywalls, filled with unnecessary features or required multiple programs to gather the information I needed.

I also found that much of the troubleshooting advice available online repeatedly suggested basic solutions that I had already attempted, rather than helping identify the underlying fault.

As a mechanical engineering student with amateur programming skills and the assistance of AI, I decided to develop my own solution.

My goal was to create a free, lightweight and portable tool that anyone could use without installing unnecessary software, changing system settings or having extensive technical knowledge, while still providing the technical depth needed to investigate more complicated network problems.

I'm sharing this project in the hope that it saves others the countless hours and frustration I experienced.

And, of course, in memory of the countless competitive games and ranked points I lost along the way.

## How to Use

1. Download `Windows_Network_Diagnostic.cmd` from the latest release.
2. Double-click the downloaded file.
3. Accept the administrator prompt.
4. Wait for the diagnostic to complete.
5. Open and review the generated TXT report on your Desktop.
6. Optionally, upload the TXT report to an AI assistant for analysis. The troubleshooting prompt is already included at the end of the generated report, so there is no need to write your own.

I personally recommend ChatGPT for its ability to present diagnostic results through clear graphs, charts, tables and visual summaries, alongside detailed explanations and evidence-based troubleshooting recommendations.

No installation, manual PowerShell commands or extensive technical knowledge are required.

The diagnostic typically takes approximately 1–2 minutes, depending on your hardware, network conditions and available Windows records.

Keep previous diagnostic reports on your Desktop to allow automatic comparisons between diagnostic runs.

## What It Checks

### Network Performance

- Network stability, latency, jitter and packet loss.
- Simultaneous 60-round connectivity sampling of the local gateway, Cloudflare and Google.
- IPv4 and IPv6 connectivity.
- DNS resolution and response times.
- HTTPS connectivity and connection failure classification.
- Network routing, MTU and fragmentation.
- Network traffic, packet errors, discards and TCP retransmissions.
- Latency spikes and consecutive timeout detection.
- Ethernet link changes during diagnostic sampling.

### Network Adapters and Hardware

- Ethernet and Wi-Fi adapter health.
- Negotiated link speeds and adapter capabilities.
- Device Manager errors and hardware identification.
- Motherboard, BIOS and hardware subsystem information.
- Adapter power management and advanced settings.
- USB network adapter parent-device health.
- Network-related hardware errors.
- System-wide processor interrupt and DPC indicators.
- Network adapter lifetime and sampling error counters.

### Drivers and Historical Events

- Driver versions, providers, signatures and INF packages.
- Driver installation and configuration history.
- Locally available matching driver package references.
- Windows update installation history.
- Historical Ethernet and Wi-Fi disconnections.
- Network adapter resets and device errors.
- Sleep and wake transitions.
- Correlation between driver configuration changes and recorded disconnections.
- Historical disconnect summaries organised by date.
- PCIe and network-related hardware event inspection.

### Windows Network Configuration

- DNS, DHCP and IP address configuration.
- Duplicate IP address detection.
- Default gateways, routing tables and route metrics.
- TCP/IP configuration and receive window auto-tuning.
- Network offloading and selected registry settings.
- VPN and virtual network adapters.
- Network filter bindings and Winsock catalog information.
- Firewall, proxy and network service configuration.
- Windows connectivity indicator configuration.
- Local network sharing services.
- Wired and wireless network authentication events.
- TLS-related Windows event records.
- Captive portal detection.

### Wireless Networking

- Supported wireless standards and radio capabilities.
- Current Wi-Fi band, channel and signal information.
- Negotiated wireless connection rates.
- Nearby wireless channel observations where available.
- Wireless authentication and disconnection history.
- USB-related events relevant to network adapter investigations.

### Before-and-After Comparisons

Where compatible previous diagnostic reports are available, the tool can compare:

- Latency, jitter and packet loss.
- Driver versions and selected configuration changes.
- Network adapter link speeds.
- Packet errors and retransmissions.
- DNS response times.
- Power management and selected advanced settings.
- Relevant IP and routing configuration.
- Historical disconnect records.

These comparisons help users investigate whether a particular change has produced a measurable improvement in their network connection.

## AI-Assisted Troubleshooting

Every generated report includes built-in AI analysis instructions. Simply upload the TXT report to your preferred AI assistant.

I personally recommend ChatGPT, as it can present diagnostic results through clear graphs, charts, tables and visual summaries, alongside detailed explanations and step-by-step troubleshooting recommendations.

The included instructions encourage the AI to provide:

- An overall assessment of network health.
- Accurate latency, packet loss and historical disconnect visualisations.
- Evidence-based fault isolation and root cause investigation.
- A short, interactive checklist of troubleshooting steps already attempted.
- Hardware-specific and driver-specific research where internet access is available.
- Prioritised solutions based on supporting and conflicting diagnostic evidence.
- Clear distinctions between confirmed findings, strongly suspected causes and unverified possibilities.
- Targeted diagnostic tests when the available evidence is insufficient.
- Comparisons between previous diagnostic reports.
- Instructions for verifying whether a proposed solution has resolved the problem.
- Technical summaries for your ISP or IT support, where appropriate.

The AI instructions are specifically designed to avoid repeatedly suggesting generic troubleshooting steps or unnecessary configuration changes without technical justification.

The tool assumes that users may have already exhausted conventional troubleshooting methods, regardless of their technical knowledge.

The aim is to identify and resolve the underlying issue, rather than simply provide general networking advice or unnecessary optimisation tips.

Other AI assistants, such as Gemini and Claude, can also be used, although the quality and availability of visual analysis may vary.

No detailed prompt or extensive technical knowledge is required.

This feature is entirely optional. The diagnostic does not connect to any AI service or automatically upload your report.

## System Requirements

- Windows 10 or Windows 11.
- Built-in Windows PowerShell.
- Administrator access for complete diagnostic coverage.
- An internet connection for external connectivity tests. Local diagnostic checks can still operate without internet access.

| Operating System or Environment | Compatibility |
| --- | --- |
| Windows 11 | Development and runtime testing platform |
| Windows 10 | Intended compatibility, not fully verified |
| Windows PowerShell 5.1 | Tested |
| PowerShell 7 | Intended compatibility |

The latest diagnostic engine corrections have passed static validation and are awaiting further runtime verification.

## Privacy and Security

The diagnostic is read-only with respect to system and network configuration.

- No system or network configuration changes.
- No automatic repairs or driver installations.
- No additional software installation.
- No persistent background monitoring.
- No scheduled tasks or permanent background services.
- No automatic report uploads.
- No advertisements, subscriptions or telemetry collection.
- Common sensitive network identifiers are redacted.
- Previous diagnostic reports may be read locally for comparison.

The diagnostic communicates with public endpoints, including Google, Cloudflare and Microsoft, for connectivity testing.

All diagnostic reports are stored locally. Reports should still be reviewed before being shared publicly or uploaded to third-party AI services.

Administrator privileges are requested to access protected diagnostic information. The temporary, process-scoped PowerShell execution policy bypass does not permanently alter system settings.

## Limitations

The diagnostic provides a snapshot of network conditions alongside available historical event logs.

Although it is designed to investigate a broad range of common and uncommon Windows networking problems, it cannot guarantee detection of every fault.

Intermittent problems, sustained download and upload performance, bufferbloat, application-specific network paths, physical hardware faults and problems within ISP infrastructure may require additional testing.

Historical correlations do not necessarily establish causation. Driver package references do not guarantee compatibility, and negotiated link speeds do not represent actual download or upload performance.

Wireless channel observations do not directly measure interference or congestion. System-wide processor interrupt and DPC indicators do not independently identify a faulty driver.

Some diagnostic information may be unavailable depending on hardware, drivers, Windows configuration and event log retention.

The diagnostic does not automatically repair problems, and AI-generated interpretations should be treated as troubleshooting guidance rather than guaranteed diagnoses.

## Current Version

- Public release: v1.1.0
- Internal diagnostic engine: v11.2

## Development

My aim is to keep this project free, lightweight, portable and accessible without introducing unnecessary features, dependencies or paywalls.

The project's philosophy is to make advanced network diagnostics accessible to everyone without limiting its technical depth to basic troubleshooting.

I want this tool to be genuinely useful for people experiencing both straightforward and difficult-to-diagnose network problems.

Feedback, bug reports, suggestions and contributions are welcome through GitHub Issues and Pull Requests.

## Licence

Distributed under the MIT Licence. See the LICENSE file for details.

The software is provided as is, without warranty.
