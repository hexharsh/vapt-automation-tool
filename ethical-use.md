# Ethical Use Policy

This tool performs network service discovery. Scanning systems without permission may be illegal in your jurisdiction (for example under computer misuse laws) and may violate terms of service.

## You May

- Scan systems **you own**, such as your own lab VMs (e.g., Metasploitable, intentionally vulnerable containers).
- Scan systems where you have **explicit written authorization** that defines scope and timing.
- Scan hosts that explicitly permit it, such as `scanme.nmap.org`, within their stated limits.

## You Must Not

- Scan third-party, corporate, cloud, or government systems without written permission.
- Use the tool to cause disruption or to support unauthorized access.
- Publish reports containing real IP addresses, hostnames, or data from systems you do not own.

## Built-in Safeguards

| Safeguard | Purpose |
|---|---|
| Single-host validation | No CIDR ranges, lists, or wildcards, which prevents accidental mass scanning |
| Authorization prompt | Requires typing `yes` (or `--i-am-authorized`) before every live scan |
| Non-intrusive scan profile | TCP connect + version detection only; no NSE exploit, brute-force, or DoS scripts |
| No `-T5` timing | Avoids aggressive scan rates |
| No shell execution | Nmap is run with an argument list, so input cannot inject commands |
| No stored credentials | The tool never requires or saves credentials |

## Responsibility

The author accepts no liability for misuse. By using this tool you confirm that you are authorized to test the target.
