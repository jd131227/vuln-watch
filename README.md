# Vuln Watch

A small always-on-top Windows desktop panel that lists the latest serious vulnerability announcements in one place: actively exploited vulnerabilities (CISA KEV), new Critical and High CVEs (NVD), Microsoft's monthly updates (MSRC) and vendor security advisories (Fortinet, Cisco, Palo Alto Networks, Siemens, CISA ICS). It refreshes every 30 minutes and shows each item as **level · date · ID · name · OS / product**.

![Vuln Watch panel](docs/screenshot.png)

## Why this exists

A small IT or security team has to follow many advisory pages every day: CISA, NVD, Microsoft and each network or plant-equipment vendor. Vuln Watch reads those public feeds and puts the items that matter most (exploited, Critical, High) on the desktop, with a filter for network and OT equipment. It is read-only, needs no account or API key, and is a single Python file that uses only the standard library.

## Run

Requires Windows and Python 3.10 or later (Tkinter is included with the standard Windows installer).

```
python vuln_watch.py
```

Its data (window position, seen list, cache, reports and log) is kept in `%LOCALAPPDATA%\VulnWatch`.

## Controls

| Action | Result |
|---|---|
| Drag | Move (position is remembered) |
| Drag the ◢ corner or the right / bottom edge | Resize; the Name column takes the extra width (size is remembered) |
| Drag a divider in the header row | Column width (remembered). Double-click a divider to reset |
| Ctrl + mouse wheel | Text size 80 % – 160 % (remembered) |
| Double-click the header | Refresh now |
| Right-click | Menu: refresh / open advisory / open each source site / write report / data folder / close |
| Click a row | Details below the list (product, score, EPSS, exploited, due date, description) |
| Double-click a row | Open the advisory in the browser |
| ✕ | Close |

- **New**: exploited or Critical items that appeared since the last run are marked ● and announced with a Windows toast.
- ⚠ = actively exploited (highest priority).

### Filters

| Tab | Shows |
|---|---|
| All | everything from the last 7 days, newest first |
| Exploited | CISA KEV entries and Microsoft CVEs flagged "exploited" |
| Critical / High | by CVSS level (Microsoft Critical / Important mapped the same way) |
| Windows / MS | Microsoft products: Windows, Office, Edge, SQL Server, Azure, M365 |
| Network / OT | firewalls, VPNs, routers, switches, hypervisors, PLC / HMI / SCADA and other device firmware |
| Vendors | Fortinet PSIRT, Cisco PSIRT, Palo Alto Networks, Siemens ProductCERT, CISA ICS advisories |

## Command line

```
python vuln_watch.py --report            print the list and write latest_report.md / .csv / .json
python vuln_watch.py --report --days 14  look back 14 days instead of 7
python vuln_watch.py --json              JSON on stdout (for automation)
python vuln_watch.py --cycle 15          refresh every 15 minutes (default 30)
python vuln_watch.py --no-toast          no toast notifications
```

Reports are refreshed on every fetch: `%LOCALAPPDATA%\VulnWatch\latest_report.md` (Markdown) and `.csv` (Excel).

## How to read the level

The fix targets below are a suggested starting point. Adjust them to your own policy.

| Shown | Meaning | Suggested target |
|---|---|---|
| ⚠ Exploited (KEV) | used in real attacks | first; fix within the KEV due date |
| CRIT | CVSS 9.0+ / Microsoft "Critical" | 14 days |
| HIGH | CVSS 7.0+ / Microsoft "Important" | 30 days |
| MED | CVSS 4.0+ | 90 days |
| EPSS | probability of exploitation within 30 days | 10 % or more: raise one level |

## Sources (all public, free, no API key)

| Source | What it gives |
|---|---|
| CISA KEV | actively exploited CVEs, vendor / product, due date, ransomware use |
| CVE.org | CNA severity and affected platforms for KEV entries |
| NVD 2.0 | new Critical / High CVEs with CVSS and CPE (OS) |
| Microsoft MSRC | monthly security updates: product, severity, exploited flag |
| Fortinet PSIRT | FortiGuard advisories with CVSS score |
| Cisco PSIRT | advisories with Security Impact Rating and CVE list |
| Palo Alto Networks | security advisories with CVSS |
| Siemens ProductCERT | industrial product advisories with CVSS from CSAF |
| CISA ICS advisories | multi-vendor OT advisories with CVSS v3 / v4 |
| GitHub Advisories | Critical advisories for libraries and open source |
| FIRST EPSS | exploitation probability |

## Notes

- Read-only: it sends plain HTTP GET requests to the sites above and writes only its own files in `%LOCALAPPDATA%\VulnWatch`.
- If a source is temporarily down, the status line shows "no data: NVD" and the other sources still display. `vuln-watch.log` records the cause.
- "OS / product" is derived from CPE data where available, otherwise guessed from vendor and product keywords.
- This tool is not affiliated with CISA, NIST, Microsoft or any vendor listed. Always confirm details on the original advisory.

## Build a single .exe (optional)

```
pip install pyinstaller pillow
python make-icon.py vuln-shield
python -m PyInstaller --onefile --noconsole --name VulnWatch --icon vuln-shield.ico ^
  --add-data "vuln-shield-64.png;." --add-data "vuln-shield.ico;." vuln_watch.py
```

## License

MIT
