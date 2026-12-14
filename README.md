# GridHawk

**LAN Device Inventory & ARP Scanner**

> **Discover Your Network. Know Every Device.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux-2F4F4F)](https://github.com/solcoteh/GridHawk)

GridHawk is a cross-platform command-line tool for discovering and documenting devices on local IPv4 networks. It combines ICMP ping probes with ARP and neighbor-table inspection, enriches observed MAC addresses with public vendor registries, optionally resolves hostnames, and produces self-contained HTML and TXT inventory reports.

GridHawk is designed for network administrators, security practitioners, homelab operators, and anyone who wants a clear, evidence-based view of the devices attached to the networks they manage.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Supported Platforms](#supported-platforms)
- [Installation](#installation)
- [Usage](#usage)
  - [Interactive scan](#interactive-scan)
  - [Interface discovery](#interface-discovery)
  - [Command-line options](#command-line-options)
  - [Examples](#examples)
- [Reports](#reports)
- [Data Sources and Privacy](#data-sources-and-privacy)
- [Important Limitations](#important-limitations)
- [Responsible Use](#responsible-use)
- [Troubleshooting](#troubleshooting)
- [Exit Codes](#exit-codes)
- [License](#license)

---

## Overview

Local networks are rarely as simple as they appear. Laptops sleep, phones rotate their MAC addresses, virtual machines share physical adapters, and firewalls silently discard ICMP traffic. A device list assembled from only one signal is often incomplete or misleading.

GridHawk addresses that problem by collecting and distinguishing **multiple independent observations**:

- Which IPv4 interfaces and routes exist on the local host.
- Which addresses answered an ICMP echo request.
- Which addresses have entries in the operating system's ARP or neighbor table.
- Which MAC address is associated with each observed IPv4 address.
- What public vendor registries say about that MAC address.
- What reverse DNS says about each address.
- What the combined evidence suggests about the device's role.

The result is a selected-subnet inventory in HTML or plain text, with the evidence and reasoning behind each row preserved rather than collapsed into a single "online" or "offline" label.

GridHawk is an **IPv4 discovery and inventory tool**. It is not a port scanner, vulnerability scanner, packet sniffer, exploitation framework, or complete asset-management platform.

---

## Features

### Network discovery

- **LAN device discovery** using ICMP echo requests plus ARP/neighbor-table observations.
- **IPv4 interface and route detection** through native operating-system facilities:
  - PowerShell and .NET networking APIs on Windows.
  - `ip` from iproute2 on Linux.
- **Direct-route validation** before scanning: GridHawk identifies an interface with an on-link route for the selected subnet and refuses ambiguous or conflicting selections.
- **Automatic exclusion** of network and broadcast addresses for prefixes up to `/30`.
- **Rejection of non-unicast ranges** such as `0.0.0.0/8`, `127.0.0.0/8`, multicast, and reserved space.
- **Concurrent ICMP probing** with a configurable worker pool (default 24, range 1–64).
- **Pre-scan and mid-scan ARP snapshots**, allowing GridHawk to distinguish entries that were already cached from MAC addresses observed during the scan.
- **Interface listing** without requiring the ping utility.

### Address and vendor intelligence

- **MAC address validation and normalization**, filtering out zero, multicast, and malformed hardware addresses.
- **MAC vendor identification** from five public data sets:
  - IEEE MA-L (`/24`)
  - IEEE MA-M (`/28`)
  - IEEE MA-S (`/36`)
  - IEEE IAB (`/36`)
  - Wireshark manufacturer database
- **Longest-prefix matching**, with all matching registry sources cited when several registries agree at the same prefix length.
- **Locally administered MAC detection** for randomized or privately assigned addresses.
- **Optional MACLookup fallback** for unknown, globally administered `/24` prefixes.
- **Reverse DNS hostname resolution** through the system resolver, when enabled.
- **Local vendor registry caching** with a seven-day freshness window and graceful fallback when a refresh fails.

### Classification

- **Heuristic device classification** based on network role, hostname, MAC registrant, and repeated-MAC behavior.
- **Confidence and reasoning** for every classified row, rather than an unexplained label.
- Categories include scanning host, default gateway, phone or tablet, game console, laptop, desktop or workstation, printer, camera or smart doorbell, modem or ONT, network switch, wireless access point, router or firewall, TV or media player, NAS, server, and several vendor-derived categories.

### Reporting

- **Self-contained HTML reports** with embedded CSS and JavaScript, a restrictive Content Security Policy, and no external assets.
- **Plain-text reports** suitable for logs, ticketing systems, and terminal review.
- **Interactive HTML filtering**: free-text search across all columns and a device-type filter.
- **Print-friendly report styling.**
- **Atomic report writes** to avoid partially written files.
- **Timestamped, subnet-specific report filenames.**

### Operations

- **Offline mode** for environments that cannot or should not contact vendor registries.
- **Windows and Linux support** with platform-appropriate networking commands.
- **Standard library only** — no third-party Python packages are required.
- **Clear exit codes** for automation and scripting.

---

## Supported Platforms

GridHawk supports **Windows** and **Linux**. Other operating systems, including macOS, are not supported by the current source code.

### Windows

Required components:

- **Python 3.10 or newer**
- **PowerShell** (`powershell.exe`), including the `NetTCPIP` module used by `Get-NetRoute` and `Get-NetNeighbor`
- **`ping.exe`** (included with Windows)

GridHawk uses PowerShell with .NET networking classes and the `NetTCPIP` cmdlets to enumerate IPv4 interfaces, routes, and neighbor entries.

### Linux

Required components:

- **Python 3.10 or newer**
- **iproute2** — provides the `ip` command
- **iputils-ping** — provides the `ping` command

GridHawk uses `ip -j` (JSON output) for link, address, route, and neighbor data.

### Python version

**Python 3.10 is the minimum supported version.** The source uses `int.bit_count()`, introduced in Python 3.10, as well as `str.removeprefix()`, introduced in Python 3.9. The higher requirement governs. GridHawk is a single script and does not declare a package version constraint in a `pyproject.toml` or `setup.py`.

### Privileges

GridHawk does not request elevation. It executes the normal `ping`, `ip`, and PowerShell commands available to the current user. Operating-system policy, endpoint protection, or restricted shell environments may still limit those commands.

---

## Installation

GridHawk consists of a single Python file and uses only the Python standard library, so installation is minimal.

### Clone the repository

```bash
git clone https://github.com/solcoteh/GridHawk.git
cd GridHawk
```

### Windows

1. Install Python 3.10 or newer from [python.org](https://www.python.org/downloads/) and enable **Add python.exe to PATH** during installation.
2. Open PowerShell in the project directory.
3. Verify the interpreter:

   ```powershell
   python --version
   ```

4. Run GridHawk:

   ```powershell
   python gridhawk.py
   ```

No `pip install` step is required.

### Linux

1. Install Python 3.10 or newer and the required networking utilities.

   Debian / Ubuntu:

   ```bash
   sudo apt update
   sudo apt install python3 iproute2 iputils-ping
   ```

   Fedora:

   ```bash
   sudo dnf install python3 iproute iputils
   ```

   Arch Linux:

   ```bash
   sudo pacman -S python iproute2 iputils
   ```

2. Clone the repository and enter it:

   ```bash
   git clone https://github.com/solcoteh/GridHawk.git
   cd GridHawk
   ```

3. Verify the tools:

   ```bash
   python3 --version
   ip -V
   ping -V
   ```

4. Run GridHawk:

   ```bash
   python3 gridhawk.py
   ```

### Optional virtual environment

A virtual environment is optional because there are no third-party dependencies. If you prefer one:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python gridhawk.py
```

```bash
python3 -m venv .venv
source .venv/bin/activate
python gridhawk.py
```

---

## Usage

### Interactive scan

Start GridHawk without arguments:

```bash
python gridhawk.py
```

On Linux, use `python3` if that is how Python is installed:

```bash
python3 gridhawk.py
```

GridHawk displays a banner and then prompts for:

1. **Target IPv4 address** — an address inside the subnet you want to inventory, for example `192.168.1.34`. The address is used with the subnet input to calculate the target network; it does not need to be the address of a specific device.
2. **Subnet prefix or mask** — either CIDR notation such as `/24`, or a dotted mask such as `255.255.255.0`. Masks must use contiguous bits. The resulting range must contain usable unicast IPv4 addresses.
3. **Report format** — `1` for TXT, `2` for HTML, or `3` for both. The default is **both**.
4. **Hostname lookup** — whether to perform reverse DNS through the system resolver. The default is **yes**.
5. **MACLookup fallback** — whether to allow online `/24` prefix queries for MAC addresses that the local registries could not identify. The default is **no**. This prompt is skipped in offline mode.

After the prompts, GridHawk:

1. Detects interfaces and routes.
2. Selects the interface with a direct route for the target subnet, or reports why it cannot.
3. Reads a pre-scan ARP/neighbor snapshot.
4. Probes addresses concurrently, printing progress.
5. Re-reads the ARP/neighbor table after batches of probes.
6. Loads vendor registries, optionally queries MACLookup, and optionally resolves hostnames.
7. Classifies observed devices.
8. Writes the selected report format or formats.

Example session:

```text
========================================
  GridHawk
  LAN Device Inventory & ARP Scanner
========================================

Target IPv4 address (e.g. 192.168.1.34) > 192.168.1.34
Subnet prefix or mask (e.g. /24 or 255.255.255.0) > /24
Report format | 1 TXT | 2 HTML | 3 Both [3] >
Look up hostnames using the system resolver? 1 Yes | 2 No [1] >
Allow MACLookup to query six-digit prefixes for unknown MACs? 1 Yes | 2 No [2] >
Network 192.168.1.0/24 | Interface Wi-Fi | 254 usable addresses
Pinged 254 of 254 | Replies 12
Looking up MAC registrants and classifying devices...
Report saved to C:\Users\you\GridHawk\gridhawk_192.168.1.0_24_20261214_201500_123456.html
Report saved to C:\Users\you\GridHawk\gridhawk_192.168.1.0_24_20261214_201500_123456.txt
```

The interface name and address count in the example are illustrative; GridHawk prints the actual values it detects.

### Interface discovery

List detected IPv4 interfaces, their addresses, and subnets without running a scan:

```bash
python gridhawk.py --list-interfaces
```

Example output:

```text
Detected IPv4 interfaces
  Wi-Fi 2 [24]  192.168.1.154/24  (subnet 192.168.1.0/24)
  Ethernet 2 [14]  192.168.56.1/24  (subnet 192.168.56.0/24)
```

Windows adapters show their interface index in brackets. If an interface has no direct route for its own prefix, GridHawk appends a note.

### Command-line options

| Option | Description |
| --- | --- |
| `-h`, `--help` | Show usage information and exit. |
| `--offline` | Use cached vendor registries, do not refresh them over the network, and skip the optional online MACLookup fallback. Scanning, reporting, and reverse DNS are unaffected. |
| `--interface NAME` | Select an interface explicitly. Use the interface name on Linux, or the name or numeric index on Windows. |
| `--list-interfaces` | Show detected IPv4 interfaces and subnets, then exit. Does not require the ping utility. |
| `--output-dir PATH` | Write reports to `PATH`. Defaults to the current working directory. The directory is created if necessary. |
| `--workers N` | Number of concurrent ping probes, from 1 to 64. Default: 24. |

Report format, hostname lookup, and MACLookup opt-in are selected interactively; they are not command-line flags.

### Examples

Scan interactively with default settings:

```bash
python gridhawk.py
```

List interfaces first, then select one explicitly:

```bash
python gridhawk.py --list-interfaces
python gridhawk.py --interface "Wi-Fi 2"
```

On Linux:

```bash
python3 gridhawk.py --interface wlan0 --workers 32
```

Use cached vendor data only and write reports to a dedicated directory:

```bash
python gridhawk.py --offline --output-dir reports
```

On Windows PowerShell:

```powershell
python gridhawk.py --offline --output-dir .\reports
```

Increase concurrency for a large local subnet:

```bash
python3 gridhawk.py --workers 48
```

Use a dotted subnet mask when prompted:

```text
Subnet prefix or mask (e.g. /24 or 255.255.255.0) > 255.255.255.0
```

### Subnet selection rules

GridHawk does not scan an arbitrary address range that is unrelated to the local host. It requires a detected ARP-capable Ethernet or Wi-Fi interface with a **direct on-link route** for the chosen network.

- If no interface matches, GridHawk lists the interfaces it found and exits.
- If several interfaces match, GridHawk refuses to guess; rerun with `--interface`.
- If part of the requested subnet is reachable through a different route, GridHawk asks for a smaller local subnet.
- Network and broadcast addresses are excluded for prefixes up to `/30`.
- Non-unicast, loopback, multicast, and reserved ranges are rejected.
- If the subnet is configured on a Windows host but you are running inside WSL, GridHawk suggests running it with Windows Python from PowerShell.

---

## Reports

GridHawk writes one or both report formats:

- **HTML** — a self-contained interactive report.
- **TXT** — a plain-text report with the same inventory data and notes.

### Report naming

Reports are named from the scanned network and a high-resolution timestamp:

```text
gridhawk_<network-address>_<prefix-length>_<YYYYmmdd_HHMMSS_microseconds>.<extension>
```

Example:

```text
gridhawk_192.168.1.0_24_20261214_201500_123456.html
gridhawk_192.168.1.0_24_20261214_201500_123456.txt
```

Reports are written to the current working directory unless `--output-dir` is supplied. GridHawk creates the output directory if it does not exist and writes each report atomically.

### Report contents

Each report begins with the scan summary and then lists observed addresses. Summary statistics are:

- **Addresses checked**
- **Ping replies**
- **No reply**
- **MACs recorded**
- **Probe error**
- **Report rows**

Each inventory row contains:

| Column | Meaning |
| --- | --- |
| **IP** | The IPv4 address observed. |
| **Ping** | `Reply`, `Reply (<rtt>)`, `No reply`, or `Probe error`. |
| **MAC** | The normalized MAC address from the neighbor table, or `—`. |
| **Discovery evidence** | How the address was observed. |
| **Hostname** | Reverse DNS name when hostname lookup is enabled. |
| **MAC registrant** | Vendor or organization associated with the MAC prefix. |
| **Vendor sources** | Registries that matched and the prefix lengths used. |
| **Device type or role** | Heuristic category, or `Unknown`. |
| **Confidence** | `High`, `Medium`, `Low`, or `—`. |
| **Reason** | The evidence supporting the classification. |

### Discovery evidence

The evidence column distinguishes observations:

- **Local interface** — the address is configured on the scanning host.
- **Static ARP entry** — the neighbor entry is marked permanent or no-ARP.
- **MAC observed during scan** — the MAC appeared during the scan and differs from, or was newly reachable compared with, the pre-scan cache.
- **MAC in pre-scan ARP cache** — the MAC was already cached and was not newly observed during the scan.
- **MAC in ARP cache** — the MAC was present in an ARP snapshot without a stronger classification.
- **Ping reply only** — the address replied to ICMP but had no usable neighbor entry.

Neighbor-table state flags such as `REACHABLE`, `STALE`, or `DELAY` are appended in square brackets when the operating system reports them.

### HTML report behavior

The HTML report is a single file with inline CSS and JavaScript. It does not load external fonts, images, or scripts. The report's Content Security Policy restricts it to inline resources, and all report fields are HTML-escaped.

The HTML report provides:

- A search box that matches tokens across all columns.
- A device-type dropdown built from the categories present in that report.
- A live visible-row counter.
- An explanation of the evidence model.
- A list of data-source and scan notes.
- Print styling that hides interactive controls.

### TXT report behavior

The TXT report includes the same per-host fields and scan notes in a plain, line-oriented format suitable for terminals, logs, and ticketing systems.

### Classification

Classification is deliberately conservative:

- The **scanning host** and **default gateway** are classified with **High** confidence based on configuration evidence.
- Hostname patterns can produce **Medium** confidence categories such as phone, console, laptop, printer, camera, switch, access point, router, TV, NAS, or server.
- MAC registrant product ranges can produce **Low** confidence categories for a small set of vendor groups.
- A MAC shared by several IP addresses suppresses device-type inference for those rows until independent evidence is available.
- Otherwise the row remains **Unknown**, with a reason explaining what is missing.

These labels are hypotheses, not authoritative device identification.

---

## Data Sources and Privacy

GridHawk uses several public vendor registries and one optional third-party API. All network access is performed directly by the Python process.

### Vendor registries

| Source | Purpose | Default behavior |
| --- | --- | --- |
| **IEEE MA-L** | 24-bit MAC assignments (`oui.csv`) | Downloaded and cached |
| **IEEE MA-M** | 28-bit MAC assignments (`mam.csv`) | Downloaded and cached |
| **IEEE MA-S** | 36-bit MAC assignments (`oui36.csv`) | Downloaded and cached |
| **IEEE IAB** | 36-bit IAB assignments (`iab.csv`) | Downloaded and cached |
| **Wireshark manufacturer database** | Additional OUI and prefix assignments (`manuf`) | Downloaded and cached |

Source URLs are defined in the script:

- `https://standards-oui.ieee.org/oui/oui.csv`
- `https://standards-oui.ieee.org/oui28/mam.csv`
- `https://standards-oui.ieee.org/oui36/oui36.csv`
- `https://standards-oui.ieee.org/iab/iab.csv`
- `https://www.wireshark.org/download/automated/data/manuf`

Each registry download is limited to 16 MiB. A registry must parse to at least 100 valid records before it is accepted. Cached registries younger than seven days are reused without a network request. Older cached copies are refreshed when online; if a refresh fails, the cached copy is used and the failure is recorded in the report notes.

### Local cache

Vendor registries are cached in:

- **Windows:** `%LOCALAPPDATA%\lan-inventory`
- **Linux:** `$XDG_CACHE_HOME/lan-inventory`, or `~/.cache/lan-inventory` when `XDG_CACHE_HOME` is unset

The cache directory name is `lan-inventory`; it is not stored inside the repository. Reports are not cached there.

### Optional MACLookup fallback

If the local registries do not identify a MAC, the user may opt in to MACLookup:

- Endpoint: `https://api.maclookup.app/v2/macs/<six-hex-character-prefix>`
- Only the **six-character `/24` prefix** is sent, not the full MAC address and not the scan inventory.
- Queries are grouped by unique prefix, with a short delay between requests.
- Locally administered MACs are not queried.
- The feature is off by default and is disabled in `--offline` mode.
- If MACLookup returns a service error, GridHawk stops further MACLookup requests and records a note.

As with any HTTP request, MACLookup can observe the connecting IP address and standard request metadata. Sending only the MAC prefix does not make the request anonymous.

### Reverse DNS

When hostname lookup is enabled, GridHawk asks the **system resolver** for the hostname of each observed IP address. This may consult the local hosts file, local DNS caches, or configured DNS servers, depending on the operating system. Reverse DNS is separate from the optional MACLookup query.

### Offline mode

`--offline` prevents:

- Downloads or refreshes of IEEE and Wireshark registries.
- The optional MACLookup fallback.

`--offline` does **not** disable:

- ICMP probing.
- ARP/neighbor-table inspection.
- Interface and route detection.
- Report generation.
- Reverse DNS hostname resolution, if the user answers **Yes** to the hostname prompt.

In offline mode, cached registries are used if present. If no usable cache exists, vendor and source fields are left empty and the report notes that the registry was unavailable. Because reverse DNS may still contact configured DNS servers, users who require no outbound name resolution should answer **No** to the hostname prompt as well.

### Other network behavior

GridHawk does not include telemetry, analytics, advertising, or a remote control channel. It does not upload reports. Its only outbound HTTP requests are registry downloads and the optional MACLookup prefix queries described above.

Reports can contain internal IP addresses, MAC addresses, hostnames, and vendor information. Treat them as potentially sensitive network documentation.

---

## Important Limitations

GridHawk is an evidence-collection tool, not an authoritative source of truth.

### ICMP and ARP are different observations

An ICMP reply proves that a host responded to an echo request at that moment. An ARP entry proves that the local host has a mapping between an IPv4 address and a MAC address. These are independent observations:

- A device can reply to ping but have no ARP entry.
- A device can have a cached ARP entry without being currently online.
- A stale ARP entry can persist after a device disconnects.
- A firewall can block ICMP while the device remains active.

A row in a GridHawk report is therefore not a guarantee of current reachability.

### Not all devices will appear

Devices may be absent when they are:

- **Offline or asleep.**
- **Connected to a different VLAN or subnet.**
- **Isolated by Wi-Fi client isolation or switch port isolation.**
- **Blocking ICMP and absent from the local ARP cache.**
- **IP-less** (for example, unmanaged switches, some printers in low-power states, or devices using only non-IP protocols).
- **Hidden behind a router** on a different broadcast domain.

GridHawk scans the selected local subnet only. It does not perform routed discovery across arbitrary networks.

### MAC registrant data is not a complete device identity

An IEEE or Wireshark prefix identifies the organization to which a MAC address block was assigned. It does not necessarily identify:

- The final product manufacturer.
- The product model.
- The current owner or user.
- The device type.

Many devices use adapters, chipsets, or virtual interfaces from other vendors. Contract manufacturing and reassignment further weaken the inference.

### Random and shared MAC addresses

Modern phones and laptops may use **locally administered or randomized MAC addresses**. GridHawk flags these, but cannot resolve a vendor from them.

A **shared MAC address** can have several explanations:

- Multiple IPv4 addresses on one physical device.
- Proxy ARP.
- A virtual interface or container.
- A hypervisor bridge.
- Duplicate or cloned MAC configuration.

GridHawk suppresses device-type inference when it observes the same MAC under multiple IPs, but it cannot determine the true cause.

### Classification is heuristic

Device categories are inferred from hostnames, vendor ranges, and network roles. Hostnames can be changed by users or assigned automatically by DHCP. Vendor ranges cover broad product portfolios. Classification confidence reflects the strength of the evidence, not certainty about the physical device.

### Vendor data can be incomplete or stale

IEEE and Wireshark registries change over time. GridHawk reuses a cache for up to seven days by default and can operate from older cached data if refreshes fail. Unregistered, private, or newly assigned prefixes may remain unidentified.

### Scope

GridHawk does **not** perform:

- TCP or UDP port scanning.
- Service or version detection.
- Vulnerability assessment.
- Exploitation.
- Packet capture or deep packet inspection.
- Wireless network discovery or association.
- IPv6 discovery.
- Complete enterprise asset discovery.
- Continuous monitoring or historical inventory.

It is a point-in-time IPv4 inventory helper.

### Operational constraints

- ICMP may be blocked by endpoint firewalls or network policy.
- Some environments rate-limit, filter, or monitor ping traffic.
- A very large subnet with high concurrency can still take time; GridHawk processes probes in batches and refreshes the neighbor table between batches.
- `--workers` values above the default increase concurrency and may interact with host or network rate limits.
- Reports reflect the moment of the scan and the state of the local ARP/neighbor table at that time.

---

## Responsible Use

GridHawk sends ICMP echo requests and reads local ARP/neighbor state. Use it **only on networks that you own or have explicit written permission to assess**.

Do not use GridHawk to:

- Probe networks without authorization.
- Bypass network segmentation, monitoring, or access controls.
- Conduct unauthorized reconnaissance.
- Disrupt production traffic through aggressive scanning.

Network scanning can be logged, may trigger intrusion-detection alerts, and may violate organizational policy or law. You are responsible for complying with all applicable rules, contracts, and regulations. Choose conservative worker counts and scan windows on networks where ICMP traffic is sensitive.

If you discover a security issue in GridHawk itself, report it privately to the repository owner rather than opening a public issue containing sensitive details.

---

## Troubleshooting

### `python` is not recognized

Install Python 3.10 or newer and ensure it is on `PATH`. On Windows, reinstall from [python.org](https://www.python.org/downloads/) with **Add python.exe to PATH** selected. On Linux, use `python3` if `python` is unavailable.

### `Required command ip was not found`

Install iproute2:

```bash
sudo apt install iproute2        # Debian / Ubuntu
sudo dnf install iproute         # Fedora
sudo pacman -S iproute2          # Arch Linux
```

### `Required command ping was not found`

Install iputils-ping:

```bash
sudo apt install iputils-ping    # Debian / Ubuntu
sudo dnf install iputils         # Fedora
sudo pacman -S iputils           # Arch Linux
```

On Windows, `ping.exe` is part of the operating system; if it is missing or blocked, repair the system or check endpoint-protection policy.

### `GridHawk runs on Windows and Linux.`

The current source rejects other operating systems, including macOS. Run GridHawk on a supported Windows or Linux host.

### No interface is detected for the subnet

Run:

```bash
python gridhawk.py --list-interfaces
```

Check that the host has an active Ethernet or Wi-Fi interface with an IPv4 address on the target subnet. VPN adapters, loopback, tunnels, and some virtual adapters are excluded. If the subnet belongs to a Windows host but you are running inside WSL, run GridHawk with Windows Python from PowerShell instead.

### Multiple interfaces match the range

GridHawk will not guess. Select the intended adapter:

```bash
python gridhawk.py --interface "Wi-Fi 2"
```

On Linux, use the interface name such as `eth0` or `wlan0`. On Windows, use the adapter name or its numeric index from `--list-interfaces`.

### `Part of this subnet uses a different route`

The requested range spans more than one route. Enter a smaller subnet that is directly attached to the selected interface, or choose the correct interface explicitly.

### Invalid subnet mask

Masks must have contiguous bits. Use CIDR notation (`/24`) or a valid dotted mask (`255.255.255.0`). Masks such as `255.0.255.0` are rejected.

### `Enter a subnet containing usable unicast IPv4 addresses`

GridHawk rejects loopback, unspecified, multicast, and reserved ranges (`0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, and `240.0.0.0/4`). Choose the unicast subnet assigned to your local interface.

### `This range contains only network or broadcast addresses`

The selected range has no usable host addresses after network and broadcast exclusion. Choose a larger or different subnet.

### Missing ARP observations

If ping replies are absent and few MAC addresses appear:

- Confirm the subnet and interface are correct.
- Check whether host firewalls block ICMP.
- Check whether Wi-Fi client isolation or switch port isolation is enabled.
- Confirm devices are awake and connected.
- Remember that ARP entries may be incomplete even when a device is online.
- Try a smaller subnet to reduce scan time and refresh cadence.

GridHawk still reports addresses found in the local ARP cache even when they do not reply to ping, but cached entries are not proof of current availability.

### `Could not read the ARP cache before scanning`

GridHawk continues with an empty baseline and records the failure in the report notes. The scan can still produce ping-based observations, but it cannot distinguish newly observed MACs from pre-existing entries. Check that `ip` or PowerShell can read neighbor information for the selected interface.

### Vendor lookup failures

If a registry cannot be downloaded or parsed:

- GridHawk falls back to a cached copy when one exists.
- The report notes whether the source was downloaded, cached, or unavailable.
- Use `--offline` to avoid network access and rely on the cache.
- Check proxy, firewall, DNS, TLS interception, and cache-directory permissions.
- The cache is at `%LOCALAPPDATA%\lan-inventory` on Windows or `$XDG_CACHE_HOME/lan-inventory` / `~/.cache/lan-inventory` on Linux.
- A cache controlled by another user account may not be writable; remove or repair it if necessary.

### MACLookup failures

The MACLookup fallback is optional and off by default. If the service is unavailable, rate-limits requests, or returns an error, GridHawk stops further MACLookup queries and records a note. Local IEEE and Wireshark matching still applies. Rerun later, disable the fallback, or use `--offline`.

### Offline operation

Use:

```bash
python gridhawk.py --offline
```

Offline mode works best after at least one successful online run has populated the registry cache. If the cache is empty, GridHawk cannot identify vendors from the public registries. Offline mode does not disable hostname resolution; answer **No** to the hostname prompt if no resolver traffic is permitted.

### All probes fail and GridHawk exits with status 2

This usually means `ping` cannot execute or every probe failed. Check the ping utility, endpoint security policy, raw-socket or capability restrictions, and whether the selected interface can reach the subnet. Run `--list-interfaces` to verify interface detection.

### Reports are not where expected

By default, reports are written to the **current working directory**, not the script directory. Use `--output-dir` to set an explicit location. GridHawk prints the absolute path of each saved report.

---

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed and reports were written, or interface listing completed. |
| `2` | Configuration, dependency, scan, or output error; also returned when every ping probe failed. |
| `130` | Canceled by the user (`Ctrl+C`) or interrupted by end-of-input. |

---

## License

**A license has not yet been specified for this project.**

No `LICENSE` file is included, and no license is granted beyond what applicable copyright law provides. Do not assume that the source may be copied, modified, or redistributed under an open-source license until the project owner adds one.

If you are the project owner and intend to accept external contributions or permit reuse, add an explicit license before distributing the project publicly.

---

**GridHawk** — *Discover Your Network. Know Every Device.*
