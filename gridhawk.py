#!/usr/bin/env python3
"""GridHawk is a LAN device inventory and ARP scanner for Windows and Linux."""

from __future__ import annotations

import argparse
import csv
import html
import io
import ipaddress
import json
import locale
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from http.client import HTTPException
from itertools import islice
from pathlib import Path
from urllib.request import Request, urlopen

APP_NAME = "GridHawk"
APP_TAGLINE = "LAN Device Inventory & ARP Scanner"
REPORT_TITLE = f"{APP_NAME} Network Inventory"

IPv4 = ipaddress.IPv4Address
Network = ipaddress.IPv4Network
MAC_PATTERN = re.compile(r"[0-9A-F]{12}")
PING_TTL = re.compile(rb"\bttl\s*=\s*\d+", re.IGNORECASE)
PING_RTT = re.compile(rb"\btime\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*ms\b", re.IGNORECASE)
INVALID_NEIGHBOR = {"INCOMPLETE", "UNREACHABLE", "FAILED", "NONE"}
STATIC_NEIGHBOR = {"NOARP", "PERMANENT"}
DISPLAY = ("IP", "Ping", "MAC", "Discovery evidence", "Hostname", "MAC registrant",
           "Vendor sources", "Device type or role", "Confidence", "Reason")
EXPLANATION = (
    "ICMP replies and ARP entries are separate observations. A cached ARP entry alone cannot "
    "confirm current availability. A shared MAC may indicate multiple IPs on one device, proxy ARP, "
    "or a virtual interface. The MAC registrant may be the network adapter manufacturer. "
    "Device types are inferred from the network role, hostname, or vendor product range. "
    "Exact models require more evidence. Offline, isolated, or IP-less devices may be absent."
)
NON_UNICAST_NETWORKS = (
    Network("0.0.0.0/8"), Network("127.0.0.0/8"), Network("224.0.0.0/4"),
    Network("240.0.0.0/4"),
)


class InventoryError(Exception):
    pass


@dataclass(frozen=True)
class Adapter:
    key: str
    name: str
    address: IPv4
    network: Network
    mac: str


@dataclass(frozen=True)
class Route:
    network: Network
    adapter: str
    gateway: IPv4 | None
    on_link: bool


@dataclass(frozen=True)
class Neighbor:
    mac: str
    state: frozenset[str]


@dataclass(frozen=True)
class Ping:
    replied: bool
    rtt: str = ""
    error: str = ""


@dataclass
class Host:
    ip: IPv4
    ping: Ping
    neighbor: Neighbor | None
    evidence: str
    hostname: str = ""
    vendor: str = ""
    sources: str = ""
    category: str = "Unknown"
    confidence: str = "—"
    reason: str = "Available evidence does not establish a device type."

    def columns(self) -> tuple[str, ...]:
        ping = "Reply" if self.ping.replied else "No reply"
        if self.ping.rtt:
            ping = f"Reply ({self.ping.rtt})"
        if self.ping.error:
            ping = "Probe error"
        evidence = self.evidence
        if self.neighbor and self.neighbor.state:
            evidence += " [" + ", ".join(sorted(self.neighbor.state)) + "]"
        return (str(self.ip), ping, self.neighbor.mac if self.neighbor else "—", evidence,
                self.hostname or "—", self.vendor or "—", self.sources or "—",
                self.category, self.confidence, self.reason)


@dataclass(frozen=True)
class Dataset:
    source: str
    filename: str
    url: str
    width: int = 0


DATASETS = (
    Dataset("IEEE MA-L", "oui.csv", "https://standards-oui.ieee.org/oui/oui.csv", 24),
    Dataset("IEEE MA-M", "mam.csv", "https://standards-oui.ieee.org/oui28/mam.csv", 28),
    Dataset("IEEE MA-S", "oui36.csv", "https://standards-oui.ieee.org/oui36/oui36.csv", 36),
    Dataset("IEEE IAB", "iab.csv", "https://standards-oui.ieee.org/iab/iab.csv", 36),
    Dataset("Wireshark", "manuf.txt", "https://www.wireshark.org/download/automated/data/manuf"),
)


def clean(value: str) -> str:
    """Keep remote strings on one line and remove terminal/bidi controls."""
    return " ".join(
        "".join(ch for ch in value if unicodedata.category(ch) not in {"Cc", "Cf", "Cs"}).split()
    )[:300]


def mac_address(value: str) -> str:
    digits = re.sub(r"[:-]", "", value).upper()
    if not MAC_PATTERN.fullmatch(digits) or int(digits, 16) == 0 or int(digits[:2], 16) & 1:
        return ""
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def parse_network(address: IPv4, mask: str) -> Network:
    prefix = mask.removeprefix("/")
    if "." in prefix:
        number = int(IPv4(prefix))
        bits = number.bit_count()
        if number != ((1 << bits) - 1) << (32 - bits):
            raise ValueError("Enter a subnet mask with contiguous bits.")
        prefix = str(bits)
    network = Network(f"{address}/{prefix}", strict=False)
    if any(network.overlaps(block) for block in NON_UNICAST_NETWORKS):
        raise ValueError("Enter a subnet containing usable unicast IPv4 addresses.")
    return network


def ask_value(prompt, parser):
    while True:
        try:
            return parser(input(prompt).strip())
        except ValueError as error:
            print(f"Invalid input. {error}")


def choose(prompt: str, choices: dict[str, str], default: str) -> str:
    def parse(value: str) -> str:
        value = (value or default).lower()
        value = "".join(str(unicodedata.decimal(ch)) if ch.isdecimal() else ch for ch in value)
        if value not in choices:
            raise ValueError("Enter one of the displayed choices.")
        return choices[value]

    return ask_value(prompt, parse)


class SystemNetwork:
    def __init__(self, require_ping: bool = True) -> None:
        self.system = platform.system()
        if self.system == "Windows":
            self.network_tool = self.require("powershell.exe")
            ping_command = "ping.exe"
        elif self.system == "Linux":
            self.network_tool = self.require("ip")
            ping_command = "ping"
        else:
            raise InventoryError(f"{APP_NAME} runs on Windows and Linux.")
        self.ping_tool = self.require(ping_command) if require_ping else ""

    @staticmethod
    def require(name: str) -> str:
        path = shutil.which(name)
        if path is None:
            hint = " On Linux, check the iproute2 and iputils-ping packages." if platform.system() == "Linux" else ""
            raise InventoryError(f"Required command {name} was not found.{hint}")
        return path

    def query(self, arguments: list[str], timeout: int = 20):
        try:
            result = subprocess.run([self.network_tool, *arguments], capture_output=True,
                                    timeout=timeout, check=False)
            if result.returncode:
                encoding = "utf-8" if self.system == "Windows" else locale.getpreferredencoding(False)
                message = clean(result.stderr.decode(encoding, errors="replace"))
                raise InventoryError(message or "Could not read the interface configuration or ARP table.")
            return json.loads(result.stdout.decode("utf-8-sig"))
        except (OSError, UnicodeError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            raise InventoryError(f"Could not read network information. {error}") from error

    def powershell(self, script: str):
        setup = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
        return self.query(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", setup + script],
                          timeout=35)

    def configuration(self) -> tuple[list[Adapter], list[Route]]:
        if self.system == "Linux":
            # IPv4-filtered address output can omit the link type and MAC address.
            links = {item["ifname"]: item for item in self.query(["-j", "link", "show", "up"])
                     if item.get("link_type") == "ether" and "BROADCAST" in item.get("flags", [])
                     and "NOARP" not in item.get("flags", [])}
            interfaces = self.query(["-j", "-4", "address", "show", "up"])
            adapters = [
                Adapter(item["ifname"], item["ifname"], IPv4(addr["local"]),
                        Network(f'{addr["local"]}/{addr["prefixlen"]}', strict=False),
                        mac_address(links[item["ifname"]].get("address", "")))
                for item in interfaces if item["ifname"] in links
                for addr in item.get("addr_info", []) if addr.get("family") == "inet"
            ]
            raw_routes = self.query(["-j", "-4", "route", "show", "table", "all"])
            routes = [
                Route(Network(item.get("dst", "default").replace("default", "0.0.0.0/0")),
                      item.get("dev", ""), IPv4(item["gateway"]) if item.get("gateway") else None,
                      (item.get("scope") == "link" or item.get("type") == "local")
                      and not item.get("gateway")
                      and not item.get("via") and not item.get("multipath")
                      and item.get("type", "unicast") in {"unicast", "broadcast", "local"})
                for item in raw_routes
            ]
        else:
            data = self.powershell(r"""
$interfaces = @(
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne 'Up' -or
            $nic.NetworkInterfaceType -in 'Loopback', 'Tunnel', 'Ppp' -or
            -not $nic.Supports([System.Net.NetworkInformation.NetworkInterfaceComponent]::IPv4)) {
            continue
        }
        $mac = $nic.GetPhysicalAddress().ToString()
        if ($mac.Length -ne 12) { continue }
        $properties = $nic.GetIPProperties()
        $ipv4 = $properties.GetIPv4Properties()
        if ($null -eq $ipv4) { continue }
        foreach ($ip in $properties.UnicastAddresses) {
            if ($ip.Address.AddressFamily -eq 'InterNetwork' -and
                $ip.DuplicateAddressDetectionState -in 'Preferred', 'Deprecated') {
                [pscustomobject]@{ Index=$ipv4.Index; Name=$nic.Name; Mac=$mac;
                    Address=$ip.Address.ToString(); Mask=$ip.IPv4Mask.ToString() }
            }
        }
    }
)
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
    Select-Object InterfaceIndex, DestinationPrefix, NextHop)
ConvertTo-Json -InputObject @{ Interfaces=$interfaces; Routes=$routes } -Depth 5 -Compress
""")
            adapters = [
                Adapter(str(item["Index"]), item["Name"], IPv4(item["Address"]),
                        Network(f'{item["Address"]}/{item["Mask"]}', strict=False),
                        mac_address(item["Mac"]))
                for item in data["Interfaces"] if item.get("Mac") and mac_address(item["Mac"])
            ]
            routes = [
                Route(Network(item["DestinationPrefix"]), str(item["InterfaceIndex"]),
                      IPv4(item["NextHop"]) if item["NextHop"] != "0.0.0.0" else None,
                      item["NextHop"] == "0.0.0.0")
                for item in data["Routes"]
            ]
        return adapters, routes

    def neighbors(self, adapter: Adapter, network: Network) -> dict[IPv4, Neighbor]:
        if self.system == "Linux":
            items = self.query(["-j", "-4", "neigh", "show", "dev", adapter.key])
        else:
            index = int(adapter.key)
            items = self.powershell(f"""
$neighbors = @(Get-NetNeighbor -AddressFamily IPv4 | Where-Object {{ $_.InterfaceIndex -eq {index} }} |
    ForEach-Object {{
        [pscustomobject]@{{ dst=$_.IPAddress; lladdr=$_.LinkLayerAddress; state=$_.State.ToString() }}
    }})
ConvertTo-Json -InputObject $neighbors -Compress
""")
        found = {}
        for item in items:
            if not item.get("lladdr"):
                continue
            address = IPv4(item["dst"])
            mac = mac_address(item["lladdr"])
            raw_state = item.get("state", [])
            states = [raw_state] if isinstance(raw_state, str) else raw_state
            state = frozenset(word.upper() for word in states)
            if address in network and mac and not state & INVALID_NEIGHBOR:
                found[address] = Neighbor(mac, state)
        return found

    def ping(self, adapter: Adapter, address: IPv4) -> Ping:
        args = ([self.ping_tool, "-4", "-n", "1", "-w", "1100", str(address)]
                if self.system == "Windows" else
                [self.ping_tool, "-4", "-n", "-c", "1", "-W", "1", "-I", adapter.key, str(address)])
        try:
            result = subprocess.run(args, capture_output=True, timeout=3, check=False)
        except subprocess.TimeoutExpired:
            return Ping(False, error="The ping command timed out.")
        except OSError as error:
            return Ping(False, error=clean(str(error)))

        if self.system == "Windows":
            # A Windows ping can exit zero after a destination-unreachable message.
            replied = result.returncode == 0 and PING_TTL.search(result.stdout) is not None
        else:
            if result.returncode not in {0, 1}:
                message = clean(result.stderr.decode(locale.getpreferredencoding(False), "replace"))
                return Ping(False, error=message or f"ping exit status {result.returncode}")
            replied = result.returncode == 0

        timing = PING_RTT.search(result.stdout) if replied else None
        rtt = (timing[1].decode().replace("=", "") + timing[2].decode() + " ms") if timing else ""
        return Ping(replied, rtt)


def adapter_summary(adapter: Adapter) -> str:
    name = clean(adapter.name)
    if adapter.key != adapter.name:
        name += f" [{adapter.key}]"
    return f"{name}  {adapter.address}/{adapter.network.prefixlen}  (subnet {adapter.network})"


def select_adapter(network: Network, adapters: list[Adapter], routes: list[Route],
                   requested: str | None) -> Adapter:
    candidates: dict[str, tuple[Adapter, Route]] = {}
    for adapter in adapters:
        if not network.subnet_of(adapter.network):
            continue
        if requested and requested.casefold() not in {adapter.key.casefold(), adapter.name.casefold()}:
            continue
        direct = [route for route in routes if route.adapter == adapter.key and route.on_link
                  and network.subnet_of(route.network)]
        if direct:
            candidates[adapter.key] = (adapter, max(direct, key=lambda route: route.network.prefixlen))
    if not candidates:
        heading = f"No detected ARP-capable interface has a direct route for {network}."
        if requested:
            heading += f" Requested interface {clean(requested)}."
        detected = "\n".join(f"  {adapter_summary(item)}" for item in adapters) or "  None"
        hint = "Check your Ethernet or Wi-Fi connection and use a subnet shown by --list-interfaces."
        if "microsoft" in platform.release().lower() or os.environ.get("WSL_INTEROP"):
            hint = "If this subnet is on the Windows host, run the script with Windows Python from PowerShell."
        raise InventoryError(f"{heading}\nDetected IPv4 interfaces\n{detected}\n{hint}")
    if len(candidates) > 1:
        names = ", ".join(clean(candidate.name) for candidate, _ in candidates.values())
        raise InventoryError(f"Multiple interfaces match this range ({names}). Select one with --interface.")
    adapter, direct = next(iter(candidates.values()))
    conflicting = [
        route for route in routes
        if route.network.prefixlen >= direct.network.prefixlen and route.network.overlaps(network)
        and (route.adapter != adapter.key or not route.on_link)
    ]
    if conflicting:
        details = ", ".join(str(prefix) for prefix in sorted({r.network for r in conflicting})[:5])
        raise InventoryError(f"Part of this subnet uses a different route ({details}). Enter a smaller local subnet.")
    return adapter


def scan(backend: SystemNetwork, adapter: Adapter, network: Network, local: dict[IPv4, str],
         excluded: set[IPv4], workers: int, total: int) -> tuple[list[Host], int, Counter, list[str]]:
    notes = []
    baseline_available = True
    try:
        before = backend.neighbors(adapter, network)
    except InventoryError as error:
        before = {}
        baseline_available = False
        notes.append(f"Could not read the ARP cache before scanning. {error}")
    observed = {}
    newest = {}
    replies = {}
    probe_errors = set()
    errors = Counter()
    processed = 0
    addresses = (address for address in network.hosts() if address not in excluded)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while batch := list(islice(addresses, max(64, workers * 2))):
            for address, ping in zip(batch, pool.map(lambda ip: backend.ping(adapter, ip), batch)):
                if ping.replied:
                    replies[address] = ping
                if ping.error:
                    probe_errors.add(address)
                    errors[ping.error] += 1
            processed += len(batch)
            try:
                current = backend.neighbors(adapter, network)
            except InventoryError as error:
                message = f"Could not read one of the ARP snapshots. {error}"
                if message not in notes:
                    notes.append(message)
            else:
                newest.update(current)
                for address, entry in current.items():
                    earlier = before.get(address)
                    if not baseline_available or entry.state & STATIC_NEIGHBOR:
                        continue
                    if earlier is None or entry.mac != earlier.mac or (
                        "REACHABLE" in entry.state and "REACHABLE" not in earlier.state
                    ):
                        observed[address] = entry
            print(f"\rPinged {processed:,} of {total:,} | Replies {len(replies):,}", end="", flush=True)
    print()

    hosts = []
    for address in sorted(set(before) | set(newest) | set(replies) | set(local)):
        if address not in network or address in excluded:
            continue
        ping = replies.get(address, Ping(False, error="Probe error" if address in probe_errors else ""))
        neighbor = newest.get(address, before.get(address))
        if address in local:
            neighbor = Neighbor(local[address], frozenset()) if local[address] else None
            evidence = "Local interface"
        elif neighbor and neighbor.state & STATIC_NEIGHBOR:
            evidence = "Static ARP entry"
        elif neighbor and address in observed and observed[address].mac == neighbor.mac:
            evidence = "MAC observed during scan"
        elif neighbor and address not in newest:
            evidence = "MAC in pre-scan ARP cache"
        elif neighbor:
            evidence = "MAC in ARP cache"
        else:
            evidence = "Ping reply only"
        if address in local or neighbor is not None or ping.replied:
            hosts.append(Host(address, ping, neighbor, evidence))
    return hosts, len(probe_errors), errors, notes


def reverse_name(address: IPv4) -> str:
    script = "import socket, sys; print(socket.gethostbyaddr(sys.argv[1])[0])"
    try:
        result = subprocess.run([sys.executable, "-X", "utf8", "-c", script, str(address)],
                                capture_output=True, timeout=2.5, check=False)
        if result.returncode == 0:
            return clean(result.stdout.decode("utf-8", "replace")).rstrip(".")
    except (OSError, subprocess.TimeoutExpired):
        pass
    return ""


def classify(host: Host, gateways: set[IPv4], is_local: bool, repeated: bool) -> None:
    if is_local:
        host.category, host.confidence = "Scanning host", "High"
        host.reason = "This IP is configured on the local interface."
        return
    if host.ip in gateways:
        host.category, host.confidence = "Default gateway", "High"
        host.reason = "The interface uses this IP in a default route."
        return
    if repeated:
        host.reason = "This MAC appears under several IPs. Each IP needs independent evidence for device classification."
        return
    name = host.hostname.split(".")[0].lower()
    patterns = (
        (r"iphone|ipad|android|pixel|galaxy", "Phone or tablet"),
        (r"nintendo|playstation|xbox", "Game console"),
        (r"laptop|notebook|macbook|thinkpad|elitebook|latitude", "Laptop"),
        (r"desktop|workstation|imac", "Desktop or workstation"),
        (r"printer|laserjet|officejet|deskjet", "Printer"),
        (r"camera|ipcam|doorbell", "Camera or smart doorbell"),
        (r"modem|^ont(?:$|[-_\d])|docsis", "Modem or optical network terminal"),
        (r"switch|^sw[-_\d]", "Network switch"),
        (r"access[-_]?point|^ap[-_\d]", "Wireless access point"),
        (r"router|firewall|gateway", "Router or firewall"),
        (r"chromecast|appletv|smart[-_]?tv", "TV or media player"),
        (r"(^|[-_])nas($|[-_\d])|diskstation|truenas", "Network-attached storage"),
        (r"server|^srv[-_\d]", "Server"),
    )
    for pattern, category in patterns:
        if re.search(pattern, name):
            host.category, host.confidence = category, "Medium"
            host.reason = f"Inferred from the hostname {host.hostname}, which can be changed."
            return
    vendor_categories = (
        (r"axis communications|hikvision|dahua", "Surveillance or physical security device"),
        (r"brother industries|seiko epson", "Printing or imaging device"),
        (r"mikrotik|juniper networks|netgear", "Network equipment"),
        (r"polycom|yealink", "Phone or conferencing equipment"),
        (r"vmware|parallels", "Virtual network interface"),
    )
    for pattern, category in vendor_categories:
        if re.search(pattern, host.vendor, re.IGNORECASE):
            host.category, host.confidence = category, "Low"
            host.reason = "The MAC registrant's product range is the only clue for device type."
            return
    if host.vendor:
        host.reason = "The MAC registrant alone does not establish a device type."


def cache_directory() -> Path:
    if platform.system() == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "lan-inventory"


def atomic_write(destination: Path, content: bytes) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(content)
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def http_read(url: str, limit: int) -> bytes:
    request = Request(url, headers={"User-Agent": f"{APP_NAME}/1.0"})
    with urlopen(request, timeout=7) as response:
        payload = response.read(limit + 1)
    if len(payload) > limit:
        raise ValueError("The response exceeded the size limit.")
    return payload


def parse_registry(dataset: Dataset, payload: bytes) -> dict[tuple[int, int], str]:
    text = payload.decode("utf-8-sig")
    entries = {}
    if dataset.width:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if not {"Assignment", "Organization Name"}.issubset(reader.fieldnames or []):
            raise ValueError("The IEEE registry is missing required columns.")
        for row in reader:
            prefix = (row["Assignment"] or "").strip().upper()
            name = clean(row["Organization Name"] or "")
            if re.fullmatch(r"[0-9A-F]+", prefix) and len(prefix) * 4 == dataset.width and name:
                entries[dataset.width, int(prefix, 16)] = name
    else:
        for line in text.splitlines():
            if not line or line.lstrip().startswith("#"):
                continue
            fields = line.split(None, 2)
            if len(fields) < 2:
                continue
            prefix, _, mask = fields[0].partition("/")
            prefix = re.sub(r"[:-]", "", prefix).upper()
            if not re.fullmatch(r"[0-9A-F]{6,12}", prefix) or (mask and not mask.isdigit()):
                continue
            width = int(mask) if mask else len(prefix) * 4
            if width in {24, 28, 36} and len(prefix) * 4 >= width:
                name = clean(fields[-1])
                entries[width, int(prefix, 16) >> (len(prefix) * 4 - width)] = name
    if len(entries) < 100:
        raise ValueError("The registry contains too few valid records.")
    return entries


def load_dataset(dataset: Dataset, cache: Path, offline: bool):
    path = cache / dataset.filename
    cached = {}
    age = None
    try:
        modified = path.stat().st_mtime
        cached = parse_registry(dataset, path.read_bytes())
        age = max(0, int((time.time() - modified) / 86400))
    except (OSError, ValueError, csv.Error):
        pass
    if cached and (offline or age < 7):
        return cached, f"{dataset.source} loaded from cache ({age} days old)."
    if offline:
        return cached, f"{dataset.source} was unavailable in offline mode."
    try:
        payload = http_read(dataset.url, 16 * 1024 * 1024)
        entries = parse_registry(dataset, payload)
    except (OSError, ValueError, csv.Error, HTTPException):
        status = f"used the cached copy from {age} days ago" if cached else "no cached copy was available"
        return cached, f"{dataset.source} could not be refreshed and {status}."
    try:
        cache.mkdir(parents=True, exist_ok=True)
        atomic_write(path, payload)
    except OSError:
        return entries, f"{dataset.source} was downloaded but could not be cached."
    return entries, f"{dataset.source} was downloaded."


def choose_vendor(mac: str, registries: list[dict[tuple[int, int], str]]) -> tuple[str, str]:
    address = int(mac.replace(":", ""), 16)
    if (address >> 40) & 2:
        return "", "Locally administered MAC (possibly private or randomized)"
    for width in (36, 28, 24):
        key = (width, address >> (48 - width))
        matches = [(dataset.source, entries[key]) for dataset, entries in zip(DATASETS, registries)
                   if key in entries]
        if matches:
            source, vendor = matches[0]
            evidence = [f"{source} /{width}"]
            normalized = re.sub(r"[\W_]", "", vendor.casefold())
            for other_source, other_vendor in matches[1:]:
                label = f"{other_source} /{width}"
                if normalized != re.sub(r"[\W_]", "", other_vendor.casefold()):
                    label += f" ({other_vendor})"
                evidence.append(label)
            return vendor, " • ".join(evidence)
    return "", ""


def prefix_fallback(hosts: list[Host]) -> str:
    unresolved: dict[str, list[Host]] = {}
    for host in hosts:
        if host.neighbor and not host.vendor and not host.sources:
            prefix = host.neighbor.mac.replace(":", "")[:6]
            unresolved.setdefault(prefix, []).append(host)

    successes = 0
    attempted = 0
    for prefix, targets in unresolved.items():
        attempted += 1
        try:
            data = json.loads(http_read(f"https://api.maclookup.app/v2/macs/{prefix}", 64 * 1024))
        except (OSError, ValueError, HTTPException):
            return f"MACLookup stopped after a service error. Matched {successes} prefixes."
        if (isinstance(data, dict) and data.get("success") is True and data.get("found") is True
                and str(data.get("macPrefix", "")).upper() == prefix
                and data.get("isPrivate") is not True and isinstance(data.get("company"), str)):
            vendor = clean(data["company"])
            if vendor:
                successes += 1
                for host in targets:
                    host.vendor, host.sources = vendor, "MACLookup /24"
        time.sleep(0.08)
    return f"MACLookup matched {successes} of {attempted} queried prefixes."


def enrich(hosts: list[Host], gateways: set[IPv4], local: dict[IPv4, str],
           offline: bool, names: bool, online_prefix: bool) -> list[str]:
    with ThreadPoolExecutor(max_workers=len(DATASETS)) as pool:
        results = list(pool.map(lambda dataset: load_dataset(dataset, cache_directory(), offline), DATASETS))
    registries = [entries for entries, _ in results]
    notes = [status for _, status in results]
    vendors = {}
    for host in hosts:
        if host.neighbor:
            mac = host.neighbor.mac
            if mac not in vendors:
                vendors[mac] = choose_vendor(mac, registries)
            host.vendor, host.sources = vendors[mac]
    if online_prefix:
        notes.append(prefix_fallback(hosts))
    if names:
        with ThreadPoolExecutor(max_workers=12) as pool:
            for start in range(0, len(hosts), 48):
                batch = hosts[start:start + 48]
                for host, name in zip(batch, pool.map(reverse_name, (host.ip for host in batch))):
                    host.hostname = name
    counts = Counter(host.neighbor.mac for host in hosts if host.neighbor)
    for host in hosts:
        repeated = bool(host.neighbor and counts[host.neighbor.mac] > 1)
        classify(host, gateways, host.ip in local, repeated)
    return notes


REPORT_CSS = """
:root { color-scheme: light; font-family: Tahoma, 'Segoe UI', sans-serif;
  --ink:#112237; --muted:#4b6175; --line:#d7e2eb; --surface:#fff; --accent:#075b56; }
* { box-sizing:border-box; }
body { margin:0; background:#edf3f7; color:var(--ink); line-height:1.75; }
main { width:min(1500px,100%); margin:auto; padding:clamp(16px,4vw,48px); }
header { background:#122839; color:#f1f8fb; padding:clamp(20px,4vw,46px); border-radius:17px; }
h1,h2,p { margin:0; }
h1 { font-size:clamp(1.45rem,3.8vw,2.3rem); margin-block-end:6px; }
header p { color:#bfdae6; }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(125px,1fr));
  gap:10px; margin:16px 0; }
.stat, .panel, details { background:var(--surface); border:1px solid var(--line); border-radius:12px; }
.stat { padding:12px 16px; }
.stat dt { color:var(--muted); font-size:.88rem; }
.stat dd { margin:0; font-size:1.4rem; font-weight:bold; }
.panel { padding:14px; }
.controls { display:flex; flex-wrap:wrap; gap:10px 18px; align-items:end; margin:10px 0 14px; }
.controls label { display:grid; gap:3px; }
input,select { padding:8px 10px; border:1px solid #9db1c3; border-radius:7px;
  background:#fff; color:var(--ink); font:inherit; max-width:100%; min-width:0; }
input:focus-visible,select:focus-visible,summary:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
#count { color:var(--muted); margin-inline-start:auto; }
.table-wrap { overflow:auto; border:1px solid var(--line); border-radius:9px; }
table { width:100%; border-collapse:collapse; text-align:start; font-size:.87rem; }
th,td { text-align:start; padding:9px 10px; border-block-end:1px solid var(--line); vertical-align:top; }
th { white-space:nowrap; background:#dcece9; color:#113d3d; }
tbody tr:nth-child(even) { background:#f4f8fa; }
tbody tr:hover { background:#eef7f3; }
td:nth-child(-n+3) { white-space:nowrap; }
td:first-child,td:nth-child(3) { direction:ltr; font-family:Consolas,monospace; }
td:last-child { min-width:180px; }
details { margin-block:12px; padding:10px 15px; }
details p,li { color:var(--muted); }
summary { cursor:pointer; font-weight:bold; }
#empty { padding:10px; color:var(--muted); }
@media print { body { background:#fff; } main { padding:0; } .controls { display:none; }
  header { color:#112237; background:#fff; padding:0; } header p { color:#112237; }
  .table-wrap { overflow:visible; } table { font-size:8pt; } }
"""

REPORT_JS = r"""
const search = document.getElementById('search');
const category = document.getElementById('category');
const rows = Array.from(document.querySelectorAll('tbody tr'));
function filterRows() {
  const tokens = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  let count = 0;
  for (const row of rows) {
    const matchesText = tokens.every(token => row.textContent.toLowerCase().includes(token));
    const matchesType = !category.value || row.cells[7].textContent === category.value;
    row.hidden = !(matchesText && matchesType);
    if (!row.hidden) count++;
  }
  document.getElementById('count').textContent = count + ' of ' + rows.length + ' rows';
  document.getElementById('empty').hidden = count !== 0;
}
search.addEventListener('input', filterRows);
category.addEventListener('change', filterRows);
filterRows();
"""


def text_report(title: str, stats: list[tuple[str, int]], hosts: list[Host], notes: list[str]) -> str:
    lines = [REPORT_TITLE, title, "",
             " | ".join(f"{label} {count:,}" for label, count in stats), "", EXPLANATION, ""]
    for host in hosts:
        fields = host.columns()
        lines.extend([f"{fields[0]}  |  MAC {fields[2]}  |  Ping {fields[1]}",
                      *(f"  {label}: {value}" for label, value in zip(DISPLAY[3:], fields[3:])), ""])
    if not hosts:
        lines.extend(["No devices were observed.", ""])
    return "\n".join([*lines, "Data sources and scan notes", *(f"- {note}" for note in notes), ""])


def html_report(title: str, stats: list[tuple[str, int]], hosts: list[Host], notes: list[str]) -> str:
    escape = html.escape
    metrics = "".join(f"<div class='stat'><dt>{escape(label)}</dt><dd>{count:,}</dd></div>"
                      for label, count in stats)
    fields = "".join(f"<th scope='col'>{escape(label)}</th>" for label in DISPLAY)
    categories = "".join(f"<option>{escape(category)}</option>"
                         for category in sorted({host.category for host in hosts}))
    table_rows = "".join("<tr>" + "".join(f"<td><bdi>{escape(value)}</bdi></td>"
                       for value in host.columns()) + "</tr>" for host in hosts)
    notes_list = "".join(f"<li>{escape(note)}</li>" for note in notes)
    hidden = " hidden" if hosts else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Local IPv4 ping, ARP discovery, and MAC vendor inventory.">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'">
<title>{escape(REPORT_TITLE)}</title>
<style>{REPORT_CSS}</style>
</head>
<body><main>
<header><h1>{escape(REPORT_TITLE)}</h1><p><bdi>{escape(title)}</bdi></p></header>
<dl class="stats" aria-label="Scan summary">{metrics}</dl>
<section class="panel" aria-labelledby="devices">
<h2 id="devices">Observed addresses</h2>
<div class="controls">
<label>Search <input id="search" type="search" placeholder="IP, MAC, vendor, or hostname"></label>
<label>Device type or role <select id="category"><option value="">All</option>{categories}</select></label>
<span id="count" aria-live="polite"></span>
</div>
<div class="table-wrap" tabindex="0" role="region" aria-label="Network devices and discovery evidence">
<table><thead><tr>{fields}</tr></thead><tbody>{table_rows}</tbody></table>
</div>
<p id="empty"{hidden}>No rows to display.</p>
</section>
<details open><summary>How to read the evidence</summary><p>{escape(EXPLANATION)}</p></details>
<details open><summary>Data sources and scan notes</summary><ul>{notes_list}</ul></details>
</main><script>{REPORT_JS}</script></body></html>
"""


def banner(use_color: bool) -> str:
    rule = "=" * (len(APP_TAGLINE) + 6)
    if not use_color:
        return f"\n{rule}\n  {APP_NAME}\n  {APP_TAGLINE}\n{rule}\n"
    reset = "\x1b[0m"
    return (f"\n\x1b[36m{rule}{reset}\n"
            f"  \x1b[1;96m{APP_NAME}{reset}\n"
            f"  \x1b[32m{APP_TAGLINE}{reset}\n"
            f"\x1b[36m{rule}{reset}\n")


def print_banner() -> None:
    use_color = sys.stdout.isatty() and not os.getenv("NO_COLOR") and os.getenv("TERM") != "dumb"
    if not use_color or os.name != "nt":
        print(banner(use_color), flush=True)
        return

    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    screen = wintypes.HANDLE(msvcrt.get_osfhandle(sys.stdout.fileno()))
    original = wintypes.DWORD()
    enable_processed_output = 0x0001
    enable_virtual_terminal_processing = 0x0004
    use_color = bool(kernel.GetConsoleMode(screen, ctypes.byref(original)) and
                     kernel.SetConsoleMode(screen, wintypes.DWORD(
                         original.value | enable_processed_output | enable_virtual_terminal_processing)))
    try:
        print(banner(use_color), flush=True)
    finally:
        if use_color:
            kernel.SetConsoleMode(screen, original)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} - {APP_TAGLINE}")
    parser.add_argument("--offline", action="store_true", help="Use cached vendor registries and skip online vendor lookups.")
    parser.add_argument("--interface", metavar="NAME", help="Interface name, or interface index on Windows.")
    parser.add_argument("--list-interfaces", action="store_true",
                        help="Show detected local IPv4 interfaces and subnets.")
    parser.add_argument("--output-dir", type=Path, default=Path.cwd(), help="Folder for generated reports.")
    parser.add_argument("--workers", type=int, default=24, choices=range(1, 65), metavar="1–64",
                        help="Number of concurrent ping probes (default 24).")
    args = parser.parse_args()
    yes_no = {"1": "yes", "2": "no"}
    try:
        print_banner()
        if args.list_interfaces:
            backend = SystemNetwork(require_ping=False)
            adapters, routes = backend.configuration()
            print("Detected IPv4 interfaces")
            for adapter in adapters:
                direct = any(route.adapter == adapter.key and route.on_link
                             and adapter.network.subnet_of(route.network) for route in routes)
                print(f"  {adapter_summary(adapter)}" + ("" if direct else "  (no direct route for this prefix)"))
            if not adapters:
                print("  No IPv4 Ethernet or Wi-Fi interfaces found.")
            return 0
        address = ask_value("Target IPv4 address (e.g. 192.168.1.34) > ", IPv4)
        network = ask_value("Subnet prefix or mask (e.g. /24 or 255.255.255.0) > ",
                            lambda value: parse_network(address, value))
        output = choose("Report format | 1 TXT | 2 HTML | 3 Both [3] > ",
                        {"1": "txt", "2": "html", "3": "both"}, "3")
        backend = SystemNetwork()
        adapters, routes = backend.configuration()
        adapter = select_adapter(network, adapters, routes, args.interface)
        excluded = {
            edge for subnet in [network, adapter.network] if subnet.prefixlen <= 30
            for edge in (subnet.network_address, subnet.broadcast_address) if edge in network
        }
        total = network.num_addresses - len(excluded)
        if total == 0:
            raise InventoryError("This range contains only network or broadcast addresses.")
        local = {item.address: item.mac for item in adapters
                 if item.key == adapter.key and item.address in network}
        gateways = {route.gateway for route in routes
                    if route.adapter == adapter.key and route.network.prefixlen == 0
                    and route.gateway is not None and route.gateway in network}
        names = choose("Look up hostnames using the system resolver? 1 Yes | 2 No [1] > ",
                       yes_no, "1") == "yes"
        online_prefix = not args.offline and choose(
            "Allow MACLookup to query six-digit prefixes for unknown MACs? 1 Yes | 2 No [2] > ",
            yes_no, "2") == "yes"
        args.output_dir.mkdir(parents=True, exist_ok=True)
        started = datetime.now().astimezone()
        print(f"Network {network} | Interface {clean(adapter.name)} | {total:,} usable addresses")
        hosts, failures, errors, notes = scan(backend, adapter, network, local, excluded, args.workers, total)
        if hosts:
            print("Looking up MAC registrants and classifying devices...", flush=True)
            notes.extend(enrich(hosts, gateways, local, args.offline, names, online_prefix))
        else:
            notes.append("No observations were available for vendor lookup.")
        if failures:
            notes.extend(f"Ping failed to run for {count:,} addresses. {error}"
                         for error, count in errors.most_common(5))
        replies = sum(host.ping.replied for host in hosts)
        stats = [
            ("Addresses checked", total), ("Ping replies", replies),
            ("No reply", total - replies - failures), ("MACs recorded", sum(bool(h.neighbor) for h in hosts)),
            ("Probe error", failures), ("Report rows", len(hosts)),
        ]
        title = f"{network} | {clean(adapter.name)} | {started.isoformat(timespec='seconds')}"
        basename = f"gridhawk_{network.network_address}_{network.prefixlen}_{started:%Y%m%d_%H%M%S_%f}"
        for extension, render in (("txt", text_report), ("html", html_report)):
            if output in {extension, "both"}:
                path = args.output_dir / f"{basename}.{extension}"
                atomic_write(path, render(title, stats, hosts, notes).encode("utf-8"))
                print(f"Report saved to {path.resolve()}")
        return 2 if failures == total else 0
    except (EOFError, KeyboardInterrupt):
        print("\nRun canceled.", file=sys.stderr)
        return 130
    except (InventoryError, OSError) as error:
        print(f"Error. {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
        sys.stderr.reconfigure(errors="replace")
    sys.exit(main())
