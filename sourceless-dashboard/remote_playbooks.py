import re

PLAYBOOKS = [
    # Printing & Scanners (CUPS)
    {
        "id": "printer_diag",
        "category": "printing",
        "label": "Printer & CUPS Diagnostics",
        "description": "Inspect CUPS service, configured printers, active print queues, and connected USB/network printers.",
        "run_as": "root",
        "severity": "info",
        "params": [],
    },
    {
        "id": "printer_restart",
        "category": "printing",
        "label": "Restart Printing Service",
        "description": "Restart CUPS print spooler and re-enable paused print queues.",
        "run_as": "root",
        "severity": "warn",
        "params": [],
    },
    {
        "id": "printer_clear_queue",
        "category": "printing",
        "label": "Clear Stuck Print Queue",
        "description": "Cancel all queued/stuck print jobs across all printers and reset CUPS queues.",
        "run_as": "root",
        "severity": "warn",
        "params": [],
    },
    {
        "id": "printer_add_ipp",
        "category": "printing",
        "label": "Add / Reconfigure Network Printer",
        "description": "Register a network/USB printer queue with driverless IPP Everywhere via lpadmin.",
        "run_as": "root",
        "severity": "warn",
        "params": [
            {
                "name": "printer_name",
                "label": "Queue Name",
                "placeholder": "e.g. Office_LaserJet",
                "pattern": r"^[a-zA-Z0-9_-]{1,48}$",
                "default": "",
            },
            {
                "name": "printer_uri",
                "label": "Device URI",
                "placeholder": "e.g. ipp://192.168.1.50/ipp/print or socket://192.168.1.50:9100",
                "pattern": r"^(ipp|ipps|socket|lpd|usb)://[a-zA-Z0-9._:/?=&%-]{3,240}$",
                "default": "",
            },
        ],
    },
    # Apps / Flatpak
    {
        "id": "flatpak_list",
        "category": "apps",
        "label": "List Installed Flatpak Apps",
        "description": "Show system and user Flatpak applications with versions, remotes, and sizes.",
        "run_as": "root",
        "severity": "info",
        "params": [],
    },
    {
        "id": "flatpak_search",
        "category": "apps",
        "label": "Search Flathub Catalog",
        "description": "Search verified Flathub packages by application name or keyword to find exact App IDs.",
        "run_as": "root",
        "severity": "info",
        "params": [
            {
                "name": "query",
                "label": "Search Term",
                "placeholder": "e.g. libreoffice, vlc, zoom",
                "pattern": r"^[a-zA-Z0-9._ -]{2,64}$",
                "default": "",
            }
        ],
    },
    {
        "id": "flatpak_install",
        "category": "apps",
        "label": "Install Flatpak App",
        "description": "Non-interactively install a Flatpak application system-wide from Flathub.",
        "run_as": "root",
        "severity": "warn",
        "params": [
            {
                "name": "app_id",
                "label": "Flatpak App ID",
                "placeholder": "e.g. org.libreoffice.LibreOffice or com.obsproject.Studio",
                "pattern": r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_-]+){2,}$",
                "default": "",
            }
        ],
    },
    {
        "id": "flatpak_uninstall",
        "category": "apps",
        "label": "Uninstall Flatpak App",
        "description": "Non-interactively remove a Flatpak application by its exact App ID.",
        "run_as": "root",
        "severity": "warn",
        "params": [
            {
                "name": "app_id",
                "label": "Flatpak App ID",
                "placeholder": "e.g. org.videolan.VLC",
                "pattern": r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_-]+){2,}$",
                "default": "",
            }
        ],
    },
    {
        "id": "flatpak_update_repair",
        "category": "apps",
        "label": "Repair & Update Flatpaks",
        "description": "Run flatpak repair on OSTree repo and update all system & user Flatpak apps/runtimes.",
        "run_as": "root",
        "severity": "warn",
        "params": [],
    },
    # Network & DNS
    {
        "id": "net_diag",
        "category": "network",
        "label": "Network & DNS Diagnostics",
        "description": "Inspect active interfaces, routes, DNS resolvers, and reachability to api/updates endpoints.",
        "run_as": "root",
        "severity": "info",
        "params": [],
    },
    {
        "id": "net_restart",
        "category": "network",
        "label": "Flush DNS & Restart Network",
        "description": "Flush systemd-resolved caches and bounce NetworkManager without rebooting.",
        "run_as": "root",
        "severity": "warn",
        "params": [],
    },
    # Desktop & Audio
    {
        "id": "audio_restart",
        "category": "desktop",
        "label": "Restart User Audio (PipeWire)",
        "description": "Restart PipeWire, PipeWire-Pulse, and WirePlumber in the logged-in desktop session.",
        "run_as": "user",
        "severity": "warn",
        "params": [],
    },
    {
        "id": "plasma_restart",
        "category": "desktop",
        "label": "Restart KDE Plasma Shell",
        "description": "Restart plasmashell in the active graphical session if the taskbar or desktop froze.",
        "run_as": "user",
        "severity": "warn",
        "params": [],
    },
    # System, Storage, Logs & Hardware
    {
        "id": "sys_health",
        "category": "system",
        "label": "System Resources & Btrfs Health",
        "description": "Inspect CPU, RAM, top processes, disk usage, Btrfs filesystem & snapshots, and failed units.",
        "run_as": "root",
        "severity": "info",
        "params": [],
    },
    {
        "id": "sys_logs",
        "category": "system",
        "label": "System & Security Logs",
        "description": "Fetch recent journalctl error/warning logs and SourceLess client/shield daemon logs.",
        "run_as": "root",
        "severity": "info",
        "params": [
            {
                "name": "lines",
                "label": "Line Count (20-500)",
                "placeholder": "120",
                "pattern": r"^[0-9]{2,3}$",
                "min_int": 20,
                "max_int": 500,
                "default": "120",
            }
        ],
    },
    {
        "id": "updater_diag",
        "category": "system",
        "label": "OS Updater Status & Logs",
        "description": "Show sourceless-os-updater state, current channel, pending verification, and update logs.",
        "run_as": "root",
        "severity": "info",
        "params": [],
    },
    {
        "id": "hw_usb_pci",
        "category": "system",
        "label": "USB & PCI Hardware Devices",
        "description": "List connected USB peripherals, PCI devices, and recent kernel USB/driver dmesg events.",
        "run_as": "root",
        "severity": "info",
        "params": [],
    },
]

PLAYBOOK_MAP = {p["id"]: p for p in PLAYBOOKS}


def validate_playbook_request(playbook_id, raw_params=None):
    """Validates a curated playbook ID and its parameters against strict schemas."""
    spec = PLAYBOOK_MAP.get(str(playbook_id or "").strip())
    if not spec:
        return None, None, f"Unknown playbook '{playbook_id}'."

    raw_params = raw_params if isinstance(raw_params, dict) else {}
    cleaned = {}
    for field in spec.get("params", []):
        name = field["name"]
        val = str(raw_params.get(name) if raw_params.get(name) is not None else field.get("default", "")).strip()
        if not val:
            return None, None, f"Parameter '{field.get('label', name)}' is required."
        pattern = field.get("pattern")
        if pattern and not re.match(pattern, val):
            return None, None, f"Invalid format for '{field.get('label', name)}'."
        if "min_int" in field or "max_int" in field:
            try:
                num = int(val)
            except ValueError:
                return None, None, f"Parameter '{field.get('label', name)}' must be a number."
            lo = int(field.get("min_int", num))
            hi = int(field.get("max_int", num))
            if num < lo or num > hi:
                return None, None, f"Parameter '{field.get('label', name)}' must be between {lo} and {hi}."
            val = str(num)
        cleaned[name] = val

    return spec, cleaned, None
