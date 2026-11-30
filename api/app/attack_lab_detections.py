"""Stage-scoped detections for Attack Lab archetypes (Precision Query Engine specs, see app/precision.py).

Every walkthrough stage hunts its own behaviour: STAGE_DETECTIONS[archetype][stage] is a list of neutral specs that
render to Sigma plus Broad Sweep / Strict queries in 12 dialects. Conditions marked `anchor` stay in the Broad Sweep;
`negate` conditions are exclusions (Strict only). A stage whose behaviour lives outside SIEM endpoint / web schemas
(phones, identity-provider sign-ins) gets a STAGE_NOTES entry instead of an invented query.

Specs describe the archetype's behaviour, not one sample: they apply to every curated and generated entry built on it.
Curated entries can override a stage with `detections` in their stage overrides.
"""

from __future__ import annotations

SERVER_PROCS = ["\\w3wp.exe", "\\php-cgi.exe", "\\httpd.exe", "\\nginx.exe", "\\tomcat9.exe", "\\tomcat10.exe", "\\java.exe"]
SHELLS = ["\\cmd.exe", "\\powershell.exe", "\\pwsh.exe"]
USER_WRITABLE = ["\\AppData\\Local\\Temp\\", "\\AppData\\Roaming\\", "\\Users\\Public\\", "\\ProgramData\\"]
SCRIPT_EXT = [".aspx", ".ashx", ".asmx", ".jsp", ".jspx", ".php"]


def c(field, op, values, **kw):
    return {"field": field, "op": op, "values": list(values), **kw}


def det(title, techniques, category, conditions, logic, fp):
    return {"title": title, "techniques": list(techniques), "spec": {"category": category, "conditions": conditions}, "logic": logic, "fp_notes": fp}


WMIEXEC = det("Remote command execution over WMI / SMB (wmiexec / PsExec style)", ["T1047", "T1021.002"], "process_creation", [
    c("parent_image", "endswith", ["\\WmiPrvSE.exe", "\\PSEXESVC.exe"], anchor=True),
    c("image", "endswith", SHELLS, anchor=True),
    c("command_line", "contains", ["\\\\127.0.0.1\\ADMIN$", "cmd.exe /Q /c", "1> \\\\"]),
], "WMI or the PsExec service starts a shell whose output is redirected to an admin share: the Impacket wmiexec / smbexec pattern.",
    "Software deployment and inventory agents that run commands through WMI; check the account and the source host.")

RUN_KEY = det("Run-key persistence pointing at a user-writable folder", ["T1547.001"], "registry", [
    c("target_object", "contains", ["\\CurrentVersion\\Run\\", "\\CurrentVersion\\RunOnce\\"], anchor=True),
    c("details", "contains", USER_WRITABLE),
    c("details", "contains", ["\\AppData\\Local\\Microsoft\\Teams\\", "\\AppData\\Local\\Microsoft\\OneDrive\\"], negate=True),
], "A Run / RunOnce value launches something from AppData, Temp, Public or ProgramData.",
    "Per-user installers (Teams, OneDrive, Zoom) also register Run keys under AppData; Strict excludes the common Microsoft ones.")

STAGE_DETECTIONS: dict[str, dict[str, list[dict]]] = {
    "web_app_rce": {
        "initial_access": [
            det("Exploit tooling against the web tier", ["T1190", "T1595.002"], "web", [
                c("user_agent", "contains", ["nuclei", "zgrab", "masscan", "python-requests", "Go-http-client", "curl/"], anchor=True),
                c("http_method", "equals", ["POST", "PUT"]),
            ], "Scanner and exploit-kit user agents; Strict keeps the state-changing requests that deliver payloads.",
                "Your own vulnerability scanners and uptime monitors: exclude their source IPs."),
        ],
        "execution_evasion": [
            det("Web server process spawns a shell or LOLBin", ["T1505.003", "T1059"], "process_creation", [
                c("parent_image", "endswith", SERVER_PROCS, anchor=True),
                c("image", "endswith", SHELLS + ["\\certutil.exe", "\\bitsadmin.exe", "\\rundll32.exe", "\\mshta.exe"], anchor=True),
                c("command_line", "contains", ["whoami", "net user", "nltest", "-enc", "http://", "https://", "systeminfo"]),
            ], "The application server itself starting cmd / PowerShell / LOLBins is the clearest sign the exploit ran code.",
                "Application health checks or admin consoles that shell out by design; baseline per server."),
        ],
        "persistence_privesc": [
            det("Web server writes a server-side script (web shell)", ["T1505.003"], "file_event", [
                c("image", "endswith", SERVER_PROCS, anchor=True),
                c("target_filename", "endswith", SCRIPT_EXT, anchor=True),
                c("target_filename", "contains", ["\\Temporary ASP.NET Files\\"], negate=True),
            ], "The worker process (not a deployment tool) creates .aspx / .jsp / .php files: a dropped web shell.",
                "CMS plugin installs and in-app updaters write scripts too; check whether a change window explains it."),
        ],
        "c2_lateral": [
            det("Server process pulls a second stage", ["T1105"], "process_creation", [
                c("parent_image", "endswith", SERVER_PROCS + SHELLS, anchor=True),
                c("image", "endswith", ["\\curl.exe", "\\wget.exe", "\\certutil.exe", "\\bitsadmin.exe"], anchor=True),
                c("command_line", "contains", ["http://", "https://", "-urlcache", "/transfer"]),
            ], "Download utilities launched from the web tier fetch tooling or a C2 implant.",
                "Rare on production web servers; package managers run from an admin session, not from the worker process."),
            WMIEXEC,
        ],
        "impact_exfil": [
            det("Archive staging on the web server", ["T1560.001"], "process_creation", [
                c("parent_image", "endswith", SERVER_PROCS + SHELLS, anchor=True),
                c("image", "endswith", ["\\7z.exe", "\\7za.exe", "\\rar.exe", "\\tar.exe", "\\powershell.exe"], anchor=True),
                c("command_line", "contains", [" a -p", "-hp", "Compress-Archive", "-czf", ".zip", ".7z"]),
            ], "Data is packed into password-protected or compressed archives before it leaves through the web tier.",
                "Backup scripts; they normally run from a scheduler account, not under the web server."),
        ],
    },
    "edge_device": {
        "initial_access": [
            det("Path traversal against the appliance web interface", ["T1190"], "web", [
                c("url_path", "contains", ["/../", "..%2f", "%2e%2e%2f", "..;/", "%252e%252e"], anchor=True),
            ], "Most edge-appliance chains start with a traversal that reaches an unauthenticated admin handler.",
                "Vulnerability scanners; Broad and Strict are the same because the traversal marker is the whole signal."),
        ],
        "execution_evasion": [
            det("POSTs to CGI or admin handlers (command-injection surface)", ["T1190", "T1059.004"], "web", [
                c("url_path", "contains", ["/cgi-bin/", ".cgi", "/admin/", "/mgmt/", "/api/v1/"], anchor=True),
                c("http_method", "equals", ["POST"]),
            ], "After the traversal, the attacker posts commands to CGI or management endpoints.",
                "Administrators using the management UI: compare the source IP against your admin jump hosts."),
        ],
        "persistence_privesc": [
            det("Script requested from a static or upload path", ["T1505.003"], "web", [
                c("url_path", "endswith", [".php", ".jsp", ".cgi", ".aspx"], anchor=True),
                c("url_path", "contains", ["/tmp/", "/uploads/", "/images/", "/static/", "/assets/"], anchor=True),
            ], "A web shell planted where only images and static files should live.",
                "Some appliances serve generated scripts from cache folders; confirm against the vendor's file list."),
        ],
        "c2_lateral": [WMIEXEC],
        "impact_exfil": [
            det("Domain credential database theft", ["T1003.003"], "process_creation", [
                c("image", "endswith", ["\\ntdsutil.exe", "\\vssadmin.exe", "\\esentutl.exe"], anchor=True),
                c("command_line", "contains", ["ifm", "create shadow", "ntds.dit", "/vss"]),
            ], "Credentials captured on the appliance are used to reach a domain controller and copy NTDS.dit.",
                "Domain controller backups and AD health tooling; these run from known admin accounts on a schedule."),
        ],
    },
    "phishing_clickfix": {
        "initial_access": [
            det("Run dialog (RunMRU) entry launching a script host or URL", ["T1204.004"], "registry", [
                c("target_object", "contains", ["\\Explorer\\RunMRU\\"], anchor=True),
                c("details", "contains", ["mshta", "powershell", "cmd /c", "http", "curl"]),
            ], "ClickFix makes the user paste a command into Win+R; Explorer records it under RunMRU.",
                "Admins and power users typing commands into Run; Strict keeps the script hosts and URLs."),
            det("Explorer launches a script host with a URL or encoded command", ["T1204.004", "T1059.001"], "process_creation", [
                c("parent_image", "endswith", ["\\explorer.exe"], anchor=True),
                c("image", "endswith", ["\\mshta.exe", "\\powershell.exe", "\\cmd.exe"], anchor=True),
                c("command_line", "contains", ["http", "captcha", "robot", "verif", "-enc", "iex", "iwr "]),
            ], "The pasted command runs as a child of explorer.exe, usually mshta or PowerShell fetching a URL.",
                "Broad is noisy (users open cmd / PowerShell); use Strict for alerting."),
        ],
        "execution_evasion": [
            det("mshta spawns PowerShell or cmd", ["T1218.005", "T1059.001"], "process_creation", [
                c("parent_image", "endswith", ["\\mshta.exe"], anchor=True),
                c("image", "endswith", SHELLS, anchor=True),
                c("command_line", "contains", ["-w h", "-nop", "-enc", "bypass", "DownloadString", "iwr ", "FromBase64String"]),
            ], "The HTA stage hands off to a hidden, encoded PowerShell downloader.",
                "Very rare in modern estates; some legacy line-of-business HTAs call cmd."),
        ],
        "persistence_privesc": [RUN_KEY],
        "c2_lateral": [
            det("Payload launched from a user-writable folder by the script chain", ["T1204.002", "T1071.001"], "process_creation", [
                c("parent_image", "endswith", ["\\powershell.exe", "\\cmd.exe", "\\mshta.exe"], anchor=True),
                c("image", "contains", USER_WRITABLE, anchor=True),
                c("image", "contains", ["\\AppData\\Local\\Microsoft\\", "\\AppData\\Local\\Programs\\"], negate=True),
            ], "The stealer / RAT (Stealc, AsyncRAT) runs from Temp or AppData, started by the script chain, then beacons out.",
                "User-installed tools under AppData\\Local\\Programs; Strict excludes the common Microsoft and per-user install paths."),
        ],
        "impact_exfil": [
            det("Command line touches browser credential stores", ["T1555.003", "T1539"], "process_creation", [
                c("command_line", "contains", ["Login Data", "\\Network\\Cookies", "Local State", "logins.json", "key4.db"], anchor=True),
                c("parent_image", "endswith", ["\\chrome.exe", "\\msedge.exe", "\\firefox.exe"], negate=True),
            ], "Stealers copy browser password and cookie databases (or stage them through a shell) before exfiltration.",
                "Browser migration and backup tools; the browsers themselves are excluded."),
        ],
    },
    "supply_chain": {
        "initial_access": [
            det("Installer run from the Downloads folder", ["T1195.002", "T1204.002"], "process_creation", [
                c("image", "contains", ["\\Downloads\\"], anchor=True),
                c("image", "endswith", ["setup.exe", "installer.exe", "install.exe", "_x64.exe"], anchor=True),
                c("parent_image", "endswith", ["\\explorer.exe", "\\msedge.exe", "\\chrome.exe"]),
            ], "The trojanized installer arrives from a lookalike or compromised download page and is run by the user.",
                "Most software installs; use it to scope which hosts ran the specific installer, then pivot by hash."),
        ],
        "execution_evasion": [
            det("DLL dropped into a user-writable folder (sideloading setup)", ["T1574.002"], "file_event", [
                c("target_filename", "endswith", [".dll"], anchor=True),
                c("target_filename", "contains", USER_WRITABLE, anchor=True),
                c("image", "endswith", ["\\msiexec.exe", "setup.exe", "installer.exe", "\\expand.exe"]),
            ], "A signed executable is copied next to a malicious DLL with the name it loads.",
                "Self-updating apps unpack DLLs into AppData; Strict keeps installers as the writer."),
        ],
        "persistence_privesc": [
            det("Scheduled task created to run from a user-writable folder", ["T1053.005"], "process_creation", [
                c("image", "endswith", ["\\schtasks.exe"], anchor=True),
                c("command_line", "contains", ["/create"], anchor=True),
                c("command_line", "contains", USER_WRITABLE),
            ], "The sideloaded loader keeps itself alive with a scheduled task pointing back at its folder.",
                "Updaters (browsers, Adobe) create tasks too, usually under Program Files."),
            RUN_KEY,
        ],
        "c2_lateral": [
            det("rundll32 / regsvr32 executes a DLL from a user-writable folder", ["T1218.011", "T1218.010"], "process_creation", [
                c("image", "endswith", ["\\rundll32.exe", "\\regsvr32.exe"], anchor=True),
                c("command_line", "contains", USER_WRITABLE, anchor=True),
            ], "Loader DLLs are re-executed through signed proxies to beacon to C2.",
                "Some printer and VPN clients; review the DLL name and signer."),
        ],
        "impact_exfil": [
            det("Cloud-sync exfiltration tooling", ["T1567.002"], "process_creation", [
                c("image", "endswith", ["\\rclone.exe", "\\restic.exe", "\\megacmd.exe"], anchor=True),
                c("command_line", "contains", ["copy", "sync", "mega:", "--transfers", "s3:"]),
            ], "rclone and similar tools move bulk data to attacker-controlled cloud storage.",
                "IT teams using rclone for migrations; confirm the destination and account."),
        ],
    },
    "ransomware": {
        "initial_access": [
            det("Remote access tool started from a user-writable folder", ["T1219", "T1133"], "process_creation", [
                c("image", "endswith", ["\\AnyDesk.exe", "\\ScreenConnect.ClientService.exe", "\\TeamViewer.exe", "\\atera_agent.exe",
                                         "\\rustdesk.exe", "\\splashtop.exe"], anchor=True),
                c("image", "contains", USER_WRITABLE),
            ], "Operators land through valid VPN / RDP accounts or install a portable remote-access tool to keep hands-on access.",
                "Sanctioned RMM tools installed under Program Files; Strict keeps portable copies in Temp / AppData / ProgramData."),
        ],
        "execution_evasion": [
            det("Defender tampering through PowerShell", ["T1562.001"], "process_creation", [
                c("command_line", "contains", ["Set-MpPreference", "Add-MpPreference"], anchor=True),
                c("command_line", "contains", ["-DisableRealtimeMonitoring", "-ExclusionPath", "-ExclusionProcess", "-DisableIOAVProtection"]),
            ], "Before encryption the operator disables real-time protection or excludes their staging folder.",
                "Endpoint management scripts set exclusions; they come from a known management account."),
        ],
        "persistence_privesc": [
            det("LSASS memory dump", ["T1003.001"], "process_creation", [
                c("command_line", "contains", ["comsvcs.dll", "MiniDump", "lsass"], anchor=True),
                c("image", "endswith", ["\\rundll32.exe", "\\procdump.exe", "\\procdump64.exe", "\\taskmgr.exe"]),
            ], "Credential dumping from LSASS (comsvcs MiniDump, ProcDump) to escalate to domain admin.",
                "Support engineers capturing dumps for crash analysis; should be rare and ticketed."),
        ],
        "c2_lateral": [WMIEXEC],
        "impact_exfil": [
            det("Shadow copy and backup destruction", ["T1490"], "process_creation", [
                c("command_line", "contains", ["delete shadows", "shadowcopy delete", "delete catalog", "recoveryenabled no",
                                               "resize shadowstorage"], anchor=True),
                c("image", "endswith", ["\\vssadmin.exe", "\\wmic.exe", "\\wbadmin.exe", "\\bcdedit.exe", "\\powershell.exe"]),
            ], "Recovery is removed minutes before encryption starts; one of the last chances to contain.",
                "Backup software pruning old shadows; check the parent process and the account."),
        ],
    },
    "mobile_nfc": {},
    "identity_session": {
        "execution_evasion": [
            det("Browser started with remote debugging (cookie theft)", ["T1539", "T1185"], "process_creation", [
                c("image", "endswith", ["\\chrome.exe", "\\msedge.exe", "\\brave.exe"], anchor=True),
                c("command_line", "contains", ["--remote-debugging-port", "--remote-allow-origins"], anchor=True),
                c("parent_image", "endswith", ["\\explorer.exe"], negate=True),
            ], "Infostealers relaunch the browser with a debugging port to read decrypted session cookies.",
                "Web developers and test automation (Selenium, Playwright) on dev machines."),
        ],
    },
}

STAGE_NOTES: dict[str, dict[str, str]] = {
    "mobile_nfc": {s: ("This stage runs on the customer's or employee's phone. Hunt with Mobile Threat Defense / MDM app inventory "
                       "(sideloaded APKs, Accessibility or NFC permissions) and card-present fraud analytics; SIEM endpoint "
                       "queries do not apply.")
                   for s in ("initial_access", "execution_evasion", "persistence_privesc", "c2_lateral", "impact_exfil")},
    "identity_session": {s: ("This stage shows up in identity-provider sign-in logs (Entra ID SigninLogs, Okta System Log): token "
                             "reuse from a new ASN, impossible travel, new MFA device registration. ThreatLens' query engine has no "
                             "sign-in schema yet, so no generated query is offered for it.")
                         for s in ("initial_access", "persistence_privesc", "c2_lateral", "impact_exfil")},
}


def for_stage(archetype: str, stage: str) -> tuple[list[dict], str | None]:
    """(detection specs with stable ids, note) for one stage of an archetype."""
    n = ["initial_access", "execution_evasion", "persistence_privesc", "c2_lateral", "impact_exfil"].index(stage) + 1
    dets = [{"id": f"S{n}-D{i}", **d} for i, d in enumerate(STAGE_DETECTIONS.get(archetype, {}).get(stage, []), 1)]
    return dets, (STAGE_NOTES.get(archetype, {}).get(stage) if not dets else None)
