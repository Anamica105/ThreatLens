"""Threat Radar: the top active threats, mapped to each client's environment.

`ActiveThreat` rows hold the threat itself (CVEs, affected technology tags, required telemetry, hunt query templates).
Each workspace carries an `environment` inventory: the technology it runs (normalized tags + assets) and the log
sources it ingests (normalized category + the client's own index/table/sourcetype). `client_mapping()` compares the
two on every request, so editing a workspace's inventory changes the radar immediately:

  exposure   exposed        a threat technology tag is in the client's tech stack (with the matching asset)
             not_applicable inventory is complete and no tag matches
             unverified     inventory is incomplete (or missing) and no tag matches
  readiness  ready          every required telemetry category is ingested
             partial        a required category is missing but a listed fallback source is ingested
             blind_spot     a required category is missing with no fallback (lists the exact missing source)
  hunt       not_hunted / in_progress / clean / suspicious, from the newest research run that names one of the
             threat's CVEs and targets the workspace (Result rows).

Query templates use placeholders replaced with the client's own sources:
  {src:<category>}  SPL search prefix, e.g. index=acme_vmware sourcetype="vmware:vpxd"
  {tbl:<category>}  KQL table name, e.g. DeviceNetworkEvents
  {assets}          quoted, comma-separated list of the client's matching assets
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_
from sqlalchemy.orm import Session

from .models import ActiveThreat, Research, Result, Workspace
from .sectors import PLACEHOLDERS, dialect_for_platforms, rationale, relevance

# --------------------------------------------------------------------------------------------------------------------
# Normalized vocabularies
# --------------------------------------------------------------------------------------------------------------------

TECHNOLOGIES: dict[str, dict] = {
    "vmware-vcenter": {"label": "VMware vCenter Server", "keywords": ["vcenter", "vcsa"]},
    "drupal": {"label": "Drupal", "keywords": ["drupal"]},
    "mitel-micollab": {"label": "Mitel MiCollab", "keywords": ["micollab", "mitel"]},
    "ms-outlook": {"label": "Microsoft Outlook", "keywords": ["outlook", "microsoft 365 apps", "m365 apps", "office 365"]},
    "barracuda-esg": {"label": "Barracuda Email Security Gateway", "keywords": ["barracuda"]},
    "ms-windows": {"label": "Microsoft Windows endpoints", "keywords": ["windows"]},
    "php": {"label": "PHP runtime", "keywords": ["php"]},
    "vpn": {"label": "Remote-access VPN", "keywords": ["vpn"]},
    "android": {"label": "Android devices", "keywords": ["android"]},
    "mobile-banking": {"label": "Mobile banking app", "keywords": ["mobile banking"]},
    "sap-netweaver": {"label": "SAP NetWeaver", "keywords": ["netweaver", "sap portal"]},
}

LOG_CATEGORIES: dict[str, str] = {
    "vcenter": "vCenter Server logs (vpxd / VAMI / SSO)",
    "web_access": "Web server access logs",
    "waf": "Web application firewall",
    "mitel_appliance": "MiCollab appliance access logs",
    "firewall": "Perimeter firewall traffic",
    "edr_process": "EDR process creation",
    "edr_network": "EDR network connections",
    "email_trace": "Email message trace",
    "windows_security": "Windows Security event log",
    "linux_process": "Linux process auditing (auditd / EDR)",
    "proxy": "Web proxy / secure web gateway",
    "mobile_mdm": "Mobile device management / MTD",
}

EXPOSURE_ORDER = {"exposed": 0, "unverified": 1, "not_applicable": 2}

# --------------------------------------------------------------------------------------------------------------------
# Seed: client environments (demo workspaces)
# --------------------------------------------------------------------------------------------------------------------

ENVIRONMENTS: dict[str, dict] = {
    "acme": {
        "domains": ["acmebank.com", "acme.local"],
        "hostnames": ["vcsa-prd-01.acme.local", "vcsa-dr-01.acme.local", "micollab-01.acmebank.com", "ns-gw-01.acmebank.com", "ns-gw-02.acmebank.com"],
        "ip_ranges": ["10.20.0.0/16", "198.51.100.0/28"],
        "inventory_complete": True,
        "inventory_updated": "2026-11-24",
        "tech_stack": [
            {"tag": "vmware-vcenter", "name": "VMware vCenter Server", "version": "8.0 U2b", "assets": ["vcsa-prd-01.acme.local", "vcsa-dr-01.acme.local"]},
            {"tag": "mitel-micollab", "name": "Mitel MiCollab", "version": "9.8 SP1", "assets": ["micollab-01.acmebank.com"]},
            {"tag": "ms-outlook", "name": "Microsoft 365 Apps (Outlook)", "version": "Current Channel 2410", "assets": ["~4,200 managed workstations"]},
            {"tag": "citrix-netscaler", "name": "Citrix NetScaler ADC", "version": "14.1-29", "assets": ["ns-gw-01", "ns-gw-02"]},
            {"tag": "crowdstrike-falcon", "name": "CrowdStrike Falcon", "version": "7.18", "assets": ["all endpoints"]},
        ],
        "log_sources": [
            {"category": "vcenter", "platform": "splunk", "index": "acme_vmware", "sourcetype": "vmware:vpxd", "status": "active",
             "fields": ["host", "user", "event_type", "message"]},
            {"category": "edr_process", "platform": "splunk", "index": "acme_edr", "sourcetype": "crowdstrike:events:sensor",
             "filter": "event_simpleName=ProcessRollup2", "status": "active",
             "fields": ["host", "user", "parent_process_name", "process_name", "process", "process_id"]},
            {"category": "edr_network", "platform": "splunk", "index": "acme_edr", "sourcetype": "crowdstrike:events:sensor",
             "filter": "event_simpleName=NetworkConnectIP4", "status": "active",
             "fields": ["host", "process_name", "dest_ip", "dest_port", "process_id"]},
            {"category": "email_trace", "platform": "splunk", "index": "acme_o365", "sourcetype": "o365:reporting:messagetrace", "status": "active",
             "fields": ["src_user", "recipient", "subject", "message_id", "action"]},
            {"category": "windows_security", "platform": "splunk", "index": "acme_wineventlog", "sourcetype": "XmlWinEventLog:Security", "status": "active",
             "fields": ["host", "user", "EventCode", "Authentication_Package", "src_ip"]},
            {"category": "web_access", "platform": "splunk", "index": "acme_web", "sourcetype": "citrix:netscaler:syslog", "status": "active",
             "fields": ["src_ip", "uri_path", "status", "http_method"]},
        ],
    },
    "contoso": {
        "domains": ["contoso-energy.com", "contoso.energy"],
        "hostnames": ["vc01.contoso.energy", "www.contoso-energy.com", "careers.contoso-energy.com", "fw-edge-01.contoso.energy"],
        "ip_ranges": ["10.40.0.0/16", "203.0.113.32/27"],
        "inventory_complete": True,
        "inventory_updated": "2026-11-18",
        "tech_stack": [
            {"tag": "vmware-vcenter", "name": "VMware vCenter Server", "version": "7.0 U3q", "assets": ["vc01.contoso.energy"]},
            {"tag": "drupal", "name": "Drupal Core", "version": "10.2.4", "assets": ["www.contoso-energy.com", "careers.contoso-energy.com"]},
            {"tag": "ms-outlook", "name": "Microsoft 365 Apps (Outlook)", "version": "Monthly Enterprise 2409", "assets": ["~1,900 managed workstations"]},
            {"tag": "fortinet-fortigate", "name": "Fortinet FortiGate", "version": "FortiOS 7.4.5", "assets": ["fw-edge-01", "fw-edge-02"]},
            {"tag": "sentinelone", "name": "SentinelOne Singularity", "version": "24.1", "assets": ["all Windows endpoints"]},
        ],
        "log_sources": [
            {"category": "firewall", "platform": "splunk", "index": "contoso_fw", "sourcetype": "fortigate_traffic", "status": "active",
             "fields": ["src", "dest", "dest_port", "action", "app", "bytes_out"]},
            {"category": "web_access", "platform": "splunk", "index": "contoso_web", "sourcetype": "access_combined", "status": "active",
             "fields": ["clientip", "method", "uri_path", "uri_query", "status", "useragent", "host"]},
            {"category": "edr_process", "platform": "splunk", "index": "contoso_sysmon", "sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
             "filter": "EventCode=1", "status": "active",
             "fields": ["host", "user", "parent_process_name", "process_name", "process", "process_id"]},
            {"category": "edr_network", "platform": "splunk", "index": "contoso_sysmon", "sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
             "filter": "EventCode=3", "status": "active",
             "fields": ["host", "process_name", "dest_ip", "dest_port"]},
        ],
    },
    "northwind": {
        "domains": ["northwindhealth.org"],
        "hostnames": ["exch-01.northwindhealth.org", "exch-02.northwindhealth.org"],
        "ip_ranges": [],
        "inventory_complete": False,
        "inventory_updated": "2026-10-02",
        "tech_stack": [
            {"tag": "ms-outlook", "name": "Microsoft 365 Apps (Outlook)", "version": "Current Channel", "assets": ["~2,600 clinical and admin workstations"]},
            {"tag": "ms-exchange", "name": "Exchange Server 2019", "version": "CU14", "assets": ["exch-01", "exch-02"]},
        ],
        "log_sources": [
            {"category": "edr_process", "platform": "defender", "table": "DeviceProcessEvents", "status": "active",
             "fields": ["host", "user", "parent_process_name", "process_name", "process", "process_id"]},
            {"category": "edr_network", "platform": "defender", "table": "DeviceNetworkEvents", "status": "active",
             "fields": ["host", "process_name", "dest_ip", "dest_port"]},
            {"category": "email_trace", "platform": "defender", "table": "EmailEvents", "status": "active",
             "fields": ["src_user", "recipient", "subject", "message_id", "action"]},
        ],
    },
}

# --------------------------------------------------------------------------------------------------------------------
# Seed: active threats (late November 2026)
# --------------------------------------------------------------------------------------------------------------------

THREATS: list[dict] = [
    {
        "id": "AT-2026-0412", "title": "VMware vCenter Server DCERPC heap overflow", "cves": ["CVE-2026-123903"], "severity": "critical",
        "exploitation_status": ["cisa_kev", "active_exploit"], "affected_technologies": ["vmware-vcenter"], "first_seen_days": 6,
        "detail": {
            "affected_versions": ["vCenter Server 8.0 before 8.0 U3e", "vCenter Server 7.0 before 7.0 U3t", "VMware Cloud Foundation 4.x and 5.x"],
            "attacker_capability": "Unauthenticated remote code execution",
            "business_risk": "Root on the appliance gives control of every hosted VM: snapshot and exfiltrate domain controllers, or encrypt the "
                             "whole estate in one step. A common ransomware precursor.",
            "blast_radius_summary": "One crafted packet to a reachable vCenter gives root on the appliance and control of every VM it manages.",
            "attack_vectors": ["Crafted DCERPC packet to vCenter on TCP 443", "Post-exploitation: SSH enabled, local SSO principal created, VM snapshots exported"],
            "kev_added": "2026-11-25", "kev_due": "2026-12-16",
            "fix": "Upgrade to 8.0 U3e / 7.0 U3t. No workaround; restrict 443 to admin subnets until patched.",
            "prerequisites": ["vCenter appliance IPs resolved for firewall correlation", "Change calendar for the last 14 days (SSH enablement, snapshots)"],
            "required_telemetry": [
                {"id": "RT-1", "category": "vcenter", "required": True,
                 "sourcetypes": ["vmware:vpxd", "vmware:vcenter:vami", "vmware:vcenter:sso"], "event_ids": [],
                 "fields": ["host", "user", "event_type", "message", "src_ip"],
                 "hunt_indicators": ["vpxd crash or watchdog restart loop (core dumps in /var/core)", "SSH enabled outside a change window",
                                     "New local SSO principal or Administrator role grant", "VM snapshot or OVF export by an unusual principal"],
                 "fallbacks": [{"category": "firewall", "note": "See inbound 443 to vCenter from non-admin subnets and new outbound connections from the appliance; no visibility of the exploit payload or post-exploit actions."}]},
                {"id": "RT-2", "category": "firewall", "required": False, "sourcetypes": ["fortigate_traffic", "pan:traffic", "cisco:asa"], "event_ids": [],
                 "fields": ["src", "dest", "dest_port", "action"], "hunt_indicators": ["Outbound connections initiated by the vCenter appliance to the internet"], "fallbacks": []},
            ],
            "queries": [
                {"id": "Q1", "category": "vcenter", "language": "spl", "title": "vpxd crash, SSH enablement and SSO changes",
                 "body": "{src:vcenter} earliest=-14d\n  (\"Segmentation fault\" OR \"core dump\" OR \"watchdog-vpxd\" OR \"Enabled SSH\"\n   OR \"PrincipalCreated\" OR \"ExportVm\" OR \"CreateSnapshot_Task\")\n| eval signal=case(searchmatch(\"Segmentation OR \\\"core dump\\\" OR watchdog-vpxd\"), \"vpxd_crash\",\n    searchmatch(\"\\\"Enabled SSH\\\"\"), \"ssh_enabled\", searchmatch(\"PrincipalCreated\"), \"sso_principal\",\n    true(), \"vm_export_or_snapshot\")\n| stats count min(_time) AS first_seen max(_time) AS last_seen values(user) AS users BY host signal\n| convert ctime(first_seen) ctime(last_seen)\n| sort - count"},
                {"id": "Q2", "category": "firewall", "language": "spl", "fallback": True, "title": "Workaround: who is reaching vCenter on 443, and what is it calling out to",
                 "body": "{src:firewall} earliest=-14d action=allowed\n  ((dest IN ({assets}) dest_port=443) OR src IN ({assets}))\n| eval direction=if(in(src, {assets}), \"vcenter_outbound\", \"inbound_443\")\n| stats count dc(dest_port) AS ports values(app) AS apps BY direction src dest\n| sort direction - count"},
                {"id": "Q3", "category": "vcenter", "language": "kql", "title": "vpxd crash, SSH enablement and SSO changes",
                 "body": "{tbl:vcenter}\n| where TimeGenerated > ago(14d)\n| where SyslogMessage has_any (\"Segmentation fault\", \"core dump\", \"watchdog-vpxd\", \"Enabled SSH\", \"PrincipalCreated\", \"ExportVm\")\n| summarize count(), first_seen=min(TimeGenerated), last_seen=max(TimeGenerated) by HostName, ProcessName\n| order by count_ desc"},
                {"id": "Q4", "category": "vcenter", "language": "sigma", "title": "vCenter post-exploitation indicators",
                 "body": "title: vCenter CVE-2026-123903 post-exploitation indicators\nstatus: experimental\nlogsource:\n  product: vmware\n  service: vcenter\ndetection:\n  keywords:\n    - 'Segmentation fault'\n    - 'watchdog-vpxd'\n    - 'Enabled SSH'\n    - 'PrincipalCreated'\n    - 'ExportVm'\n  condition: keywords\nlevel: high\ntags:\n  - attack.initial-access\n  - attack.t1190\n  - cve.2026-123903"},
            ],
        },
    },
    {
        "id": "AT-2026-0415", "title": "Drupal Core Form API deserialization RCE", "cves": ["CVE-2026-136716"], "severity": "critical",
        "exploitation_status": ["active_exploit"], "affected_technologies": ["drupal"], "first_seen_days": 4,
        "detail": {
            "affected_versions": ["Drupal 10.2.x before 10.2.11", "Drupal 10.3.x before 10.3.9", "Drupal 11.0.x before 11.0.8"],
            "attacker_capability": "Unauthenticated remote code execution",
            "business_risk": "Defacement and credential harvesting from public forms, plus a foothold on the DMZ web tier with database credentials in settings.php.",
            "blast_radius_summary": "Any anonymous visitor can run code as the web server user on an unpatched public Drupal site.",
            "attack_vectors": ["Crafted POST with a serialized payload to /user/register or ?_wrapper_format=drupal_ajax", "PHP web shell written under sites/default/files"],
            "fix": "Update Drupal core to 10.2.11 / 10.3.9 / 11.0.8. WAF rule blocking element_parents with serialized objects as a stopgap.",
            "prerequisites": ["List of public Drupal hostnames (vhosts) to scope the web index", "Baseline of normal form POST volume per site"],
            "required_telemetry": [
                {"id": "RT-1", "category": "web_access", "required": True, "sourcetypes": ["access_combined", "apache:access", "nginx:plus:kv"], "event_ids": [],
                 "fields": ["clientip", "method", "uri_path", "uri_query", "status", "useragent"],
                 "hunt_indicators": ["POST to /user/register or drupal_ajax with element_parents in the query", "Requests for .php files under /sites/default/files/",
                                     "Burst of HTTP 500 from form endpoints from a single source"],
                 "fallbacks": [{"category": "waf", "note": "WAF blocks and alerts show attempts but not successful requests that passed the rule set."}]},
                {"id": "RT-2", "category": "linux_process", "required": False, "sourcetypes": ["linux:audit", "sentinelone:dv:process"], "event_ids": ["EXECVE"],
                 "fields": ["host", "parent_process_name", "process"], "hunt_indicators": ["php-fpm or apache2 spawning sh, curl, wget or base64"], "fallbacks": []},
            ],
            "queries": [
                {"id": "Q1", "category": "web_access", "language": "spl", "title": "Exploit requests and web shell access on Drupal sites",
                 "body": "{src:web_access} earliest=-14d host IN ({assets})\n  ((method=POST (uri_path=\"/user/register\" OR uri_query=\"*_wrapper_format=drupal_ajax*\") uri_query=\"*element_parents*\")\n   OR (uri_path=\"/sites/default/files/*\" uri_path=\"*.php\"))\n| eval stage=if(like(uri_path, \"/sites/default/files/%\"), \"webshell_access\", \"exploit_attempt\")\n| stats count values(status) AS statuses values(useragent) AS agents min(_time) AS first_seen BY clientip host stage\n| convert ctime(first_seen)\n| sort stage - count"},
                {"id": "Q2", "category": "web_access", "language": "kql", "title": "Exploit requests and web shell access on Drupal sites",
                 "body": "{tbl:web_access}\n| where TimeGenerated > ago(14d)\n| where (csMethod == \"POST\" and csUriQuery has \"element_parents\" and (csUriStem == \"/user/register\" or csUriQuery has \"drupal_ajax\"))\n    or (csUriStem startswith \"/sites/default/files/\" and csUriStem endswith \".php\")\n| summarize count(), statuses=make_set(scStatus) by cIP, sSiteName, csUriStem"},
                {"id": "Q3", "category": "web_access", "language": "sigma", "title": "Drupal Form API exploit attempt",
                 "body": "title: Drupal CVE-2026-136716 exploit attempt\nstatus: experimental\nlogsource:\n  category: webserver\ndetection:\n  exploit:\n    cs-method: POST\n    cs-uri-query|contains: 'element_parents'\n  endpoint:\n    - cs-uri-stem: '/user/register'\n    - cs-uri-query|contains: 'drupal_ajax'\n  shell:\n    cs-uri-stem|startswith: '/sites/default/files/'\n    cs-uri-stem|endswith: '.php'\n  condition: (exploit and endpoint) or shell\nlevel: high\ntags:\n  - attack.t1190\n  - attack.t1505.003"},
            ],
        },
    },
    {
        "id": "AT-2026-0418", "title": "Mitel MiCollab NuPoint auth bypass and path traversal", "cves": ["CVE-2026-133323"], "severity": "critical",
        "exploitation_status": ["zero_day", "active_exploit"], "affected_technologies": ["mitel-micollab"], "first_seen_days": 3,
        "detail": {
            "affected_versions": ["MiCollab 9.8 SP1 (9.8.1.5) and earlier", "MiCollab 10.0 before 10.0.0.26"],
            "attacker_capability": "Authentication bypass leading to arbitrary file read",
            "business_risk": "Exposes voicemail, call recordings and provisioning credentials; the DMZ appliance becomes a pivot into the voice network.",
            "blast_radius_summary": "An unauthenticated request to the internet-facing MiCollab web portal reads any file on the appliance.",
            "attack_vectors": ["Request to /npm-pwg/..;/ to reach admin servlets without a session", "ReconcileWizard abuse to read arbitrary files (config, user database)"],
            "fix": "No patch yet (zero-day). Mitel advises restricting the web portal to VPN users and applying the interim hotfix MCOL-26-0007.",
            "prerequisites": ["MiCollab appliance forwarding its Apache access log to the SIEM", "Public IP of the MiCollab portal for firewall correlation"],
            "required_telemetry": [
                {"id": "RT-1", "category": "mitel_appliance", "required": True, "sourcetypes": ["mitel:micollab:access", "mitel:micollab:syslog"], "event_ids": [],
                 "fields": ["src_ip", "uri_path", "status", "user"],
                 "hunt_indicators": ["..;/ traversal sequences in /npm-pwg/ or /npm-admin/ paths", "ReconcileWizard requests from external IPs",
                                     "New administrator or provisioning user created on the appliance"],
                 "fallbacks": [{"category": "firewall", "note": "Shows inbound HTTPS volume and sources to the portal; URLs and the traversal pattern are not visible."},
                               {"category": "waf", "note": "WAF logs show the request path if the portal sits behind the WAF."}]},
            ],
            "queries": [
                {"id": "Q1", "category": "mitel_appliance", "language": "spl", "title": "Traversal and ReconcileWizard requests on MiCollab",
                 "body": "{src:mitel_appliance} earliest=-30d\n  (uri_path=\"*..;/*\" OR uri_path=\"*ReconcileWizard*\" OR uri_path=\"/npm-admin/*\")\n| eval external=if(cidrmatch(\"10.0.0.0/8\", src_ip) OR cidrmatch(\"192.168.0.0/16\", src_ip), 0, 1)\n| stats count values(uri_path) AS paths values(status) AS statuses BY src_ip external\n| where external=1\n| sort - count"},
                {"id": "Q2", "category": "firewall", "language": "spl", "fallback": True, "title": "Workaround: inbound sources hitting the MiCollab portal",
                 "body": "{src:firewall} earliest=-30d dest IN ({assets}) dest_port=443 action=allowed\n| stats count sum(bytes_out) AS bytes_out dc(dest_port) AS ports BY src\n| sort - count\n| head 100"},
                {"id": "Q3", "category": "mitel_appliance", "language": "kql", "title": "Traversal and ReconcileWizard requests on MiCollab",
                 "body": "{tbl:mitel_appliance}\n| where TimeGenerated > ago(30d)\n| where SyslogMessage has_any (\"..;/\", \"ReconcileWizard\", \"/npm-admin/\")\n| summarize count() by HostName, bin(TimeGenerated, 1h)"},
                {"id": "Q4", "category": "mitel_appliance", "language": "sigma", "title": "MiCollab traversal attempt",
                 "body": "title: Mitel MiCollab CVE-2026-133323 traversal attempt\nstatus: experimental\nlogsource:\n  category: webserver\n  product: mitel\ndetection:\n  selection:\n    cs-uri-stem|contains:\n      - '..;/'\n      - 'ReconcileWizard'\n  condition: selection\nlevel: critical\ntags:\n  - attack.t1190\n  - attack.t1083"},
            ],
        },
    },
    {
        "id": "AT-2026-0421", "title": "Microsoft Outlook zero-click NTLM credential leak", "cves": ["CVE-2026-124194"], "severity": "high",
        "exploitation_status": ["cisa_kev", "active_exploit"], "affected_technologies": ["ms-outlook"], "first_seen_days": 2,
        "detail": {
            "affected_versions": ["Microsoft 365 Apps for Enterprise before the November 2026 security update", "Outlook 2021, 2019 and 2016 (MSI)"],
            "attacker_capability": "Zero-click credential theft (Net-NTLMv2 hash leak)",
            "business_risk": "Relayed or cracked hashes give the attacker the user's domain identity: mailbox, VPN and lateral movement without phishing a password.",
            "blast_radius_summary": "Outlook leaks the user's NTLM hash to an attacker server as soon as a crafted email or invite is processed; no click needed.",
            "attack_vectors": ["Email or calendar item with a UNC path in PidLidReminderFileParameter", "Outbound SMB (445) or WebDAV to attacker infrastructure"],
            "kev_added": "2026-11-27", "kev_due": "2026-12-18",
            "fix": "Apply the November 2026 Office update. Block outbound TCP 445 at the perimeter; add privileged users to Protected Users.",
            "prerequisites": ["Perimeter egress policy for TCP 445 confirmed", "Message trace retention of at least 14 days"],
            "required_telemetry": [
                {"id": "RT-1", "category": "edr_network", "required": True, "sourcetypes": ["crowdstrike:events:sensor", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"],
                 "event_ids": ["NetworkConnectIP4", "Sysmon 3"], "fields": ["host", "process_name", "dest_ip", "dest_port"],
                 "hunt_indicators": ["OUTLOOK.EXE connecting to TCP 445 or WebDAV (80/443 via davclnt) on public IPs"],
                 "fallbacks": [{"category": "firewall", "note": "Outbound TCP 445 to the internet, without the process that initiated it."}]},
                {"id": "RT-2", "category": "email_trace", "required": True, "sourcetypes": ["o365:reporting:messagetrace", "ms:o365:management"], "event_ids": [],
                 "fields": ["src_user", "recipient", "subject", "message_id"],
                 "hunt_indicators": ["Calendar items or emails from first-time senders delivered shortly before the outbound SMB connection"],
                 "fallbacks": []},
                {"id": "RT-3", "category": "windows_security", "required": False, "sourcetypes": ["XmlWinEventLog:Security"], "event_ids": ["4624", "8001"],
                 "fields": ["host", "user", "EventCode", "Authentication_Package"], "hunt_indicators": ["Outbound NTLM authentication (8001) to external servers"], "fallbacks": []},
            ],
            "queries": [
                {"id": "Q1", "category": "edr_network", "language": "spl", "title": "Outlook connecting to external SMB or WebDAV",
                 "body": "{src:edr_network} earliest=-14d process_name=\"OUTLOOK.EXE\" dest_port IN (445, 139, 80, 443)\n| where NOT (cidrmatch(\"10.0.0.0/8\", dest_ip) OR cidrmatch(\"172.16.0.0/12\", dest_ip) OR cidrmatch(\"192.168.0.0/16\", dest_ip))\n| stats count min(_time) AS first_seen values(dest_port) AS ports BY host dest_ip\n| convert ctime(first_seen)\n| sort - count"},
                {"id": "Q2", "category": "email_trace", "language": "spl", "title": "First-time senders delivering calendar items",
                 "body": "{src:email_trace} earliest=-14d action=Delivered (subject=\"*Invitation*\" OR subject=\"*Meeting*\" OR subject=\"*Reminder*\")\n| stats count earliest(_time) AS first_seen dc(recipient) AS recipients BY src_user\n| where first_seen > relative_time(now(), \"-14d\") AND recipients <= 5\n| convert ctime(first_seen)"},
                {"id": "Q3", "category": "firewall", "language": "spl", "fallback": True, "title": "Workaround: outbound SMB to the internet",
                 "body": "{src:firewall} earliest=-14d dest_port=445 action=allowed\n| where NOT (cidrmatch(\"10.0.0.0/8\", dest) OR cidrmatch(\"172.16.0.0/12\", dest) OR cidrmatch(\"192.168.0.0/16\", dest))\n| stats count BY src dest"},
                {"id": "Q4", "category": "edr_network", "language": "kql", "title": "Outlook connecting to external SMB or WebDAV",
                 "body": "{tbl:edr_network}\n| where Timestamp > ago(14d)\n| where InitiatingProcessFileName =~ \"outlook.exe\" and RemotePort in (445, 139, 80, 443)\n| where RemoteIPType == \"Public\"\n| summarize count(), first_seen=min(Timestamp) by DeviceName, RemoteIP, RemotePort"},
                {"id": "Q5", "category": "email_trace", "language": "kql", "title": "First-time senders delivering calendar items",
                 "body": "{tbl:email_trace}\n| where Timestamp > ago(14d) and DeliveryAction == \"Delivered\"\n| where Subject has_any (\"Invitation\", \"Meeting\", \"Reminder\")\n| summarize recipients=dcount(RecipientEmailAddress), first_seen=min(Timestamp) by SenderFromAddress\n| where recipients <= 5"},
                {"id": "Q6", "category": "edr_network", "language": "sigma", "title": "Outlook outbound SMB connection",
                 "body": "title: Outlook CVE-2026-124194 outbound SMB to public IP\nstatus: experimental\nlogsource:\n  category: network_connection\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\\\OUTLOOK.EXE'\n    DestinationPort:\n      - 445\n      - 139\n  filter_private:\n    DestinationIp|cidr:\n      - '10.0.0.0/8'\n      - '172.16.0.0/12'\n      - '192.168.0.0/16'\n  condition: selection and not filter_private\nlevel: high\ntags:\n  - attack.credential-access\n  - attack.t1187"},
            ],
        },
    },
]

# Sector-first additions to the seed threats (merged into existing rows by ensure_seed): sectors named in the (demo)
# reporting, and QRadar AQL hunts. {lsrc:<category>} is the client's log source name, or a placeholder.
SEED_EXTRAS: dict[str, dict] = {
    "AT-2026-0412": {"target_sectors": [], "actors": [], "queries": [
        {"id": "Q5", "category": "vcenter", "language": "aql", "title": "vpxd crash, SSH enablement and SSO changes",
         "body": "SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm') AS event_time, sourceip, LOGSOURCENAME(logsourceid) AS log_source,\n"
                 "       UTF8(payload) AS message\nFROM events\nWHERE LOGSOURCENAME(logsourceid) ILIKE '{lsrc:vcenter}'\n"
                 "  AND (UTF8(payload) ILIKE '%Segmentation fault%' OR UTF8(payload) ILIKE '%watchdog-vpxd%'\n"
                 "       OR UTF8(payload) ILIKE '%Enabled SSH%' OR UTF8(payload) ILIKE '%PrincipalCreated%' OR UTF8(payload) ILIKE '%ExportVm%')\n"
                 "ORDER BY starttime DESC\nLAST 14 DAYS"}]},
    "AT-2026-0415": {"target_sectors": ["government"], "actors": [], "queries": [
        {"id": "Q4", "category": "web_access", "language": "aql", "title": "Exploit requests and web shell access on Drupal sites",
         "body": "SELECT sourceip, UTF8(payload) AS request, COUNT(*) AS hits\nFROM events\n"
                 "WHERE LOGSOURCENAME(logsourceid) ILIKE '{lsrc:web_access}'\n"
                 "  AND ((UTF8(payload) ILIKE '%POST %' AND UTF8(payload) ILIKE '%element_parents%')\n"
                 "       OR UTF8(payload) ILIKE '%/sites/default/files/%.php%')\nGROUP BY sourceip, request\nORDER BY hits DESC\nLAST 14 DAYS"}]},
    "AT-2026-0418": {"target_sectors": ["government", "healthcare"], "actors": [], "queries": [
        {"id": "Q5", "category": "mitel_appliance", "language": "aql", "title": "Traversal and ReconcileWizard requests on MiCollab",
         "body": "SELECT sourceip, UTF8(payload) AS request, COUNT(*) AS hits\nFROM events\n"
                 "WHERE LOGSOURCENAME(logsourceid) ILIKE '{lsrc:mitel_appliance}'\n"
                 "  AND (UTF8(payload) ILIKE '%..;/%' OR UTF8(payload) ILIKE '%ReconcileWizard%' OR UTF8(payload) ILIKE '%/npm-admin/%')\n"
                 "  AND NOT (INCIDR('10.0.0.0/8', sourceip) OR INCIDR('192.168.0.0/16', sourceip))\nGROUP BY sourceip, request\nORDER BY hits DESC\nLAST 30 DAYS"}]},
    "AT-2026-0421": {"target_sectors": ["government", "banking_finance"], "actors": [], "queries": [
        {"id": "Q7", "category": "edr_network", "language": "aql", "title": "Outlook connecting to external SMB",
         "body": "SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm') AS event_time, sourceip, destinationip, destinationport, \"Process Name\"\n"
                 "FROM events\nWHERE LOGSOURCENAME(logsourceid) ILIKE '{lsrc:edr_network}'\n"
                 "  AND \"Process Name\" ILIKE '%outlook.exe' AND destinationport IN (445, 139)\n"
                 "  AND NOT (INCIDR('10.0.0.0/8', destinationip) OR INCIDR('172.16.0.0/12', destinationip) OR INCIDR('192.168.0.0/16', destinationip))\n"
                 "ORDER BY starttime DESC\nLAST 14 DAYS"}]},
}

DEMO_PROFILES = {"acme": ("banking_finance", "North America", "spl"), "contoso": ("energy_utilities", "EU", "spl"),
                 "northwind": ("healthcare", "UK", "kql")}

# Research runs seeded so hunt status shows every state: (title, cve, status, {workspace: result status}, summary).
DEMO_RUNS = [
    ("VMware vCenter DCERPC heap overflow (CVE-2026-123903)", "CVE-2026-123903", "in_review", {"acme": "pending"},
     "Hunt in progress on vcsa-prd-01 and vcsa-dr-01; vpxd logs for the last 14 days pulled."),
    ("Outlook zero-click NTLM leak (CVE-2026-124194)", "CVE-2026-124194", "published", {"acme": "suspicious"},
     "Two workstations show OUTLOOK.EXE connecting to an external host on TCP 445 on 27 Nov; triage in progress."),
    ("Drupal Core Form API deserialization RCE (CVE-2026-136716)", "CVE-2026-136716", "published", {"contoso": "no_evidence"},
     "No exploit requests or web shell access in 14 days of access logs; both sites patched to 10.2.11 on 26 Nov."),
]

# --------------------------------------------------------------------------------------------------------------------
# Seeding (idempotent; runs on every startup)
# --------------------------------------------------------------------------------------------------------------------


def _with_extras(tid: str, detail: dict) -> dict:
    ex = SEED_EXTRAS.get(tid)
    if not ex or "target_sectors" in detail:
        return detail
    d = copy.deepcopy(detail)
    d["target_sectors"], d["actors"] = ex["target_sectors"], ex["actors"]
    have = {(q["language"], q["id"]) for q in d.get("queries", [])}
    d["queries"] = d.get("queries", []) + [q for q in ex["queries"] if (q["language"], q["id"]) not in have]
    return d


def ensure_seed(db: Session) -> None:
    from .sectors import dialect_for_platforms, sector_for_industry

    now = datetime.now(timezone.utc)
    if not db.query(ActiveThreat).count():
        for t in THREATS:
            db.add(ActiveThreat(id=t["id"], title=t["title"], cves=t["cves"], severity=t["severity"], exploitation_status=t["exploitation_status"],
                                affected_technologies=t["affected_technologies"], detail=_with_extras(t["id"], t["detail"]),
                                first_seen=now - timedelta(days=t["first_seen_days"]), updated_at=now - timedelta(hours=6)))
    else:
        for row in db.query(ActiveThreat).all():  # threats seeded before sector-first: add sectors + AQL hunts
            d = _with_extras(row.id, row.detail or {})
            if d is not row.detail:
                row.detail = d
    for w in db.query(Workspace).all():  # sector-first profile for every workspace that has none yet
        if not w.sector:
            demo = DEMO_PROFILES.get(w.id)
            w.sector = demo[0] if demo else sector_for_industry(w.industry)
            w.region = w.region or (demo[1] if demo else None)
            w.dialect = w.dialect or (demo[2] if demo else dialect_for_platforms(w.platforms))
    for wid, env in ENVIRONMENTS.items():
        w = db.get(Workspace, wid)
        if w is None:
            continue
        if not w.environment:
            w.environment = copy.deepcopy(env)
        elif "domains" not in w.environment:  # inventories seeded before domains/hostnames existed
            w.environment = {**w.environment, **{k: copy.deepcopy(env[k]) for k in ("domains", "hostnames", "ip_ranges")}}
    db.flush()
    _seed_demo_runs(db, now)
    db.commit()


def _seed_demo_runs(db: Session, now: datetime) -> None:
    from .records import log_activity, new_research_id, save_record
    from .seed import _sample_record

    for i, (title, cve, status, results, summary) in enumerate(DEMO_RUNS):
        wids = [w for w in results if db.get(Workspace, w) is not None]
        if not wids or db.query(Research).filter(Research.seed.contains(cve)).first():
            continue
        created = now - timedelta(days=2 - i * 0.5)
        r = Research(id=new_research_id(db), title=title, status=status, created_by="averma", created_at=created, workspace_ids=wids,
                     seed=f"{cve} {title}", tlp="AMBER", reviewed_by="riyer" if status == "published" else None,
                     published_at=created + timedelta(hours=5) if status == "published" else None)
        db.add(r)
        db.flush()
        rec = _sample_record({"title": title, "status": status, "tlp": "AMBER", "classification": ["vulnerability_exploitation"], "severity": "critical",
                              "cves": [(cve, 9.8, [])], "actors": [], "techs": [("T1190", "TA0001")], "summary": summary})
        rec["tags"] = ["sample", "threat-radar"]
        save_record(db, r, rec, "averma", "Sample record", bump=False)
        for w in wids:
            db.add(Result(research_id=r.id, workspace_id=w, status=results[w], summary=summary if results[w] != "pending" else "",
                          analyst_id="averma", updated_at=created + timedelta(hours=6)))
        log_activity(db, r.id, "created", "Research started from Threat Radar (sample)", "averma")


# --------------------------------------------------------------------------------------------------------------------
# Mapping
# --------------------------------------------------------------------------------------------------------------------


def _environment(ws: Workspace) -> dict:
    """The workspace's radar inventory. Workspaces without one fall back to their free-text products (inventory incomplete)."""
    env = ws.environment or {}
    if env:
        return env
    stack = []
    for p in ws.products or []:
        tag = next((t for t, d in TECHNOLOGIES.items() if any(k in p.lower() for k in d["keywords"])), None)
        stack.append({"tag": tag or re.sub(r"[^a-z0-9]+", "-", p.lower()).strip("-"), "name": p, "version": "", "assets": []})
    return {"inventory_complete": False, "inventory_updated": None, "tech_stack": stack, "log_sources": []}


def _active_sources(env: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for ls in env.get("log_sources", []):
        if ls.get("status", "active") == "active":
            out.setdefault(ls["category"], []).append(ls)
    return out


def _spl_prefix(ls: dict) -> str:
    parts = [f"index={ls['index']}"] if ls.get("index") else []
    if ls.get("sourcetype"):
        parts.append(f'sourcetype="{ls["sourcetype"]}"')
    if ls.get("filter"):
        parts.append(ls["filter"])
    return " ".join(parts) or ls.get("table", "")


def _source_ref(ls: dict) -> str:
    return _spl_prefix(ls) if ls.get("platform") == "splunk" else ls.get("table") or _spl_prefix(ls)


def _languages(ws: Workspace) -> list[str]:
    plats = ws.platforms or []
    langs = []
    if "spl" in plats:
        langs.append("spl")
    if any(p.startswith("kql") for p in plats) or ws.dialect == "kql":
        langs.append("kql")
    if "aql" in plats or ws.dialect == "aql":
        langs.append("aql")
    if ws.dialect == "spl" and "spl" not in langs:
        langs.insert(0, "spl")
    langs.append("sigma")
    return langs


def _render(body: str, sources: dict[str, list[dict]], assets: list[str]) -> str:
    def src(m):
        ls = sources.get(m.group(1))
        return _spl_prefix(ls[0]) if ls else f"index=<not_ingested:{m.group(1)}>"

    def tbl(m):
        ls = sources.get(m.group(1))
        return (ls[0].get("table") or ls[0].get("sourcetype")) if ls else f"<not_ingested:{m.group(1)}>"

    def lsrc(m):
        ls = sources.get(m.group(1))
        return f"%{ls[0].get('sourcetype') or ls[0].get('index') or ls[0].get('table')}%" if ls else f"<not_ingested:{m.group(1)}>"

    body = re.sub(r"\{src:([a-z_]+)\}", src, body)
    body = re.sub(r"\{tbl:([a-z_]+)\}", tbl, body)
    body = re.sub(r"\{lsrc:([a-z_]+)\}", lsrc, body)
    hosts = [a for a in assets if not a.startswith("~") and " " not in a]
    return body.replace("{assets}", ", ".join(f'"{a}"' for a in hosts) or '"<asset list>"')


def client_mapping(threat: ActiveThreat, ws: Workspace, hunt: dict) -> dict:
    env = _environment(ws)
    detail = threat.detail or {}
    tags = set(threat.affected_technologies or [])

    # Exposure
    matched = [{"tag": t["tag"], "name": t.get("name", t["tag"]), "version": t.get("version", ""), "assets": t.get("assets", [])}
               for t in env.get("tech_stack", []) if t.get("tag") in tags]
    if matched:
        exposure = {"status": "exposed", "matched": matched,
                    "reason": "; ".join(f"Runs {m['name']} {m['version']}".strip() + (f" on {', '.join(m['assets'][:3])}" if m["assets"] else "") for m in matched)}
    elif env.get("inventory_complete"):
        exposure = {"status": "not_applicable", "matched": [],
                    "reason": f"No {', '.join(TECHNOLOGIES.get(t, {'label': t})['label'] for t in tags)} in the client's complete inventory."}
    else:
        exposure = {"status": "unverified", "matched": [],
                    "reason": "Client inventory is incomplete" + (f" (last updated {env['inventory_updated']})" if env.get("inventory_updated") else "") +
                              "; confirm whether this technology is in use."}
    assets = [a for m in matched for a in m["assets"]]

    # Readiness + sources
    sources = _active_sources(env)
    req_sources, missing, workarounds = [], [], []
    for req in detail.get("required_telemetry", []):
        cat = req["category"]
        label = LOG_CATEGORIES.get(cat, cat)
        have = sources.get(cat, [])
        if have:
            ls = have[0]
            present = set(ls.get("fields", []))
            req_sources.append({"requirement_id": req["id"], "category": cat, "label": label, "required": req["required"], "state": "active",
                                "platform": ls.get("platform", ""), "index": ls.get("index"), "sourcetype": ls.get("sourcetype"), "table": ls.get("table"),
                                "ref": _source_ref(ls), "expected_sourcetypes": req.get("sourcetypes", []), "event_ids": req.get("event_ids", []),
                                "fields": [{"name": f, "present": f in present} for f in req.get("fields", [])],
                                "hunt_indicators": req.get("hunt_indicators", []), "via": None, "note": None})
            continue
        fb = next((f for f in req.get("fallbacks", []) if sources.get(f["category"])), None)
        if fb:
            ls = sources[fb["category"]][0]
            entry = {"requirement_id": req["id"], "category": cat, "label": label, "required": req["required"], "state": "fallback",
                     "platform": ls.get("platform", ""), "index": ls.get("index"), "sourcetype": ls.get("sourcetype"), "table": ls.get("table"),
                     "ref": _source_ref(ls), "expected_sourcetypes": req.get("sourcetypes", []), "event_ids": req.get("event_ids", []),
                     "fields": [], "hunt_indicators": req.get("hunt_indicators", []), "via": LOG_CATEGORIES.get(fb["category"], fb["category"]), "note": fb["note"]}
            req_sources.append(entry)
            if req["required"]:
                workarounds.append({"category": cat, "label": label, "via": entry["via"], "ref": entry["ref"], "note": fb["note"]})
            continue
        req_sources.append({"requirement_id": req["id"], "category": cat, "label": label, "required": req["required"], "state": "missing",
                            "platform": "", "index": None, "sourcetype": None, "table": None, "ref": None,
                            "expected_sourcetypes": req.get("sourcetypes", []), "event_ids": req.get("event_ids", []), "fields": [],
                            "hunt_indicators": req.get("hunt_indicators", []), "via": None, "note": None})
        if req["required"]:
            missing.append({"category": cat, "label": label, "expected_sourcetypes": req.get("sourcetypes", []),
                            "fallbacks": [LOG_CATEGORIES.get(f["category"], f["category"]) for f in req.get("fallbacks", [])]})
    has_log_inventory = bool((ws.environment or {}).get("log_sources"))
    if not has_log_inventory:
        # Sector-only client: ThreatLens does not know what it logs, so no Ready / Blind spot claim; see the hunt pack.
        readiness = {"status": "unverified", "summary": "No log inventory for this client; confirm the prerequisites checklist."}
        missing, workarounds = [], []
    elif missing:
        readiness = {"status": "blind_spot", "summary": "Missing " + "; ".join(f"{m['label']} ({', '.join(m['expected_sourcetypes'][:2])})" for m in missing)}
    elif workarounds:
        readiness = {"status": "partial", "summary": "; ".join(f"{w['label']} not ingested, hunting via {w['via']}" for w in workarounds)}
    else:
        readiness = {"status": "ready", "summary": "All required telemetry is ingested."}
    readiness.update({"missing": missing, "workarounds": workarounds})

    # Fields, permissions, prerequisites
    fields = [{"name": f["name"], "present": f["present"], "source": s["ref"]} for s in req_sources if s["state"] == "active" for f in s["fields"]]
    permissions = []
    for s in req_sources:
        if s["state"] == "missing":
            continue
        if s["platform"] == "splunk" and s["index"]:
            p = f"Splunk role with search access to index={s['index']}"
        elif s["table"]:
            p = f"Advanced Hunting read access to {s['table']}"
        else:
            continue
        if p not in permissions:
            permissions.append(p)
    prerequisites = list(detail.get("prerequisites", []))
    prerequisites += [f"Add a field extraction for {f['name']} on {f['source']}" for f in fields if not f["present"]]
    prerequisites += [f"Onboard {m['label']} ({', '.join(m['expected_sourcetypes'][:2])}) to hunt this threat directly" for m in missing]

    # Queries in the client's languages, against the client's own sources
    langs = _languages(ws)
    states = {s["category"]: s["state"] for s in req_sources}
    queries = []
    for q in detail.get("queries", []):
        if q["language"] not in langs:
            continue
        if q.get("fallback"):
            # Only offer a workaround query when the primary source is missing and this fallback source is ingested.
            if q["category"] not in sources or not any(s["state"] == "fallback" for s in req_sources):
                continue
        elif q["language"] != "sigma" and states.get(q["category"]) != "active":
            continue
        queries.append({"id": q["id"], "title": q["title"], "language": q["language"], "fallback": bool(q.get("fallback")),
                        "relies_on": LOG_CATEGORIES.get(q["category"], q["category"]), "body": _render(q["body"], sources, assets)})

    active_refs = [f"{s['label']} at {s['ref']}" for s in req_sources if s["state"] == "active"]
    launch_seed = " ".join(x for x in [
        f"{threat.title} ({', '.join(threat.cves)}).",
        f"Exploitation: {', '.join(EXPLOITATION_LABELS.get(e, e) for e in threat.exploitation_status or [])}.",
        f"Client context for {ws.name}: {exposure['reason'].rstrip('.')}.",
        f"Telemetry: {'; '.join(active_refs)}." if active_refs else "",
        f"Gaps: {readiness['summary'].rstrip('.')}." if readiness["status"] != "ready" else "",
    ] if x)

    rel = relevance(ws.sector, text=" ".join([threat.title, detail.get("business_risk", ""), detail.get("blast_radius_summary", ""),
                                               " ".join(detail.get("attack_vectors", []))]),
                    target_sectors=detail.get("target_sectors"), actors=detail.get("actors"), technologies=list(tags))
    inventory = bool((ws.environment or {}).get("tech_stack") or (ws.environment or {}).get("log_sources"))
    return {
        "workspace_id": ws.id, "workspace_name": ws.name, "color": ws.color,
        "mode": "inventory" if inventory else "sector",
        "sector": rel, "hunt_pack": hunt_pack(threat, ws, rel),
        "exposure": exposure, "readiness": readiness,
        "requirements": {"sources": req_sources, "fields": fields, "permissions": permissions, "prerequisites": prerequisites, "queries": queries},
        "hunt": hunt,
        "launch": {"seed": launch_seed, "workspace_ids": [ws.id]},
    }


def _placeholder_render(body: str, dialect: str, tags: list[str]) -> str:
    def ph(cat: str, kind: str) -> str:
        p = PLACEHOLDERS.get(cat, {})
        return p.get(kind) or f"<your_{cat}_{'index' if kind == 'spl' else 'table' if kind == 'kql' else 'log_source'}>"

    body = re.sub(r"\{src:([a-z_]+)\}", lambda m: ph(m.group(1), "spl"), body)
    body = re.sub(r"\{tbl:([a-z_]+)\}", lambda m: ph(m.group(1), "kql"), body)
    body = re.sub(r"\{lsrc:([a-z_]+)\}", lambda m: ph(m.group(1), "aql"), body)
    return body.replace("{assets}", ", ".join(f'"<your_{t.replace("-", "_")}_hosts>"' for t in tags) or '"<your_asset_list>"')


_LINT_PLATFORM = {"spl": "spl", "kql": "kql_sentinel", "sigma": "sigma", "aql": "aql"}


def hunt_pack(threat: ActiveThreat, ws: Workspace, rel: dict) -> dict:
    """Self-service hunt pack for a client with no data in ThreatLens: (1) sector impact rationale, (2) environment
    prerequisites ("Verify if <tech> is deployed" + required log source + placeholder), (3) queries in the client's
    dialect with generic placeholders (index=<your_web_index>). Sigma is always included as the portable form."""
    from .detection import lint

    detail = threat.detail or {}
    dialect = ws.dialect or dialect_for_platforms(ws.platforms or [])
    tags = list(threat.affected_technologies or [])
    prereqs = [{"kind": "technology", "verify": f"Verify if {TECHNOLOGIES.get(t, {'label': t})['label']} is deployed",
                "log_source": "", "placeholder": "", "required": True,
                "detail": "; ".join(detail.get("affected_versions", [])[:3])} for t in tags]
    for req in detail.get("required_telemetry", []):
        cat = req["category"]
        prereqs.append({"kind": "log_source", "verify": f"Confirm {LOG_CATEGORIES.get(cat, cat)} is collected",
                        "log_source": ", ".join(req.get("sourcetypes", [])[:3]) + (f" (events {', '.join(req['event_ids'])})" if req.get("event_ids") else ""),
                        "placeholder": PLACEHOLDERS.get(cat, {}).get("aql" if dialect == "aql" else "kql" if dialect == "kql" else "spl", ""),
                        "required": bool(req.get("required")),
                        "detail": "; ".join(f"fallback: {LOG_CATEGORIES.get(f['category'], f['category'])}" for f in req.get("fallbacks", []))})
    wanted = [dialect] if dialect != "sigma" else []
    queries = []
    for q in detail.get("queries", []):
        if q["language"] not in wanted + ["sigma"]:
            continue
        body = _placeholder_render(q["body"], dialect, tags)
        queries.append({"id": q["id"], "dialect": q["language"], "title": q["title"], "fallback": bool(q.get("fallback")),
                        "relies_on": LOG_CATEGORIES.get(q["category"], q["category"]), "body": body,
                        "lint": [{"severity": "warning", "message": m} for m in lint(_LINT_PLATFORM[q["language"]], body)]})
    queries.sort(key=lambda q: (q["dialect"] == "sigma", q["fallback"]))
    return {"dialect": dialect, "rationale": rationale(rel, threat.title), "prerequisites": prereqs, "queries": queries}


EXPLOITATION_LABELS = {"cisa_kev": "CISA KEV", "zero_day": "Zero-day", "active_exploit": "Active exploitation"}
_RESULT_TO_HUNT = {"suspicious": "suspicious", "confirmed": "suspicious", "no_evidence": "clean", "not_applicable": "clean", "pending": "in_progress"}


def _hunt_index(db: Session, threats: list[ActiveThreat]) -> dict[tuple[str, str], dict]:
    """(threat id, workspace id) -> hunt status from the newest non-archived research run naming one of the threat's CVEs."""
    cves: dict[str, list[str]] = {}
    for t in threats:  # several threats can share a CVE (e.g. a seeded threat and its Attack Lab walkthrough)
        for c in t.cves or []:
            cves.setdefault(c, []).append(t.id)
    if not cves:
        return {}
    rows = (db.query(Research).filter(Research.status != "archived")
            .filter(or_(*[Research.seed.contains(c) for c in cves], *[Research.title.contains(c) for c in cves]))
            .order_by(Research.created_at.desc()).all())
    results = {(r.research_id, r.workspace_id): r for r in db.query(Result).filter(Result.research_id.in_([r.id for r in rows])).all()} if rows else {}
    out: dict[tuple[str, str], dict] = {}
    for r in rows:
        text = f"{r.seed} {r.title}"
        for cve, tids in cves.items():
            if cve not in text:
                continue
            for tid, wid in ((t, w) for t in tids for w in r.workspace_ids or []):
                if (tid, wid) in out:
                    continue
                res = results.get((r.id, wid))
                status = _RESULT_TO_HUNT.get(res.status, "in_progress") if res else "in_progress"
                if r.status in ("draft", "running") and status == "clean":
                    status = "in_progress"
                out[(tid, wid)] = {"status": status, "research_id": r.id, "research_title": r.title, "research_status": r.status,
                                   "summary": res.summary if res else "", "updated_at": (res.updated_at if res else r.updated_at).isoformat()}
    return out


def radar(db: Session) -> dict:
    threats = db.query(ActiveThreat).filter(ActiveThreat.active.is_(True)).all()
    workspaces = db.query(Workspace).order_by(Workspace.name).all()
    hunts = _hunt_index(db, threats)
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    items = []
    for t in threats:
        d = t.detail or {}
        mappings = [client_mapping(t, w, hunts.get((t.id, w.id), {"status": "not_hunted", "research_id": None, "research_title": None,
                                                                   "research_status": None, "summary": "", "updated_at": None}))
                    for w in workspaces]
        mappings.sort(key=lambda m: (EXPOSURE_ORDER[m["exposure"]["status"]], m["workspace_name"]))
        items.append({
            "id": t.id, "title": t.title, "cves": t.cves, "severity": t.severity, "exploitation_status": t.exploitation_status,
            "exploited_in_wild": bool({"zero_day", "active_exploit", "cisa_kev"} & set(t.exploitation_status or [])),
            "affected_technologies": [{"tag": x, "label": TECHNOLOGIES.get(x, {"label": x})["label"]} for x in t.affected_technologies or []],
            "affected_versions": d.get("affected_versions", []), "attacker_capability": d.get("attacker_capability", ""),
            "business_risk": d.get("business_risk", ""), "blast_radius_summary": d.get("blast_radius_summary", ""),
            "attack_vectors": d.get("attack_vectors", []), "fix": d.get("fix", ""), "kev_added": d.get("kev_added"), "kev_due": d.get("kev_due"),
            "required_telemetry": [{**r, "label": LOG_CATEGORIES.get(r["category"], r["category"]),
                                    "fallbacks": [{**f, "label": LOG_CATEGORIES.get(f["category"], f["category"])} for f in r.get("fallbacks", [])]}
                                   for r in d.get("required_telemetry", [])],
            "first_seen": t.first_seen.isoformat(), "updated_at": t.updated_at.isoformat(),
            "mappings": mappings,
        })
    items.sort(key=lambda i: (sev.get(i["severity"], 9), -sum(m["exposure"]["status"] == "exposed" for m in i["mappings"]), i["first_seen"]))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workspaces": [{"id": w.id, "name": w.name, "color": w.color, "inventory_complete": bool(_environment(w).get("inventory_complete"))} for w in workspaces],
        "threats": items,
    }
