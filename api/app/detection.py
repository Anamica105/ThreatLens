"""Detection engineering (spec section 8).

A detection opportunity is expressed as a neutral spec (a small subset of Sigma):
    {"category": "process_creation", "conditions": [{"field": "parent_image", "op": "endswith", "values": ["\\w3wp.exe"]}, ...]}
From it we render a Sigma rule (the source of truth) and translate it per platform
with a field-mapping dictionary. In LLM mode the query agent writes the queries
itself but is given the same field dictionary; every query then goes through lint.
"""

from __future__ import annotations

import re
import uuid
import textwrap

PLATFORMS: list[dict] = [
    {"id": "spl", "name": "Splunk SPL", "short": "SPL", "vendor": "Splunk"},
    {"id": "kql_sentinel", "name": "Microsoft Sentinel KQL", "short": "KQL", "vendor": "Microsoft Sentinel"},
    {"id": "kql_defender", "name": "Defender XDR KQL", "short": "KQL (MDE)", "vendor": "Microsoft Defender XDR"},
    {"id": "cql", "name": "CrowdStrike LogScale", "short": "LogScale", "vendor": "CrowdStrike"},
    {"id": "s1ql", "name": "SentinelOne (S1QL 2.0)", "short": "S1QL 2.0", "vendor": "SentinelOne"},
    {"id": "xql", "name": "Cortex XQL", "short": "XQL", "vendor": "Palo Alto Cortex"},
    {"id": "eql", "name": "Elastic EQL", "short": "EQL", "vendor": "Elastic"},
    {"id": "esql", "name": "Elastic ES|QL", "short": "ES|QL", "vendor": "Elastic"},
    {"id": "yaral", "name": "Google SecOps YARA-L", "short": "YARA-L", "vendor": "Google SecOps"},
    {"id": "aql", "name": "IBM QRadar (AQL)", "short": "AQL", "vendor": "IBM QRadar"},
    {"id": "sumo", "name": "Sumo Logic", "short": "Sumo", "vendor": "Sumo Logic"},
    {"id": "sigma", "name": "Sigma", "short": "Sigma", "vendor": "Sigma"},
]
PLATFORM_IDS = [p["id"] for p in PLATFORMS]
PLATFORM_BY_ID = {p["id"]: p for p in PLATFORMS}

CATEGORIES = {
    "process_creation": "Process creation",
    "file_event": "File creation",
    "web": "Web server requests",
    "network": "Network connections",
    "dns": "DNS",
    "registry": "Registry",
    "scheduled_task": "Scheduled task / GPO",
    "file_hash": "File hashes",
    "vuln_mgmt": "Vulnerability / asset inventory",
    "auth": "Authentication",
}

# Required log source per data-source category and platform (spec 8, "Required log sources").
LOG_SOURCES: dict[str, dict[str, str]] = {
    "process_creation": {"windows": "4688 (with command line), Sysmon 1", "spl": "Sysmon EID 1 / Endpoint.Processes",
                         "kql_sentinel": "SecurityEvent 4688", "kql_defender": "DeviceProcessEvents", "cql": "ProcessRollup2",
                         "s1ql": "Process Creation", "xql": "xdr_data (PROCESS)", "esql": "logs-endpoint.events.process",
                         "yaral": "PROCESS_LAUNCH", "aql": "Sysmon / 4688 events", "sigma": "category: process_creation", "eql": "process (Elastic Defend)", "sumo": "Sysmon EID 1"},
    "file_event": {"windows": "Sysmon 11", "spl": "Sysmon EID 11 / Endpoint.Filesystem", "kql_sentinel": "DeviceFileEvents",
                   "kql_defender": "DeviceFileEvents", "cql": "NewScriptWritten, PeFileWritten", "s1ql": "File Creation",
                   "xql": "xdr_data (FILE)", "esql": "logs-endpoint.events.file", "yaral": "FILE_CREATION",
                   "aql": "Sysmon EID 11", "sigma": "category: file_event", "eql": "file (Elastic Defend)", "sumo": "Sysmon EID 11"},
    "web": {"windows": "IIS W3C logs (Referer, UA enabled)", "spl": "ms:iis:auto / Web", "kql_sentinel": "W3CIISLog",
            "kql_defender": "— (needs IIS log ingestion)", "cql": "— (needs log ingestion)", "s1ql": "— (needs log ingestion)",
            "xql": "— (needs log ingestion)", "esql": "logs-iis.access", "yaral": "NETWORK_HTTP", "aql": "IIS DSM",
            "sigma": "category: webserver", "eql": "web (IIS integration)", "sumo": "— (needs IIS field extraction)"},
    "network": {"windows": "Sysmon 3", "spl": "Sysmon EID 3 / Network_Traffic", "kql_sentinel": "CommonSecurityLog",
                "kql_defender": "DeviceNetworkEvents", "cql": "NetworkConnectIP4", "s1ql": "IP Connect",
                "xql": "xdr_data (NETWORK)", "esql": "logs-endpoint.events.network", "yaral": "NETWORK_CONNECTION",
                "aql": "Firewall / flow events", "sigma": "category: network_connection", "eql": "network (Elastic Defend)", "sumo": "Sysmon EID 3"},
    "dns": {"windows": "Sysmon 22", "spl": "Sysmon EID 22 / Network_Resolution", "kql_sentinel": "DnsEvents",
            "kql_defender": "DeviceNetworkEvents (RemoteUrl)", "cql": "DnsRequest", "s1ql": "DNS Resolved",
            "xql": "xdr_data (NETWORK dns)", "esql": "logs-endpoint.events.network (dns)", "yaral": "NETWORK_DNS",
            "aql": "DNS events", "sigma": "category: dns_query", "eql": "network / dns (Elastic Defend)", "sumo": "Sysmon EID 22"},
    "registry": {"windows": "Sysmon 13", "spl": "Sysmon EID 13 / Endpoint.Registry", "kql_sentinel": "DeviceRegistryEvents",
                 "kql_defender": "DeviceRegistryEvents", "cql": "RegGenericValueUpdate", "s1ql": "Registry Value Modified",
                 "xql": "xdr_data (REGISTRY)", "esql": "logs-endpoint.events.registry", "yaral": "REGISTRY_MODIFICATION",
                 "aql": "Sysmon EID 13", "sigma": "category: registry_set", "eql": "registry (Elastic Defend)", "sumo": "Sysmon EID 13"},
    "scheduled_task": {"windows": "4698, 5136", "spl": "WinEventLog 4698/5136 / Change", "kql_sentinel": "SecurityEvent 4698/5136",
                       "kql_defender": "DeviceEvents", "cql": "ScheduledTaskRegistered", "s1ql": "Task Register",
                       "xql": "xdr_data (EVENT_LOG)", "esql": "logs-system.security", "yaral": "SCHEDULED_TASK_CREATION",
                       "aql": "Windows 4698", "sigma": "service: security", "eql": "— (use ES|QL on logs-system.security)", "sumo": "Windows 4698"},
    "file_hash": {"windows": "Sysmon 1/11 (Hashes)", "spl": "Sysmon EID 1 Hashes", "kql_sentinel": "DeviceFileEvents",
                  "kql_defender": "DeviceFileEvents / DeviceProcessEvents", "cql": "ProcessRollup2 SHA256HashData",
                  "s1ql": "tgt.file.sha256", "xql": "xdr_data action_file_sha256", "esql": "file.hash.sha256",
                  "yaral": "target.file.sha256", "aql": "SHA256 Hash property", "sigma": "category: process_creation (Hashes)", "eql": "any (file.hash.sha256)", "sumo": "Sysmon Hashes"},
    "vuln_mgmt": {"windows": "Software inventory", "spl": "Vulnerability scanner index", "kql_sentinel": "DeviceTvmSoftwareVulnerabilities",
                  "kql_defender": "DeviceTvmSoftwareVulnerabilities", "cql": "Spotlight vulnerabilities", "s1ql": "Application inventory",
                  "xql": "Host inventory", "esql": "Vulnerability index", "yaral": "Asset context", "aql": "QRadar Vulnerability Manager",
                  "sigma": "n/a", "eql": "Vulnerability index", "sumo": "Vulnerability source"},
}

# ---- field dictionaries for translation ----

F = {
    "process_creation": {
        "sigma": {"parent_image": "ParentImage", "image": "Image", "command_line": "CommandLine", "grandparent_image": "GrandParentImage"},
        "spl": {"parent_image": "ParentImage", "image": "Image", "command_line": "CommandLine", "grandparent_image": "GrandParentImage"},
        "kql_sentinel": {"parent_image": "ParentProcessName", "image": "NewProcessName", "command_line": "CommandLine"},
        "kql_defender": {"parent_image": "InitiatingProcessFileName", "image": "FileName", "command_line": "ProcessCommandLine",
                         "grandparent_image": "InitiatingProcessParentFileName"},
        "cql": {"parent_image": "ParentBaseFileName", "image": "FileName", "command_line": "CommandLine", "grandparent_image": "GrandParentBaseFileName"},
        # S1QL 2.0: in a Process Creation event the new process is tgt.process.*, its parent src.process.* (no 1.0 names)
        "s1ql": {"parent_image": "src.process.image.path", "image": "tgt.process.image.path", "command_line": "tgt.process.cmdline",
                 "grandparent_image": "src.process.parent.image.path"},
        "xql": {"parent_image": "actor_process_image_name", "image": "action_process_image_name", "command_line": "action_process_image_command_line", "grandparent_image": "causality_actor_process_image_name"},
        "esql": {"parent_image": "process.parent.name", "image": "process.name", "command_line": "process.command_line"},
        "eql": {"parent_image": "process.parent.name", "image": "process.name", "command_line": "process.command_line"},
        "sumo": {"parent_image": "ParentImage", "image": "Image", "command_line": "CommandLine"},
        "yaral": {"parent_image": "principal.process.file.full_path", "image": "target.process.file.full_path", "command_line": "target.process.command_line"},
        "aql": {"parent_image": "\"ParentImage\"", "image": "\"Image\"", "command_line": "\"Process CommandLine\""},
    },
    "file_event": {
        "sigma": {"target_filename": "TargetFilename", "image": "Image"},
        "spl": {"target_filename": "TargetFilename", "image": "Image"},
        "kql_sentinel": {"target_filename": "FolderPath", "image": "InitiatingProcessFileName"},
        "kql_defender": {"target_filename": "FolderPath", "image": "InitiatingProcessFileName"},
        "cql": {"target_filename": "TargetFileName", "image": "ContextBaseFileName"},
        "s1ql": {"target_filename": "tgt.file.path", "image": "src.process.image.path"},
        "xql": {"target_filename": "action_file_path", "image": "actor_process_image_name"},
        "esql": {"target_filename": "file.path", "image": "process.name"},
        "eql": {"target_filename": "file.path", "image": "process.name"},
        "sumo": {"target_filename": "TargetFilename", "image": "Image"},
        "yaral": {"target_filename": "target.file.full_path", "image": "principal.process.file.full_path"},
        "aql": {"target_filename": "\"Filename\"", "image": "\"Image\""},
    },
    "web": {
        "sigma": {"http_method": "cs-method", "url_path": "cs-uri-stem", "referer": "cs-referer", "user_agent": "cs-user-agent", "src_ip": "c-ip"},
        "spl": {"http_method": "cs_method", "url_path": "cs_uri_stem", "referer": "cs_Referer", "user_agent": "cs_User_Agent", "src_ip": "c_ip"},
        "kql_sentinel": {"http_method": "csMethod", "url_path": "csUriStem", "referer": "csReferer", "user_agent": "csUserAgent", "src_ip": "cIP"},
        "esql": {"http_method": "http.request.method", "url_path": "url.path", "referer": "http.request.referrer", "user_agent": "user_agent.original", "src_ip": "source.ip"},
        "eql": {"http_method": "http.request.method", "url_path": "url.path", "referer": "http.request.referrer", "user_agent": "user_agent.original", "src_ip": "source.ip"},
        "yaral": {"http_method": "network.http.method", "url_path": "target.url", "referer": "network.http.referral_url", "user_agent": "network.http.user_agent", "src_ip": "principal.ip"},
        "aql": {"http_method": "\"HTTP Method\"", "url_path": "URL", "referer": "\"HTTP Referer\"", "user_agent": "\"User Agent\"", "src_ip": "sourceip"},
    },
    "network": {
        "sigma": {"dst_ip": "DestinationIp"}, "spl": {"dst_ip": "DestinationIp"}, "kql_sentinel": {"dst_ip": "DestinationIP"},
        "kql_defender": {"dst_ip": "RemoteIP"}, "cql": {"dst_ip": "RemoteAddressIP4"}, "s1ql": {"dst_ip": "dst.ip.address"},
        "xql": {"dst_ip": "action_remote_ip"}, "esql": {"dst_ip": "destination.ip"}, "yaral": {"dst_ip": "target.ip"}, "aql": {"dst_ip": "destinationip"},
        "eql": {"dst_ip": "destination.ip"}, "sumo": {"dst_ip": "DestinationIp"},
    },
    "dns": {
        "sigma": {"domain": "QueryName"}, "spl": {"domain": "QueryName"}, "kql_sentinel": {"domain": "Name"},
        "kql_defender": {"domain": "RemoteUrl"}, "cql": {"domain": "DomainName"}, "s1ql": {"domain": "event.dns.request"},
        "xql": {"domain": "dns_query_name"}, "esql": {"domain": "dns.question.name"}, "yaral": {"domain": "network.dns.questions.name"}, "aql": {"domain": "\"DNS Query\""},
        "eql": {"domain": "dns.question.name"}, "sumo": {"domain": "QueryName"},
    },
    "file_hash": {
        "sigma": {"sha256": "Hashes"}, "spl": {"sha256": "Hashes"}, "kql_sentinel": {"sha256": "SHA256"},
        "kql_defender": {"sha256": "SHA256"}, "cql": {"sha256": "SHA256HashData"}, "s1ql": {"sha256": "tgt.file.sha256"},
        "xql": {"sha256": "action_file_sha256"}, "esql": {"sha256": "file.hash.sha256"}, "yaral": {"sha256": "target.file.sha256"}, "aql": {"sha256": "\"SHA256 Hash\""},
        "eql": {"sha256": "file.hash.sha256"}, "sumo": {"sha256": "Hashes"},
    },
    "registry": {
        "sigma": {"target_object": "TargetObject", "details": "Details", "image": "Image"},
        "spl": {"target_object": "TargetObject", "details": "Details", "image": "Image"},
        "kql_sentinel": {"target_object": "RegistryKey", "details": "RegistryValueData", "image": "InitiatingProcessFileName"},
        "kql_defender": {"target_object": "RegistryKey", "details": "RegistryValueData", "image": "InitiatingProcessFileName"},
        "cql": {"target_object": "RegObjectName", "details": "RegStringValue"},
        "s1ql": {"target_object": "registry.keyPath", "details": "registry.value", "image": "src.process.image.path"},
        "xql": {"target_object": "action_registry_key_name", "details": "action_registry_data", "image": "actor_process_image_name"},
        "esql": {"target_object": "registry.path", "details": "registry.data.strings", "image": "process.name"},
        "eql": {"target_object": "registry.path", "details": "registry.data.strings", "image": "process.name"},
        "yaral": {"target_object": "target.registry.registry_key", "details": "target.registry.registry_value_data", "image": "principal.process.file.full_path"},
        "aql": {"target_object": "\"TargetObject\"", "details": "\"Details\""},
        "sumo": {"target_object": "TargetObject", "details": "Details", "image": "Image"},
    },
}

BASE = {
    "process_creation": {
        "spl": 'index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1',
        "kql_sentinel": "SecurityEvent\n| where TimeGenerated > ago({days}d)\n| where EventID == 4688",
        "kql_defender": "DeviceProcessEvents\n| where Timestamp > ago({days}d)",
        "cql": "#event_simpleName=ProcessRollup2 event_platform=Win",
        "s1ql": "event.type = 'Process Creation'",
        "xql": "config timeframe = {days}d\n| dataset = xdr_data\n| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START",
        "esql": "FROM logs-endpoint.events.process-*\n| WHERE @timestamp > NOW() - {days} days AND event.type == \"start\"",
        "yaral": '$e.metadata.event_type = "PROCESS_LAUNCH"',
        "aql": "SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS time, sourceip, username, \"Image\", \"Process CommandLine\" FROM events WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%sysmon%'",
        "eql": 'process where event.type == "start"',
        "sumo": '_sourceCategory=*sysmon*\n| json auto\n| where EventID = "1"',
    },
    "file_event": {
        "spl": 'index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11',
        "kql_sentinel": "DeviceFileEvents\n| where TimeGenerated > ago({days}d)\n| where ActionType == \"FileCreated\"",
        "kql_defender": "DeviceFileEvents\n| where Timestamp > ago({days}d)\n| where ActionType == \"FileCreated\"",
        "cql": "#event_simpleName=/^(NewScriptWritten|PeFileWritten|NewExecutableWritten)$/",
        "s1ql": "event.type = 'File Creation'",
        "xql": "config timeframe = {days}d\n| dataset = xdr_data\n| filter event_type = ENUM.FILE and event_sub_type = ENUM.FILE_CREATE_NEW",
        "esql": "FROM logs-endpoint.events.file-*\n| WHERE @timestamp > NOW() - {days} days AND event.type == \"creation\"",
        "yaral": '$e.metadata.event_type = "FILE_CREATION"',
        "aql": "SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS time, sourceip, \"Filename\" FROM events WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%sysmon%'",
        "eql": 'file where event.type == "creation"',
        "sumo": '_sourceCategory=*sysmon*\n| json auto\n| where EventID = "11"',
    },
    "web": {
        "spl": 'index=web sourcetype="ms:iis:auto"',
        "kql_sentinel": "W3CIISLog\n| where TimeGenerated > ago({days}d)",
        "esql": "FROM logs-iis.access-*\n| WHERE @timestamp > NOW() - {days} days",
        "yaral": '$e.metadata.event_type = "NETWORK_HTTP"',
        "aql": "SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS time, sourceip, URL FROM events WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%IIS%'",
        "eql": "any where true",
    },
    "network": {
        "spl": 'index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3',
        "kql_sentinel": "CommonSecurityLog\n| where TimeGenerated > ago({days}d)",
        "kql_defender": "DeviceNetworkEvents\n| where Timestamp > ago({days}d)",
        "cql": "#event_simpleName=NetworkConnectIP4",
        "s1ql": "event.type = 'IP Connect'",
        "xql": "config timeframe = {days}d\n| dataset = xdr_data\n| filter event_type = ENUM.NETWORK",
        "esql": "FROM logs-endpoint.events.network-*\n| WHERE @timestamp > NOW() - {days} days",
        "yaral": '$e.metadata.event_type = "NETWORK_CONNECTION"',
        "aql": "SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS time, sourceip, destinationip, destinationport FROM flows",
        "eql": "network where true",
        "sumo": '_sourceCategory=*sysmon*\n| json auto\n| where EventID = "3"',
    },
    "dns": {
        "spl": 'index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22',
        "kql_sentinel": "DnsEvents\n| where TimeGenerated > ago({days}d)",
        "kql_defender": "DeviceNetworkEvents\n| where Timestamp > ago({days}d)",
        "cql": "#event_simpleName=DnsRequest",
        "s1ql": "event.type = 'DNS Resolved'",
        "xql": "config timeframe = {days}d\n| dataset = xdr_data\n| filter event_type = ENUM.NETWORK and dns_query_name != null",
        "esql": "FROM logs-endpoint.events.network-*\n| WHERE @timestamp > NOW() - {days} days AND dns.question.name IS NOT NULL",
        "yaral": '$e.metadata.event_type = "NETWORK_DNS"',
        "aql": "SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS time, sourceip, \"DNS Query\" FROM events",
        "eql": "network where dns.question.name != null",
        "sumo": '_sourceCategory=*sysmon*\n| json auto\n| where EventID = "22"',
    },
    "file_hash": {
        "spl": 'index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=1 OR EventCode=11)',
        "kql_sentinel": "DeviceFileEvents\n| where TimeGenerated > ago({days}d)",
        "kql_defender": "union DeviceFileEvents, DeviceProcessEvents\n| where Timestamp > ago({days}d)",
        "cql": "#event_simpleName=/^(ProcessRollup2|NewScriptWritten|PeFileWritten)$/",
        "s1ql": "event.type in ('File Creation', 'Process Creation')",
        "xql": "config timeframe = {days}d\n| dataset = xdr_data\n| filter event_type in (ENUM.FILE, ENUM.PROCESS)",
        "esql": "FROM logs-endpoint.events.*\n| WHERE @timestamp > NOW() - {days} days",
        "yaral": '$e.metadata.event_type = "FILE_CREATION"',
        "aql": "SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS time, sourceip, \"Filename\", \"SHA256 Hash\" FROM events",
        "eql": "any where file.hash.sha256 != null",
        "sumo": '_sourceCategory=*sysmon*\n| json auto\n| where EventID in ("1", "11")',
    },
    "registry": {
        "spl": 'index=endpoint sourcetype=\"XmlWinEventLog:Microsoft-Windows-Sysmon/Operational\" EventCode=13',
        "kql_sentinel": "DeviceRegistryEvents\n| where TimeGenerated > ago({days}d)\n| where ActionType == \"RegistryValueSet\"",
        "kql_defender": "DeviceRegistryEvents\n| where Timestamp > ago({days}d)\n| where ActionType == \"RegistryValueSet\"",
        "cql": "#event_simpleName=/^(RegGenericValueUpdate|AsepValueUpdate)$/",
        "s1ql": "event.type = 'Registry Value Modified'",
        "xql": "config timeframe = {days}d\n| dataset = xdr_data\n| filter event_type = ENUM.REGISTRY",
        "esql": "FROM logs-endpoint.events.registry-*\n| WHERE @timestamp > NOW() - {days} days",
        "eql": 'registry where event.type == "change"',
        "yaral": '$e.metadata.event_type = "REGISTRY_MODIFICATION"',
        "aql": "SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS time, sourceip, \"TargetObject\", \"Details\" FROM events WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%sysmon%'",
        "sumo": '_sourceCategory=*sysmon*\n| json auto\n| where EventID = "13"',
    },
}

PROJECT = {
    "spl": {"process_creation": "| stats count min(_time) as first_seen max(_time) as last_seen values(CommandLine) as cmdlines by host, ParentImage, Image\n| convert ctime(first_seen) ctime(last_seen)",
            "file_event": "| stats count min(_time) as first_seen by host, Image, TargetFilename\n| convert ctime(first_seen)",
            "web": "| stats count by c_ip, s_computername, cs_User_Agent",
            "network": "| stats count min(_time) as first_seen by host, Image, DestinationIp, DestinationPort\n| convert ctime(first_seen)",
            "dns": "| stats count by host, Image, QueryName",
            "file_hash": "| stats count by host, Image, Hashes",
            "registry": "| stats count min(_time) as first_seen by host, Image, TargetObject, Details\n| convert ctime(first_seen)"},
    "kql_sentinel": {"process_creation": "| project TimeGenerated, Computer, Account, ParentProcessName, NewProcessName, CommandLine",
                     "file_event": "| project TimeGenerated, DeviceName, InitiatingProcessFileName, FolderPath",
                     "web": "| project TimeGenerated, cIP, sSiteName, csMethod, csUriStem, csReferer, csUserAgent",
                     "network": "| project TimeGenerated, DeviceName, SourceIP, DestinationIP, DestinationPort",
                     "dns": "| project TimeGenerated, Computer, ClientIP, Name",
                     "file_hash": "| project TimeGenerated, DeviceName, FileName, FolderPath, SHA256",
                     "registry": "| project TimeGenerated, DeviceName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData"},
    "kql_defender": {"process_creation": "| project Timestamp, DeviceName, AccountName, InitiatingProcessCommandLine, ProcessCommandLine",
                     "file_event": "| project Timestamp, DeviceName, InitiatingProcessFileName, FolderPath, SHA256",
                     "network": "| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl",
                     "dns": "| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP",
                     "file_hash": "| project Timestamp, DeviceName, FileName, FolderPath, SHA256",
                     "registry": "| project Timestamp, DeviceName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData"},
    "cql": {"process_creation": "| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])",
            "file_event": "| table([@timestamp, ComputerName, ContextBaseFileName, TargetFileName])",
            "network": "| table([@timestamp, ComputerName, RemoteAddressIP4, RemotePort])",
            "dns": "| table([@timestamp, ComputerName, DomainName])",
            "file_hash": "| table([@timestamp, ComputerName, FileName, SHA256HashData])",
            "registry": "| table([@timestamp, ComputerName, RegObjectName, RegValueName, RegStringValue])"},
    "xql": {"process_creation": "| fields _time, agent_hostname, actor_process_image_name, action_process_image_name, action_process_image_command_line",
            "file_event": "| fields _time, agent_hostname, actor_process_image_name, action_file_path",
            "network": "| fields _time, agent_hostname, actor_process_image_name, action_remote_ip, action_remote_port",
            "dns": "| fields _time, agent_hostname, actor_process_image_name, dns_query_name",
            "file_hash": "| fields _time, agent_hostname, action_file_name, action_file_sha256",
            "registry": "| fields _time, agent_hostname, actor_process_image_name, action_registry_key_name, action_registry_data"},
    "esql": {"process_creation": "| KEEP @timestamp, host.name, user.name, process.parent.name, process.name, process.command_line",
             "file_event": "| KEEP @timestamp, host.name, process.name, file.path",
             "web": "| STATS count = COUNT(*) BY source.ip, user_agent.original",
             "network": "| KEEP @timestamp, host.name, process.name, destination.ip, destination.port",
             "dns": "| KEEP @timestamp, host.name, process.name, dns.question.name",
             "file_hash": "| KEEP @timestamp, host.name, file.name, file.hash.sha256",
             "registry": "| KEEP @timestamp, host.name, process.name, registry.path, registry.data.strings"},
    "sumo": {"process_creation": "| count by _sourceHost, ParentImage, Image, CommandLine",
             "file_event": "| count by _sourceHost, Image, TargetFilename",
             "network": "| count by _sourceHost, Image, DestinationIp, DestinationPort",
             "dns": "| count by _sourceHost, Image, QueryName",
             "file_hash": "| count by _sourceHost, Image, Hashes",
             "registry": "| count by _sourceHost, Image, TargetObject, Details"},
}


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"')


def _basename(v: str) -> str:
    return v.replace("/", "\\").split("\\")[-1]


NOT = {"spl": "NOT ({})", "kql_sentinel": "not({})", "kql_defender": "not({})", "cql": "NOT ({})", "s1ql": "not ({})",
       "xql": "not ({})", "esql": "NOT ({})", "eql": "not ({})", "yaral": "not ({})", "aql": "NOT ({})", "sumo": "!({})"}
OR = {"s1ql": " or ", "xql": " or ", "eql": " or ", "yaral": " or ", "sumo": " or "}
S1_PATH_FIELDS = {"src.process.image.path", "tgt.process.image.path", "src.process.parent.image.path", "tgt.file.path"}


def _s1(v: str) -> str:
    """S1QL 2.0 string literal: double quotes, backslash escaped."""
    return '"' + _esc(v) + '"'


def _cond(platform: str, category: str, c: dict) -> str | None:
    """One condition in a platform's syntax. `negate: true` (an exclusion) wraps it in that platform's NOT."""
    out = _cond_pos(platform, category, c)
    if out is None or not c.get("negate"):
        return out
    return NOT[platform].format(out)


def _cond_pos(platform: str, category: str, c: dict) -> str | None:
    field = F.get(category, {}).get(platform, {}).get(c["field"])
    if not field:
        return None
    op, vals = c.get("op", "equals"), c["values"]
    # EDR tables that hold file names (not paths) compare base names.
    name_fields = {"InitiatingProcessFileName", "FileName", "ParentBaseFileName", "GrandParentBaseFileName", "InitiatingProcessParentFileName",
                   "src.process.name", "tgt.process.name", "src.process.parent.name", "actor_process_image_name", "action_process_image_name",
                   "causality_actor_process_image_name", "process.parent.name", "process.name", "ContextBaseFileName"}
    if field in name_fields and op == "endswith":
        vals, op = [_basename(v) for v in vals], "equals"

    if platform in ("spl",):
        def one(v):
            v = v.replace('"', '\\"')
            return {"endswith": f'{field}="*{v}"', "contains": f'{field}="*{v}*"', "startswith": f'{field}="{v}*"'}.get(op, f'{field}="{v}"')
    elif platform in ("kql_sentinel", "kql_defender"):
        if op == "equals":
            return f"{field} in~ ({', '.join(chr(34) + _esc(v) + chr(34) for v in vals)})" if len(vals) > 1 else f'{field} =~ "{_esc(vals[0])}"'
        kop = {"endswith": "endswith", "contains": "has", "startswith": "startswith"}[op]
        if op == "contains" and len(vals) > 1:
            return f"{field} has_any ({', '.join(chr(34) + _esc(v) + chr(34) for v in vals)})"
        def one(v):
            return f'{field} {kop} "{_esc(v)}"'
    elif platform == "cql":
        def one(v):
            r = re.escape(v).replace("/", "\\/")
            return {"endswith": f"{field}=/{r}$/i", "contains": f"{field}=/{r}/i", "startswith": f"{field}=/^{r}/i"}.get(op, f"{field}=/^{r}$/i")
    elif platform == "s1ql":
        # S1QL 2.0 has no endswith / startswith operator: match the distinctive part with contains:anycase. A bare
        # name against a full-path field (image.path, file.path) is matched as "\\name" so it cannot hit a longer name.
        if field in S1_PATH_FIELDS:
            vals = ["\\" + v if op in ("equals",) and "\\" not in v and "/" not in v else v for v in vals]
            op = "contains" if op != "equals" or vals != c["values"] else op
        if op == "equals":
            return f"{field} in:anycase ({', '.join(_s1(v) for v in vals)})"
        return f"{field} contains:anycase ({', '.join(_s1(v) for v in vals)})"
    elif platform == "xql":
        def one(v):
            # XQL string literals escape backslash and quote; regex text is escaped first, then put in a literal
            v2, rx = _esc(v.lower()), _esc(re.escape(v.lower()))
            return {"endswith": f'lowercase({field}) ~= ".*{rx}$"', "contains": f'lowercase({field}) contains "{v2}"',
                    "startswith": f'lowercase({field}) ~= "^{rx}"'}.get(op, f'lowercase({field}) = "{v2}"')
    elif platform == "eql":
        def one(v):
            v2 = _esc(v).replace("*", "\\*")
            return {"endswith": f'{field} : "*{v2}"', "contains": f'{field} : "*{v2}*"', "startswith": f'{field} : "{v2}*"'}.get(op, f'{field} : "{v2}"')
    elif platform == "sumo":
        def one(v):
            v2 = _esc(v.lower()).replace("*", "\\*")
            pat = {"endswith": f"*{v2}", "contains": f"*{v2}*", "startswith": f"{v2}*"}.get(op, v2)
            return f'toLowerCase({field}) matches "{pat}"'
    elif platform == "esql":
        def one(v):
            v2 = _esc(v)
            return {"endswith": f'{field} LIKE "*{v2}"', "contains": f'{field} LIKE "*{v2}*"', "startswith": f'{field} LIKE "{v2}*"'}.get(op, f'{field} == "{v2}"')
    elif platform == "yaral":
        def one(v):
            r = re.escape(v).replace("/", "\\/")
            return {"endswith": f"re.regex($e.{field}, `(?i){r}$`)", "contains": f"re.regex($e.{field}, `(?i){r}`)",
                    "startswith": f"re.regex($e.{field}, `(?i)^{r}`)"}.get(op, f'$e.{field} = "{_esc(v)}" nocase')
    elif platform == "aql":
        def one(v):
            v2 = v.replace("'", "''")
            return {"endswith": f"{field} ILIKE '%{v2}'", "contains": f"{field} ILIKE '%{v2}%'", "startswith": f"{field} ILIKE '{v2}%'"}.get(op, f"{field} = '{v2}'")
    else:
        return None
    parts = [one(v) for v in vals]
    return parts[0] if len(parts) == 1 else "(" + OR.get(platform, " OR ").join(parts) + ")"


_SIGMA_NS = uuid.UUID("6f1c9a52-3b1e-4f0a-9d7e-8a2b5c4e1d70")


def sigma_uuid(rule_id: str) -> str:
    """Sigma requires a UUID `id`; derive a stable one from the ThreatLens id (DO-2, IOC-IPV4, TTP-1)."""
    return str(uuid.uuid5(_SIGMA_NS, str(rule_id)))


def _yq(s) -> str:
    """YAML single-quoted scalar (safe for ':', '#', quotes)."""
    return "'" + str(s).replace("'", "''") + "'"


def _sigma_value(v: str) -> str:
    """Escape a literal value for Sigma: '\\' before '\\', '*' or '?' (and at the end) must be doubled, and '*'/'?' are
    wildcards unless escaped. Plain backslashes elsewhere are literal in Sigma."""
    out = []
    for i, ch in enumerate(v):
        if ch == "\\":
            nxt = v[i + 1] if i + 1 < len(v) else ""
            out.append("\\\\" if nxt in ("\\", "*", "?", "") else "\\")
        elif ch in "*?":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def to_sigma(title: str, spec: dict, rule_id: str, techniques: list[str], fp_notes: str, level: str = "high") -> str:
    """A Sigma rule for the spec, valid for pySigma (`SigmaCollection.from_yaml`): UUID id (derived from `rule_id`, which
    is kept in the description), quoted scalars, Sigma-escaped values."""
    cat = spec.get("category", "process_creation")
    logsource = {
        "process_creation": "  category: process_creation\n  product: windows",
        "file_event": "  category: file_event\n  product: windows",
        "web": "  category: webserver",
        "network": "  category: network_connection\n  product: windows",
        "dns": "  category: dns_query\n  product: windows",
        "file_hash": "  category: process_creation\n  product: windows",
        "registry": "  category: registry_set\n  product: windows",
    }.get(cat, f"  category: {cat}")
    lines, filters = [], []
    for c in spec.get("conditions", []):
        field = F.get(cat, {}).get("sigma", {}).get(c["field"], c["field"])
        mod = {"endswith": "|endswith", "contains": "|contains", "startswith": "|startswith"}.get(c.get("op", "equals"), "")
        if cat == "file_hash":
            field, mod = "Hashes", "|contains"
        vals = [_sigma_value(str(v)) for v in c["values"]]
        if len(vals) == 1:
            ln = f"    {field}{mod}: {_yq(vals[0])}"
        else:
            ln = f"    {field}{mod}:\n" + "\n".join(f"      - {_yq(v)}" for v in vals)
        (filters if c.get("negate") else lines).append(ln)
    # One `selection` map; if two conditions share a field+modifier (a duplicate YAML key), split into selection_N.
    keys = [ln.split(":", 1)[0].strip() for ln in lines]
    if len(set(keys)) == len(keys):
        sel, cond = "  selection:\n" + "\n".join(lines), "selection"
    else:
        sel = "\n".join(f"  selection_{n}:\n{ln}" for n, ln in enumerate(lines, 1))
        cond = " and ".join(f"selection_{n}" for n in range(1, len(lines) + 1))
    if filters:  # exclusions (Strict variant): each its own filter_N, removed with "and not 1 of filter_*"
        sel += "\n" + "\n".join(f"  filter_{n}:\n{ln}" for n, ln in enumerate(filters, 1))
        cond = f"{cond} and not 1 of filter_*"
    tags = "\n".join(f"  - attack.{t.lower()}" for t in techniques) or "  - attack.execution"
    return textwrap.dedent(f"""\
title: {_yq(title)}
id: {sigma_uuid(rule_id)}
status: experimental
description: {_yq(f"ThreatLens {rule_id}. Generated from a detection opportunity; review before deployment.")}
tags:
{tags}
logsource:
{logsource}
detection:
{sel}
  condition: {cond}
falsepositives:
  - {_yq(fp_notes or 'Unknown')}
level: {level}
""")


def translate(spec: dict, platform: str, days: int = 30, title: str = "") -> str | None:
    """Render a neutral detection spec into one platform's query. None = platform lacks that telemetry."""
    cat = spec.get("category", "process_creation")
    if platform == "sigma":
        return None
    base = BASE.get(cat, {}).get(platform)
    if base is None:
        return None
    conds = [_cond(platform, cat, c) for c in spec.get("conditions", [])]
    if any(c is None for c in conds):
        return None
    base = base.replace("{days}", str(days))
    proj = PROJECT.get(platform, {}).get(cat, "")
    if platform == "spl":
        return f"{base} " + " ".join(conds) + (f"\n{proj}" if proj else "")
    if platform in ("kql_sentinel", "kql_defender"):
        return base + "".join(f"\n| where {c}" for c in conds) + (f"\n{proj}" if proj else "")
    if platform == "cql":
        return base + "\n| " + " ".join(conds) + (f"\n{proj}" if proj else "")
    if platform == "s1ql":
        return base + " and " + " and ".join(conds)
    if platform == "eql":
        return base + "".join(f"\n  and {c}" for c in conds)
    if platform == "sumo":
        return base + "".join(f"\n| where {c}" for c in conds) + (f"\n{proj}" if proj else "")
    if platform == "xql":
        return base + "".join(f"\n| filter {c}" for c in conds) + (f"\n{proj}" if proj else "")
    if platform == "esql":
        return base + "".join(f"\n| WHERE {c}" for c in conds) + (f"\n{proj}" if proj else "")
    if platform == "yaral":
        name = re.sub(r"[^a-z0-9_]+", "_", (title or "threatlens_hunt").lower()).strip("_")[:60]
        body = "\n    ".join([base] + conds)
        return f"rule {name} {{\n  meta:\n    author = \"ThreatLens\"\n  events:\n    {body}\n  condition:\n    $e\n}}"
    if platform == "aql":
        return base + " AND " + " AND ".join(conds) + f" LAST {days} DAYS"
    return None


def ioc_spec(platform: str, category: str, values: list[str]) -> dict:
    field = {"network": "dst_ip", "dns": "domain", "file_hash": "sha256"}[category]
    op = "contains" if category in ("file_hash",) and platform in ("spl", "sigma") else "equals"
    return {"category": category, "conditions": [{"field": field, "op": op, "values": values}]}


def ioc_query(platform: str, category: str, values: list[str], days: int = 30) -> str | None:
    return translate(ioc_spec(platform, category, values), platform, days, "ioc_retrohunt")


# ---- engine selection (spec 8 step 3): pySigma backends where they exist, built-in translator otherwise ----
# Query dicts carry `engine`: "pysigma:<backend>" | "builtin" | "llm" (None for vendor reference queries).

ENGINE_BUILTIN = "builtin"
ENGINE_LLM = "llm"


def render_query(spec: dict, platform: str, days: int = 30, title: str = "", sigma: str | None = None,
                 use_pysigma: bool = True) -> dict | None:
    """One platform's query for a neutral spec: {"body", "engine", "log_sources"?} or None (no telemetry / no translator;
    the caller may then ask the LLM). pySigma (sigma_backends) is preferred for SPL, Sentinel / Defender KQL and ES|QL,
    wrapped with ThreatLens' index/table, look-back and projection; the built-in translator covers the rest and any
    rule the backend rejects or whose log source its pipeline does not map. `sigma` is the rule from to_sigma (built
    here when omitted)."""
    if platform == "sigma":
        return None
    cat = spec.get("category", "process_creation")
    if use_pysigma:
        from . import sigma_backends as sb
        if platform in sb.BACKEND_NAME:
            rule = sigma or to_sigma(title or "ThreatLens hunt", spec, title or "hunt", [], "")
            raw = sb.translate_sigma(rule, platform)
            if raw:
                body, extra = sb.finish(platform, raw, cat, days, BASE, PROJECT)
                return {"body": body, "engine": sb.engine_name(platform), **extra}
    body = translate(spec, platform, days, title)
    return {"body": body, "engine": ENGINE_BUILTIN} if body is not None else None


def render_ioc_query(platform: str, category: str, values: list[str], days: int = 30,
                     use_pysigma: bool = True) -> dict | None:
    """IoC retro-hunt query ({"body", "engine", ...}) for one platform, same engine choice as render_query."""
    return render_query(ioc_spec(platform, category, values), platform, days, "ioc_retrohunt", use_pysigma=use_pysigma)


# ---- query status lifecycle (spec 8.5) ----
# Generated -> Syntax-checked -> Reviewed -> Lab-tested (P2) -> Deployed. Vendor-supplied queries start as "reference";
# "deprecated" retires a query (kept as history in the library).
QUERY_STATUS_FLOW = ["generated", "syntax_checked", "reviewed", "lab_tested", "deployed"]
QUERY_STATUSES = QUERY_STATUS_FLOW + ["reference", "deprecated"]
QUERY_STATUS_LABELS = {"generated": "Generated", "syntax_checked": "Syntax-checked", "reviewed": "Reviewed",
                       "lab_tested": "Lab-tested", "deployed": "Deployed", "reference": "Reference", "deprecated": "Deprecated"}
_STATUS_RANK = {"reference": 0, **{s: i for i, s in enumerate(QUERY_STATUS_FLOW)}, "deprecated": len(QUERY_STATUS_FLOW)}


def status_rank(status: str | None) -> int:
    return _STATUS_RANK.get(status or "", -1)


def more_advanced_status(a: str | None, b: str | None) -> str | None:
    """The later of two lifecycle statuses (deprecated counts as the end of the lifecycle)."""
    return a if status_rank(a) >= status_rank(b) else b


def check_status_change(new: str, *, origin: str = "generated", lint_issues: list[str] | None = None) -> str | None:
    """Why a query cannot be moved to `new` (None = allowed). Moving backwards (demoting) is allowed."""
    if new not in QUERY_STATUSES:
        return f"Unknown query status '{new}'. Use one of: {', '.join(QUERY_STATUSES)}."
    if new == "reference" and origin != "reference":
        return "Only vendor-supplied queries can have status 'reference'."
    if origin == "reference" and new in ("generated", "syntax_checked"):
        return "Vendor reference queries are not linted; use reference, reviewed, lab_tested, deployed or deprecated."
    if origin != "reference" and lint_issues and new in ("syntax_checked", "reviewed", "lab_tested", "deployed"):
        return f"Fix the lint findings before marking the query {QUERY_STATUS_LABELS[new]}: " + "; ".join(lint_issues)
    return None


# ---- workspace field mappings (spec 8.4) ----
#
# Workspace.field_mappings = {platform: {from: to}} (a "*" platform key applies to every platform). Entries are matched
# as tokens, not raw substrings:
#   * `key=value` (index=endpoint, sourcetype="XmlWinEventLog:...", #event_simpleName=ProcessRollup2): matches that
#     assignment, with or without quotes and spaces around '=', and only as a whole value (index=endpoint never hits
#     index=endpoint_old). The replacement is inserted as written.
#   * a bare identifier (table name, field name, dotted ECS/UDM path, index pattern such as logs-endpoint.events.process-*):
#     replaced as a whole token outside string literals, so a field rename never rewrites a searched value.
#   * a quoted identifier ("Process CommandLine" in AQL) is replaced literally.
#   * anything else falls back to a literal replace.

_IDENT = r"[A-Za-z_@#$][\w.@$:*-]*"
_ASSIGN_RE = re.compile(r"""^\s*(#?[A-Za-z_][\w.]*)\s*=\s*(["']?)(.+?)\2\s*$""")
_IDENT_RE = re.compile(rf"^{_IDENT}$")
_LITERAL_RE = re.compile(r""""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`""")
_CQL_REGEX_RE = re.compile(r"(?<==)/(?:\\.|[^/\n])+/[a-z]*")


def _literal_spans(body: str, platform: str) -> list[tuple[int, int]]:
    """Spans of string literals (and CQL regex literals), which identifier mappings must not touch."""
    spans = [m.span() for m in _LITERAL_RE.finditer(body)]
    if platform == "cql":
        spans += [m.span() for m in _CQL_REGEX_RE.finditer(body)]
    return spans


def _outside(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    return not any(a < end and start < b for a, b in spans)


def _map_one(body: str, platform: str, src: str, dst: str) -> str:
    m = _ASSIGN_RE.match(src)
    if m:
        key, val = m.group(1), m.group(3)
        rx = re.compile(rf"""(?<![\w.#]){re.escape(key)}\s*=\s*(["']?){re.escape(val)}\1(?![\w.*:/-])""", re.I)
        spans = _literal_spans(body, platform)
        return rx.sub(lambda hit: dst if _outside(spans, hit.start(), hit.start() + 1) else hit.group(0), body)
    s = src.strip()
    if _IDENT_RE.match(s):
        rx = re.compile(rf"(?<![\w.@#$]){re.escape(s)}(?![\w*-])(?!\.\w)")
        spans = _literal_spans(body, platform)
        out, last = [], 0
        for hit in rx.finditer(body):
            if _outside(spans, *hit.span()):
                out += [body[last:hit.start()], dst]
                last = hit.end()
        return "".join(out) + body[last:]
    return body.replace(src, dst)


def workspace_mappings(mappings: dict | None, platform: str) -> dict[str, str]:
    m = mappings or {}
    return {**(m.get("*") or {}), **(m.get(platform) or {})}


def apply_mappings(body: str, platform: str, mappings: dict | None) -> str:
    """Apply a workspace's field mappings ({platform: {from: to}}) to one query body, token-aware (see above).
    Longer `from` keys are applied first so `index=endpoint_raw` wins over `index=endpoint`."""
    for src, dst in sorted(workspace_mappings(mappings, platform).items(), key=lambda kv: -len(kv[0])):
        if src and src.strip() and dst is not None:
            body = _map_one(body, platform, src, str(dst))
    return body


def map_query(q: dict, mappings: dict | None) -> dict:
    """{mapped_body, mapped_lint, mapping_applied} for a record query under a workspace's mappings. Lint re-runs on the
    mapped text (vendor reference queries are never linted)."""
    body = q.get("body", "")
    mapped = apply_mappings(body, q.get("platform", ""), mappings)
    issues = [] if q.get("origin") == "reference" else lint(q.get("platform", ""), mapped, q.get("techniques"))
    return {"mapped_body": mapped, "mapped_lint": issues, "mapping_applied": mapped != body}


_TECH_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_SIGMA_ATTACK_TAG_RE = re.compile(r"^\s*-\s*['\"]?attack\.([A-Za-z0-9_.-]+)['\"]?\s*$", re.M)


def attack_lint(techniques=None, body: str = "", platform: str = "") -> list[str]:
    """ATT&CK tag check (spec 8.5): the query's `techniques` and, for Sigma, its `attack.*` tags must exist in the
    ATT&CK catalog (app.attack, bundled or synced). Sigma tactic tags (attack.execution, attack.initial_access) must name
    a real tactic; group/software tags (attack.g0016, attack.s0002) are accepted as-is."""
    from . import attack

    issues: list[str] = []
    seen: set[str] = set()

    def check(tid: str, where: str):
        t = tid.strip().upper()
        if t in seen:
            return
        seen.add(t)
        if not _TECH_ID_RE.match(t):
            issues.append(f"Malformed ATT&CK technique id '{tid}'{where}")
        elif not attack.valid_technique(t):
            issues.append(f"Unknown ATT&CK technique {t}{where} (not in the ATT&CK catalog)")

    for tid in techniques or []:
        check(str(tid), "")
    if platform == "sigma" and body:
        tactics = {t["shortname"].replace("-", "_") for t in attack.TACTICS}
        for tag in _SIGMA_ATTACK_TAG_RE.findall(body):
            low = tag.lower()
            if re.match(r"^t\d", low):
                check(tag, " in Sigma tags")
            elif re.match(r"^[gs]\d{4}$", low):
                continue
            elif low.replace("-", "_") not in tactics:
                issues.append(f"Unknown ATT&CK tactic tag 'attack.{tag}' in Sigma tags")
    return issues


S1QL_V1 = re.compile(r"\b(SrcProcName|TgtProcName|SrcProcCmdLine|TgtProcCmdLine|SrcProcImagePath|TgtProcImagePath|SrcProcParentName|"
                     r"EventType|ObjectType|DstIP|DnsRequest|ContainsCIS|EndsWith|StartsWith|In\s+Contains)\b")


def lint(platform: str, body: str, techniques=None) -> list[str]:
    """Cheap syntax checks per platform plus the ATT&CK tag check. Returns a list of problems (empty = passed)."""
    issues: list[str] = []
    b = body.strip()
    if not b:
        return ["Query is empty"]
    issues += attack_lint(techniques, b, platform)
    stripped = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`|/(?:\\.|[^/\n])+/[a-z]*', "", b)
    for o, c in ("()", "[]", "{}"):
        if stripped.count(o) != stripped.count(c):
            issues.append(f"Unbalanced {o}{c}")
    if re.sub(r"\\.", "", b).count('"') % 2:
        issues.append("Unbalanced double quotes")
    if platform in ("kql_sentinel", "kql_defender"):
        # im*/_Im_*: ASIM parsers; <YourTable>: a hunt-pack placeholder the client replaces with its own table.
        if not re.match(r"^(let\s|union\s|[A-Z][A-Za-z0-9_]+|_?[Ii]m_?[A-Z][A-Za-z0-9_]*|<[A-Za-z][A-Za-z0-9_]*>)", b):
            issues.append("KQL should start with a table name, let or union")
        if re.search(r"\bindex\s*=", b):
            issues.append("SPL syntax (index=) in a KQL query")
        if re.search(r"\|\s*stats\s", b):
            issues.append("Use summarize instead of stats in KQL")
    elif platform == "spl":
        if re.search(r"\|\s*where\s+\w+\s*=~", b):
            issues.append("=~ is KQL syntax; use like() or match() in SPL")
        if re.search(r"\|\s*project\s", b):
            issues.append("project is KQL; use table or fields in SPL")
    elif platform == "cql":
        if re.search(r"\|\s*where\s", b, re.I):
            issues.append("CQL filters are bare field=value expressions, not 'where'")
        if re.search(r"\bindex\s*=", b):
            issues.append("SPL syntax (index=) in a CQL query")
    elif platform == "xql":
        if "dataset" not in b and "preset" not in b:
            issues.append("XQL query should select a dataset or preset")
    elif platform == "esql":
        if not re.match(r"^(FROM|ROW|SHOW)\s", b, re.I):
            issues.append("ES|QL must start with FROM")
    elif platform == "yaral":
        if not re.search(r"\brule\s+\w+\s*\{", b) or "condition:" not in b:
            issues.append("YARA-L rule needs 'rule name {', events and condition sections")
    elif platform == "aql":
        if not re.match(r"^SELECT\s", b, re.I):
            issues.append("AQL must start with SELECT")
    elif platform == "eql":
        if not re.match(r"^(sequence|sample|[a-z_]+\s+where\s)", b):
            issues.append("EQL must start with '<category> where', sequence or sample")
        if re.search(r"\bwhere\b.*\|\s*where\b", b, re.S):
            issues.append("EQL has no '| where' pipe; join conditions with 'and'")
    elif platform == "sumo":
        if not re.match(r"^(_sourceCategory|_index|_source|_collector|_sourceHost|_view|\()", b):
            issues.append("Sumo Logic queries start with a scope such as _sourceCategory=")
        if re.search(r"\|\s*project\s|\|\s*stats\s", b):
            issues.append("KQL / SPL syntax in a Sumo Logic query; use count by / fields")
    elif platform == "s1ql":
        if S1QL_V1.search(b):
            issues.append("S1QL 1.0 syntax; use S1QL 2.0 fields (src.process.*, tgt.process.*, event.type) and operators (contains:anycase, in:anycase)")
    elif platform == "sigma":
        for key in ("title:", "logsource:", "detection:", "condition:"):
            if key not in b:
                issues.append(f"Sigma rule missing '{key}'")
    return issues


_SQ_LANGS = ("spl", "kql_sentinel", "kql_defender", "aql", "cql", "esql")
_COMMENT = re.compile(r"^\s*(//|#|--|`comment)")
_SIGMA_WORDS = {"and", "or", "not", "of", "all", "them", "1", "any"}


def _pos(body: str, idx: int) -> tuple[int, int]:
    line = body.count("\n", 0, idx) + 1
    return line, idx - (body.rfind("\n", 0, idx) + 1) + 1


def _scan(body: str, platform: str) -> list[dict]:
    """Single pass over the query: unmatched brackets and unterminated quotes with their position. Quote and bracket
    characters inside strings, comments and regex literals are ignored; apostrophes inside words (don't) are text."""
    out: list[dict] = []
    stack: list[tuple[str, int]] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    i, n = 0, len(body)
    sq = platform in _SQ_LANGS
    while i < n:
        ch = body[i]
        line_start = body.rfind("\n", 0, i) + 1
        if i == line_start and _COMMENT.match(body[i:body.find("\n", i) if "\n" in body[i:] else n]):
            i = body.find("\n", i) if "\n" in body[i:] else n
            continue
        if ch == '"' or (ch == "'" and sq and not (0 < i < n - 1 and body[i - 1].isalpha() and body[i + 1].isalpha())):
            j = i + 1
            while j < n and body[j] != ch:
                j += 2 if body[j] == "\\" else 1
            if j >= n:
                ln, col = _pos(body, i)
                out.append({"severity": "error", "message": f"Unterminated {'double' if ch == chr(34) else 'single'} quote", "line": ln, "column": col})
                break
            i = j + 1
            continue
        if ch in "([{":
            stack.append((ch, i))
        elif ch in ")]}":
            if stack and stack[-1][0] == pairs[ch]:
                stack.pop()
            else:
                ln, col = _pos(body, i)
                out.append({"severity": "error", "message": f"Unmatched closing '{ch}'", "line": ln, "column": col})
        i += 1
    for ch, idx in stack[:3]:
        ln, col = _pos(body, idx)
        out.append({"severity": "error", "message": f"'{ch}' is never closed", "line": ln, "column": col})
    return out


def _pipes(body: str, platform: str) -> list[dict]:
    if platform not in ("spl", "kql_sentinel", "kql_defender", "cql", "esql", "xql", "s1ql"):
        return []
    out = []
    code = re.sub(r'"(?:\\.|[^"\\])*"', lambda m: " " * len(m.group(0)), body)  # keep offsets, drop string contents
    for m in re.finditer(r"\|(?!\|)\s*(?=\||$)", code):
        if m.start() > 0 and code[m.start() - 1] == "|":
            continue  # second half of a || operator
        ln, col = _pos(body, m.start())
        msg = "Query ends with a pipe" if m.end() >= len(code.rstrip()) else "Empty pipe segment ( | | )"
        out.append({"severity": "error", "message": msg, "line": ln, "column": col})
    if platform == "spl" and re.search(r"\|\|", code):
        m = re.search(r"\|\|", code)
        ln, col = _pos(body, m.start())
        out.append({"severity": "error", "message": "|| is not valid SPL; use OR", "line": ln, "column": col})
    return out


def _sigma(body: str) -> list[dict]:
    import yaml

    try:
        doc = yaml.safe_load(body)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        return [{"severity": "error", "message": f"Invalid YAML: {getattr(e, 'problem', None) or e}",
                 "line": mark.line + 1 if mark else None, "column": mark.column + 1 if mark else None}]
    if not isinstance(doc, dict):
        return [{"severity": "error", "message": "Sigma rule must be a YAML mapping", "line": 1, "column": 1}]
    out = [{"severity": "error", "message": f"Sigma rule missing '{k}'", "line": None, "column": None}
           for k in ("title", "logsource", "detection") if k not in doc]
    det = doc.get("detection") if isinstance(doc.get("detection"), dict) else None
    if det is not None:
        cond = det.get("condition")
        if not cond:
            out.append({"severity": "error", "message": "Sigma detection has no condition", "line": None, "column": None})
        else:
            names = [k for k in det if k != "condition"]
            for tok in re.findall(r"[A-Za-z_][\w*]*", " ".join(cond if isinstance(cond, list) else [str(cond)])):
                if tok.lower() in _SIGMA_WORDS:
                    continue
                if "*" in tok:
                    if not any(re.fullmatch(tok.replace("*", ".*"), k) for k in names):
                        out.append({"severity": "error", "message": f"Condition pattern '{tok}' matches no selection", "line": None, "column": None})
                elif tok not in names:
                    out.append({"severity": "error", "message": f"Condition references undefined selection '{tok}'", "line": None, "column": None})
    return out


def lint_issues(platform: str, body: str, techniques=None) -> list[dict]:
    """Structured lint: [{severity: error|warning, message, line, column}]. Errors mean the query will not run as
    written (unbalanced quotes / brackets, empty pipes, invalid Sigma); warnings are dialect hints."""
    b = (body or "").strip("\n")
    if not b.strip():
        return [{"severity": "error", "message": "Query is empty", "line": 1, "column": 1}]
    issues = _scan(b, platform) if platform != "sigma" else []
    issues += _pipes(b, platform)
    if platform == "sigma":
        issues += _sigma(b)
    seen = {i["message"] for i in issues}
    for m in lint(platform, b, techniques):
        # The legacy checks overlap with the scan for quotes / brackets; keep only what the scan did not already say.
        if m.startswith("Unbalanced") and any(s.startswith(("Unterminated", "Unmatched", "'", "Invalid YAML")) for s in seen):
            continue
        if m.startswith("Sigma rule missing") and platform == "sigma":
            continue
        if m not in seen:
            issues.append({"severity": "error" if m.startswith(("Unbalanced", "AQL must", "ES|QL must")) else "warning",
                           "message": m, "line": None, "column": None})
    return issues
