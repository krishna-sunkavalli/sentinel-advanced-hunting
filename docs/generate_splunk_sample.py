"""
Generates a sample Splunk export JSON that exactly matches the format expected
by the Microsoft Sentinel SIEM Migration experience.

Reference format from:
  https://github.com/microsoft/TechExcel-Sentinel-onboarding-and-migration-acceleration/blob/main/docs/resources/SplunkData.json

Format: top-level JSON array, each element:
  { "preview": false, "result": { ...all flat Splunk saved search fields... } }
Last element also has "lastrow": true.

Output: splunk_export_sample.json
"""

import json
import os

SPLUNK_SERVER = "SplunkWinVM"
APP = "SplunkEnterpriseSecuritySuite"


# ---------------------------------------------------------------------------
# Build a saved search dict with the fields Splunk's tojson/rename produces
# (matches the SPL: | table title,search,description,cron_schedule, ...)
# ---------------------------------------------------------------------------
def make_result(title, search, description, cron, earliest, severity="3",
                comparator="greater than", threshold="0", suppress_period="86400s",
                actions="notable,risk", annotations=None):
    annotations_str = json.dumps(annotations) if annotations else ""
    safe_title = title.replace(" ", "%20")
    return {
        "title": title,
        "search": search,
        "description": description,
        "cron_schedule": cron,
        "dispatch.earliest_time": earliest,
        "alert.severity": severity,
        "alert_comparator": comparator,
        "alert_threshold": threshold,
        "alert.suppress.period": suppress_period,
        "id": f"https://127.0.0.1:8089/servicesNS/nobody/{APP}/saved/searches/{safe_title}",
        "eai:acl.app": APP,
        "actions": actions,
        "action.correlationsearch.annotations": annotations_str,
        "action.correlationsearch.enabled": "1",
    }


def _UNUSED_make_result_full_fields_backup(title, search, description, cron, earliest, severity="3",
                comparator="greater than", threshold="0", suppress_period="86400s",
                actions="notable,risk", annotations=None):
    """Kept for reference only — not called."""
    annotations_str = json.dumps(annotations) if annotations else ""
    safe_title = title.replace(" ", "%20")
    return {
        "title": title,
        "search": search,
        "description": description,
        "action.email": "0",
        "action.email.reportServerEnabled": "0",
        "action.email.sendresults": "",
        "action.email.to": "",
        "action.populate_lookup": "0",
        "action.rss": "0",
        "action.script": "0",
        "action.summary_index": "0",
        "action.summary_index.force_realtime_schedule": "0",
        "actions": actions,
        "alert.digest_mode": "1",
        "alert.expires": "24h",
        "alert.managedBy": "",
        "alert.severity": severity,
        "alert.suppress": "",
        "alert.suppress.fields": "",
        "alert.suppress.group_name": "",
        "alert.suppress.period": suppress_period,
        "alert.track": "1",
        "alert_comparator": comparator,
        "alert_condition": "",
        "alert_threshold": threshold,
        "alert_type": "number of events",
        "allow_skew": "0",
        "author": "nobody",
        "auto_summarize": "0",
        "auto_summarize.command": (
            "| summarize override=partial timespan=$auto_summarize.timespan$ "
            "max_summary_size=$auto_summarize.max_summary_size$ "
            "max_summary_ratio=$auto_summarize.max_summary_ratio$ "
            "max_disabled_buckets=$auto_summarize.max_disabled_buckets$ "
            "max_time=$auto_summarize.max_time$ [ $search$ ]"
        ),
        "auto_summarize.cron_schedule": "*/10 * * * *",
        "auto_summarize.dispatch.earliest_time": "",
        "auto_summarize.dispatch.latest_time": "",
        "auto_summarize.dispatch.time_format": "%FT%T.%Q%:z",
        "auto_summarize.dispatch.ttl": "60",
        "auto_summarize.max_concurrent": "1",
        "auto_summarize.max_disabled_buckets": "2",
        "auto_summarize.max_summary_ratio": "0.1",
        "auto_summarize.max_summary_size": "52428800",
        "auto_summarize.max_time": "3600",
        "auto_summarize.suspend_period": "24h",
        "auto_summarize.timespan": "",
        "auto_summarize.workload_pool": "",
        "cron_schedule": cron,
        "defer_scheduled_searchable_idxc": "0",
        "disabled": "0",
        "dispatch.allow_partial_results": "1",
        "dispatch.auto_cancel": "0",
        "dispatch.auto_pause": "0",
        "dispatch.buckets": "0",
        "dispatch.earliest_time": earliest,
        "dispatch.index_earliest": "",
        "dispatch.index_latest": "",
        "dispatch.indexedRealtime": "",
        "dispatch.indexedRealtimeMinSpan": "",
        "dispatch.indexedRealtimeOffset": "",
        "dispatch.latest_time": "now",
        "dispatch.lookups": "1",
        "dispatch.max_count": "500000",
        "dispatch.max_time": "0",
        "dispatch.rate_limit_retry": "0",
        "dispatch.reduce_freq": "10",
        "dispatch.rt_backfill": "0",
        "dispatch.rt_maximum_span": "",
        "dispatch.sample_ratio": "1",
        "dispatch.spawn_process": "1",
        "dispatch.time_format": "%FT%T.%Q%:z",
        "dispatch.ttl": "2p",
        "dispatchAs": "owner",
        "display.events.fields": "[\"host\",\"source\",\"sourcetype\"]",
        "display.events.list.drilldown": "full",
        "display.events.list.wrap": "1",
        "display.events.maxLines": "5",
        "display.events.raw.drilldown": "full",
        "display.events.rowNumbers": "0",
        "display.events.table.drilldown": "1",
        "display.events.table.wrap": "1",
        "display.events.type": "list",
        "display.general.enablePreview": "1",
        "display.general.migratedFromViewState": "0",
        "display.general.timeRangePicker.show": "1",
        "display.general.type": "statistics",
        "display.page.search.mode": "smart",
        "display.page.search.patterns.sensitivity": "0.8",
        "display.page.search.showFields": "1",
        "display.page.search.tab": "statistics",
        "display.page.search.timeline.format": "compact",
        "display.page.search.timeline.scale": "linear",
        "display.statistics.drilldown": "row",
        "display.statistics.overlay": "none",
        "display.statistics.percentagesRow": "0",
        "display.statistics.rowNumbers": "0",
        "display.statistics.show": "1",
        "display.statistics.totalsRow": "0",
        "display.statistics.wrap": "1",
        "display.visualizations.chartHeight": "300",
        "display.visualizations.charting.axisLabelsX.majorLabelStyle.overflowMode": "ellipsisNone",
        "display.visualizations.charting.axisLabelsX.majorLabelStyle.rotation": "0",
        "display.visualizations.charting.axisLabelsX.majorUnit": "",
        "display.visualizations.charting.axisLabelsY.majorUnit": "",
        "display.visualizations.charting.axisLabelsY2.majorUnit": "",
        "display.visualizations.charting.axisTitleX.text": "",
        "display.visualizations.charting.axisTitleX.visibility": "visible",
        "display.visualizations.charting.axisTitleY.text": "",
        "display.visualizations.charting.axisTitleY.visibility": "visible",
        "display.visualizations.charting.axisTitleY2.text": "",
        "display.visualizations.charting.axisTitleY2.visibility": "visible",
        "display.visualizations.charting.axisX.abbreviation": "none",
        "display.visualizations.charting.axisX.maximumNumber": "",
        "display.visualizations.charting.axisX.minimumNumber": "",
        "display.visualizations.charting.axisX.scale": "linear",
        "display.visualizations.charting.axisY.abbreviation": "none",
        "display.visualizations.charting.axisY.maximumNumber": "",
        "display.visualizations.charting.axisY.minimumNumber": "",
        "display.visualizations.charting.axisY.scale": "linear",
        "display.visualizations.charting.axisY2.abbreviation": "none",
        "display.visualizations.charting.axisY2.enabled": "0",
        "display.visualizations.charting.axisY2.maximumNumber": "",
        "display.visualizations.charting.axisY2.minimumNumber": "",
        "display.visualizations.charting.axisY2.scale": "inherit",
        "display.visualizations.charting.chart": "column",
        "display.visualizations.charting.chart.bubbleMaximumSize": "50",
        "display.visualizations.charting.chart.bubbleMinimumSize": "10",
        "display.visualizations.charting.chart.bubbleSizeBy": "area",
        "display.visualizations.charting.chart.nullValueMode": "gaps",
        "display.visualizations.charting.chart.overlayFields": "",
        "display.visualizations.charting.chart.rangeValues": "",
        "display.visualizations.charting.chart.showDataLabels": "none",
        "display.visualizations.charting.chart.sliceCollapsingThreshold": "0.01",
        "display.visualizations.charting.chart.stackMode": "default",
        "display.visualizations.charting.chart.style": "shiny",
        "display.visualizations.charting.drilldown": "all",
        "display.visualizations.charting.fieldColors": "",
        "display.visualizations.charting.fieldDashStyles": "",
        "display.visualizations.charting.gaugeColors": "",
        "display.visualizations.charting.layout.splitSeries": "0",
        "display.visualizations.charting.layout.splitSeries.allowIndependentYRanges": "0",
        "display.visualizations.charting.legend.labelStyle.overflowMode": "ellipsisMiddle",
        "display.visualizations.charting.legend.mode": "standard",
        "display.visualizations.charting.legend.placement": "right",
        "display.visualizations.charting.lineWidth": "2",
        "display.visualizations.custom.drilldown": "all",
        "display.visualizations.custom.height": "",
        "display.visualizations.custom.type": "",
        "display.visualizations.mapHeight": "400",
        "display.visualizations.mapping.choroplethLayer.colorBins": "5",
        "display.visualizations.mapping.choroplethLayer.colorMode": "auto",
        "display.visualizations.mapping.choroplethLayer.maximumColor": "0xaf575a",
        "display.visualizations.mapping.choroplethLayer.minimumColor": "0x62b3b2",
        "display.visualizations.mapping.choroplethLayer.neutralPoint": "0",
        "display.visualizations.mapping.choroplethLayer.shapeOpacity": "0.75",
        "display.visualizations.mapping.choroplethLayer.showBorder": "1",
        "display.visualizations.mapping.data.maxClusters": "100",
        "display.visualizations.mapping.drilldown": "all",
        "display.visualizations.mapping.legend.placement": "bottomright",
        "display.visualizations.mapping.map.center": "(0,0)",
        "display.visualizations.mapping.map.panning": "1",
        "display.visualizations.mapping.map.scrollZoom": "0",
        "display.visualizations.mapping.map.zoom": "2",
        "display.visualizations.mapping.markerLayer.markerMaxSize": "50",
        "display.visualizations.mapping.markerLayer.markerMinSize": "10",
        "display.visualizations.mapping.markerLayer.markerOpacity": "0.8",
        "display.visualizations.mapping.showTiles": "1",
        "display.visualizations.mapping.tileLayer.maxZoom": "7",
        "display.visualizations.mapping.tileLayer.minZoom": "0",
        "display.visualizations.mapping.tileLayer.tileOpacity": "1",
        "display.visualizations.mapping.tileLayer.url": "",
        "display.visualizations.mapping.type": "marker",
        "display.visualizations.show": "1",
        "display.visualizations.singlevalue.afterLabel": "",
        "display.visualizations.singlevalue.beforeLabel": "",
        "display.visualizations.singlevalue.colorBy": "value",
        "display.visualizations.singlevalue.colorMode": "none",
        "display.visualizations.singlevalue.drilldown": "none",
        "display.visualizations.singlevalue.numberPrecision": "0",
        "display.visualizations.singlevalue.rangeColors": "[\"0x53a051\", \"0x0877a6\", \"0xf8be34\", \"0xf1813f\", \"0xdc4e41\"]",
        "display.visualizations.singlevalue.rangeValues": "[0,30,70,100]",
        "display.visualizations.singlevalue.showSparkline": "1",
        "display.visualizations.singlevalue.showTrendIndicator": "1",
        "display.visualizations.singlevalue.trendColorInterpretation": "standard",
        "display.visualizations.singlevalue.trendDisplayMode": "absolute",
        "display.visualizations.singlevalue.trendInterval": "",
        "display.visualizations.singlevalue.underLabel": "",
        "display.visualizations.singlevalue.unit": "",
        "display.visualizations.singlevalue.unitPosition": "after",
        "display.visualizations.singlevalue.useColors": "0",
        "display.visualizations.singlevalue.useThousandSeparators": "1",
        "display.visualizations.singlevalueHeight": "115",
        "display.visualizations.trellis.enabled": "0",
        "display.visualizations.trellis.scales.shared": "1",
        "display.visualizations.trellis.size": "medium",
        "display.visualizations.trellis.splitBy": "",
        "display.visualizations.type": "charting",
        "displayview": "",
        "durable.backfill_type": "auto",
        "durable.lag_time": "0",
        "durable.max_backfill_intervals": "0",
        "durable.track_time_type": "",
        "eai:acl.app": APP,
        "eai:acl.can_change_perms": "1",
        "eai:acl.can_list": "1",
        "eai:acl.can_share_app": "1",
        "eai:acl.can_share_global": "1",
        "eai:acl.can_share_user": "0",
        "eai:acl.can_write": "1",
        "eai:acl.modifiable": "1",
        "eai:acl.owner": "nobody",
        "eai:acl.perms.read": "*",
        "eai:acl.perms.write": "admin",
        "eai:acl.removable": "0",
        "eai:acl.sharing": "app",
        "embed.enabled": "0",
        "id": f"https://127.0.0.1:8089/servicesNS/nobody/{APP}/saved/searches/{safe_title}",
        "is_scheduled": "1",
        "is_visible": "1",
        "max_concurrent": "1",
        "next_scheduled_time": "",
        "precalculate_required_fields_for_alerts": "1",
        "published": "",
        "qualifiedSearch": "search " + search,
        "realtime_schedule": "1",
        "request.ui_dispatch_app": APP,
        "request.ui_dispatch_view": "search",
        "restart_on_searchpeer_add": "1",
        "run_n_times": "0",
        "run_on_startup": "0",
        "schedule_as": "auto",
        "schedule_priority": "default",
        "schedule_window": "0",
        "skip_scheduled_realtime_idxc": "0",
        "splunk_server": SPLUNK_SERVER,
        "updated": "1970-01-01T00:00:00+00:00",
        "vsid": "",
        "workload_pool": "",
        "action.correlationsearch.enabled": "1",
        "action.correlationsearch.annotations": annotations_str,
        "action.notable": "1",
        "action.notable.param.verbose": "0",
        "action.risk.forceCsvResults": "1",
        "action.risk.param.verbose": "0",
    }


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------
rules = [
    dict(
        title="Brute Force Access Behavior Detected",
        search=(
            "| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime "
            "from datamodel=Authentication.Authentication where Authentication.action=failure "
            "by Authentication.user, Authentication.dest "
            "| `drop_dm_object_name(Authentication)` | where count > 5 "
            "| `security_content_ctime(firstTime)` | `security_content_ctime(lastTime)` "
            "| `brute_force_filter`"
        ),
        description="Detects brute-force login attempts by counting failed authentication events per user and destination exceeding a threshold.",
        cron="*/5 * * * *",
        earliest="-5m",
        severity="3",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1110"], "kill_chain_phases": ["Exploitation"], "cis20": ["CIS 16"], "nist": ["PR.PT", "DE.CM"]},
    ),
    dict(
        title="High Number of Failed Authentications from Single IP",
        search=(
            "index=wineventlog EventCode=4625 "
            "| bucket span=5m _time "
            "| stats count by _time, src_ip "
            "| where count > 50 "
            "| `security_content_ctime(_time)` "
            "| `high_volume_failed_auth_filter`"
        ),
        description="Detects a high volume of Windows authentication failures from a single source IP, indicating password spray or brute force.",
        cron="*/5 * * * *",
        earliest="-5m",
        severity="3",
        suppress_period="3600s",
        annotations={"mitre_attack": ["T1110.003"], "kill_chain_phases": ["Exploitation"], "cis20": ["CIS 16"], "nist": ["PR.PT", "DE.CM"]},
    ),
    dict(
        title="OAuth Application Granted Broad Permissions by Admin",
        search=(
            "index=o365 sourcetype=o365:management:activity Operation=Consent "
            "| eval scopes=mvindex('ModifiedProperties{}.NewValue', 1) "
            "| search scopes IN (\"offline_access\", \"Mail.Read\", \"Files.ReadWrite.All\") "
            "| table _time, UserId, ClientIP, scopes "
            "| `oauth_app_broad_permissions_filter`"
        ),
        description="Detects when an administrator consents to OAuth application permissions allowing broad access such as offline_access or Mail.Read.",
        cron="0 * * * *",
        earliest="-1h",
        severity="2",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1528", "T1566.002"], "kill_chain_phases": ["Exploitation", "Installation"], "cis20": ["CIS 16"], "nist": ["PR.AC", "DE.CM"]},
    ),
    dict(
        title="Privileged Account Added to High Value Group",
        search=(
            "index=wineventlog EventCode=4728 OR EventCode=4732 OR EventCode=4756 "
            "| eval group_name=lower(group) "
            "| search group_name IN (\"domain admins\", \"enterprise admins\", \"schema admins\", \"administrators\") "
            "| table _time, src_user, user, group_name, dest "
            "| `privileged_group_modification_filter`"
        ),
        description="Detects when a user account is added to a high-value privileged group such as Domain Admins or Enterprise Admins.",
        cron="*/15 * * * *",
        earliest="-15m",
        severity="2",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1098", "T1078.002"], "kill_chain_phases": ["Actions on Objectives"], "cis20": ["CIS 16"], "nist": ["PR.AC", "DE.CM"]},
    ),
    dict(
        title="PowerShell Encoded Command Execution",
        search=(
            "| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime "
            "from datamodel=Endpoint.Processes "
            "where Processes.process_name=powershell.exe "
            "Processes.process IN (\"*-enc*\", \"*-EncodedCommand*\", \"*-ec *\") "
            "by Processes.user, Processes.dest, Processes.process "
            "| `drop_dm_object_name(Processes)` "
            "| `security_content_ctime(firstTime)` | `security_content_ctime(lastTime)` "
            "| `ps_filter`"
        ),
        description="Detects execution of PowerShell with encoded command arguments (-enc, -EncodedCommand), commonly used to evade script-block logging.",
        cron="*/5 * * * *",
        earliest="-5m",
        severity="3",
        suppress_period="3600s",
        annotations={"mitre_attack": ["T1059.001"], "kill_chain_phases": ["Exploitation", "Installation"], "cis20": ["CIS 8"], "nist": ["PR.PT", "DE.CM"]},
    ),
    dict(
        title="DNS Query Volume Anomaly - Potential Beaconing",
        search=(
            "index=network sourcetype=stream:dns "
            "| bucket span=1h _time "
            "| stats count dc(query) as unique_queries by src_ip, _time "
            "| eventstats avg(count) as avg_count stdev(count) as stdev_count by src_ip "
            "| eval zscore=abs((count-avg_count)/stdev_count) "
            "| where zscore > 3 AND count > 100 "
            "| `dns_beaconing_filter`"
        ),
        description="Detects anomalous DNS query volume from a single host using Z-score statistical analysis, indicating potential C2 beaconing or DNS tunneling.",
        cron="0 * * * *",
        earliest="-1h",
        severity="3",
        suppress_period="21600s",
        annotations={"mitre_attack": ["T1071.004", "T1568"], "kill_chain_phases": ["Command and Control"], "cis20": ["CIS 12", "CIS 13"], "nist": ["DE.CM", "DE.AE"]},
    ),
    dict(
        title="Suspicious Email Forwarding Rule Created",
        search=(
            "index=o365 sourcetype=o365:management:activity "
            "Operation IN (\"New-InboxRule\", \"Set-InboxRule\") "
            "| eval forward_to=mvindex('Parameters{}.Value', 1) "
            "| search forward_to!=null "
            "| table _time, UserId, forward_to, ClientIP "
            "| `email_forwarding_rule_filter`"
        ),
        description="Detects creation of inbox forwarding rules in Office 365 that redirect email to external addresses, a common BEC persistence technique.",
        cron="*/30 * * * *",
        earliest="-30m",
        severity="2",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1114.003"], "kill_chain_phases": ["Actions on Objectives"], "cis20": ["CIS 13"], "nist": ["PR.PT", "DE.CM"]},
    ),
    dict(
        title="SharePoint Mass File Download",
        search=(
            "index=o365 sourcetype=o365:management:activity Operation=FileDownloaded "
            "| bucket span=5m _time "
            "| stats count by _time, UserId, ClientIP "
            "| where count > 50 "
            "| `sharepoint_mass_download_filter`"
        ),
        description="Detects when a user downloads an unusually large number of files from SharePoint Online within a short timeframe, indicating potential data exfiltration.",
        cron="*/5 * * * *",
        earliest="-5m",
        severity="3",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1567.002", "T1213.002"], "kill_chain_phases": ["Actions on Objectives"], "cis20": ["CIS 13"], "nist": ["PR.DS", "DE.CM"]},
    ),
    dict(
        title="Impossible Travel - User Authentication from Distant Locations",
        search=(
            "index=o365 sourcetype=o365:management:activity Operation=UserLoggedIn "
            "| iplocation ClientIP "
            "| stats min(_time) as firstTime max(_time) as lastTime "
            "  values(ClientIP) as ips values(Country) as countries by UserId "
            "| where mvcount(countries) > 1 AND (lastTime-firstTime) < 10800 "
            "| `security_content_ctime(firstTime)` | `security_content_ctime(lastTime)` "
            "| `impossible_travel_filter`"
        ),
        description="Detects authentication events from geographically distant locations within a time window that would require physically impossible travel.",
        cron="*/30 * * * *",
        earliest="-30m",
        severity="2",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1078"], "kill_chain_phases": ["Exploitation"], "cis20": ["CIS 16"], "nist": ["DE.CM", "DE.AE"]},
    ),
    dict(
        title="MFA Fatigue - Multiple MFA Push Denials Followed by Success",
        search=(
            "index=azure sourcetype=azure:aad:signin "
            "| stats count(eval(match('Status.AdditionalDetails',\"MFA denied\"))) as denied_count "
            "  count(eval('Status.ErrorCode'=0)) as success_count "
            "  by UserPrincipalName, IPAddress, bin(_time, 1h) "
            "| where denied_count >= 5 AND success_count >= 1 "
            "| `mfa_fatigue_filter`"
        ),
        description="Detects MFA fatigue attacks where a threat actor sends repeated push notifications until the user accepts, then successfully authenticates.",
        cron="*/15 * * * *",
        earliest="-1h",
        severity="2",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1621"], "kill_chain_phases": ["Exploitation"], "cis20": ["CIS 16"], "nist": ["PR.AC", "DE.CM"]},
    ),
    dict(
        title="PIM Role Activation Outside Business Hours",
        search=(
            "index=azure sourcetype=azure:aad:audit "
            "OperationName=\"Add member to role completed (PIM activation)\" "
            "| eval hour=strftime(_time, \"%H\") | eval dow=strftime(_time, \"%w\") "
            "| where (hour < 7 OR hour > 19) OR dow=0 OR dow=6 "
            "| `pim_activation_filter`"
        ),
        description="Detects Privileged Identity Management role activations outside normal business hours or on weekends, which may indicate a compromised account.",
        cron="0 * * * *",
        earliest="-1h",
        severity="3",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1078.004", "T1548.005"], "kill_chain_phases": ["Privilege Escalation"], "cis20": ["CIS 16"], "nist": ["PR.AC", "DE.CM"]},
    ),
    dict(
        title="Service Principal Credential Added",
        search=(
            "index=azure sourcetype=azure:aad:audit "
            "OperationName IN (\"Add service principal credentials\", "
            "\"Update application - Certificates and secrets management\") "
            "| where Result=\"success\" "
            "| table _time, InitiatedBy.user.userPrincipalName, TargetResources{}.displayName "
            "| `service_principal_cred_filter`"
        ),
        description="Detects when new credentials are added to an Entra ID service principal or application registration, a technique used to maintain persistent access.",
        cron="*/15 * * * *",
        earliest="-15m",
        severity="2",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1098.001", "T1550.001"], "kill_chain_phases": ["Persistence"], "cis20": ["CIS 16"], "nist": ["PR.AC", "DE.CM"]},
    ),
    dict(
        title="Lateral Movement via SMB - Admin Share Access",
        search=(
            "index=wineventlog EventCode=5140 "
            "ShareName IN (\"\\\\\\\\*\\\\ADMIN$\", \"\\\\\\\\*\\\\C$\", \"\\\\\\\\*\\\\IPC$\") "
            "| stats count dc(Computer) as dest_count by SubjectUserName, IpAddress "
            "| where dest_count > 3 "
            "| `smb_lateral_movement_filter`"
        ),
        description="Detects lateral movement via SMB administrative shares. Accessing multiple hosts via admin shares in a short period indicates credential-based lateral movement.",
        cron="*/15 * * * *",
        earliest="-15m",
        severity="2",
        suppress_period="86400s",
        annotations={"mitre_attack": ["T1021.002"], "kill_chain_phases": ["Lateral Movement"], "cis20": ["CIS 14"], "nist": ["DE.CM", "DE.AE"]},
    ),
    dict(
        title="Ransomware Precursor - Mass File Rename or Extension Change",
        search=(
            "| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime "
            "from datamodel=Endpoint.Filesystem where Filesystem.action=modified "
            "by Filesystem.user, Filesystem.dest, Filesystem.file_name "
            "| `drop_dm_object_name(Filesystem)` "
            "| eval extension=replace(file_name, \".*\\\\.\", \"\") "
            "| stats dc(extension) as ext_count count by user, dest, firstTime, lastTime "
            "| where ext_count > 5 AND count > 50 "
            "| `security_content_ctime(firstTime)` "
            "| `ransomware_filter`"
        ),
        description="Detects potential ransomware activity by identifying hosts where files with diverse extensions are rapidly modified, characteristic of encryption operations.",
        cron="*/5 * * * *",
        earliest="-5m",
        severity="1",
        suppress_period="3600s",
        annotations={"mitre_attack": ["T1486", "T1490"], "kill_chain_phases": ["Actions on Objectives"], "cis20": ["CIS 8", "CIS 10"], "nist": ["PR.DS", "DE.CM"]},
    ),
]

# ---------------------------------------------------------------------------
# Build the output array
# ---------------------------------------------------------------------------
output = []
for i, r in enumerate(rules):
    entry = {"preview": False}
    if i == len(rules) - 1:
        entry["lastrow"] = True
    saved_search = make_result(
        title=r["title"],
        search=r["search"],
        description=r["description"],
        cron=r["cron"],
        earliest=r["earliest"],
        severity=r["severity"],
        suppress_period=r["suppress_period"],
        annotations=r["annotations"],
    )
    # Portal expects result.alertrules = JSON string of the saved search
    # (output of Splunk's: | tojson | rename _raw as alertrules)
    entry["result"] = {"alertrules": json.dumps(saved_search, separators=(",", ":"))}
    output.append(entry)

out_path = os.path.join(os.path.dirname(__file__), "splunk_export_sample.json")
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(output, fh, indent=2)

print(f"Created: {out_path}")
print(f"  Rules: {len(output)}")
print(f"  Top-level type: {type(output).__name__}")
print(f"  First entry keys: {list(output[0].keys())}")
print(f"  Last entry has lastrow: {'lastrow' in output[-1]}")
