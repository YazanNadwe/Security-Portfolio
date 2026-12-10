### 2. Custom Wazuh Detection Rule
A custom high-severity detection rule (ID: 100510, Level: 12) was authored in /var/ossec/etc/rules/local_rules.xml to inspect Sysmon Event ID 22 logs (if_sid: 61650) and alert whenever an endpoint queries the shadowed subdomain:

<group name="sysmon,dns_shadowing,">
  <rule id="100510" level="12">
    <if_sid>61650</if_sid>
    <field name="win.eventdata.queryName" type="pcre2">v9a7j4c59\.lab\.local</field>
    <description>Possible Domain Shadowing: Suspicious DNS query for $(win.eventdata.queryName) by $(win.eventdata.image)</description>
    <mitre>
      <id>T1584.001</id>
    </mitre>
  </rule>
</group>
### 3. SIEM Alert Verification
Immediately upon querying v9a7j4c59.lab.local from DESKTOP-I9QMDH9, Wazuh triggered a Level 12 alert capturing the initiating binary (powershell.exe), queried domain (v9a7j4c59.lab.local), resolved C2 IP (192.168.239.129), and MITRE ATT&CK mapping (T1584.001).

![Wazuh Alert Dashboard](05-wazuh-alert-events.png)

![Wazuh Document Details](06-wazuh-document-details.png)

---

## Phase 3: Incident Response & Enrichment (TheHive & Cortex)

### 1. Alert Triage & Case Creation
The Wazuh alert was forwarded to TheHive and escalated into Case #87 (Domain Shadowing Attack - v9a7j4c59.lab.local) with Severity: High and TLP:AMBER.

| Incoming Alert Queue in TheHive | Case #87 Investigation Overview |
| :---: | :---: |
| ![TheHive Alerts](07-thehive-alert-queue.png) | ![TheHive Case Overview](08-thehive-case-overview.png) |

### 2. MITRE ATT&CK TTP Mapping
The incident was mapped in TheHive's TTPs tab to **Resource Development -> Compromise Infrastructure: Domains (T1584.001)** to document the adversary's DNS staging technique.

| TTP Mapping (T1584.001) | MITRE ATT&CK Technique Preview |
| :---: | :---: |
| ![TheHive TTPs](09-thehive-ttps.png) | ![TheHive TTP Preview](10-thehive-ttp-preview.png) |

### 3. Observable Extraction & Cortex Enrichment
Two Indicators of Compromise (Observables) were added, flagged as **IOC and Sighted, and enriched via Cortex** (VirusTotal_GetReport_3_1):
- Domain: v9a7j4c59.lab.local (Tags: domain-shadowing, malicious-subdomain, dns)
- IP Address: 192.168.239.129 (Tags: c2-server, attacker-ip)

![TheHive Observables List](11-thehive-observables.png)

| IP Observable Enrichment (192.168.239.129) | Domain Observable Enrichment (v9a7j4c59.lab.local) |
| :---: | :---: |
| ![IP Observable](12-thehive-observable-ip.png) | ![Domain Observable](13-thehive-observable-domain.png) |

### 4. Case Closure & Verdict
- Classification: True Positive
- Impact Assessment: No Impact — Detection occurred at the DNS resolution and payload-fetch stage prior to script execution, enabling containment before host compromise.

---

## Remediation & Defensive Recommendations
1. DNS & Registrar Security: Enforce Multi-Factor Authentication (MFA) and registrar lock on domain registrar accounts, and audit DNS zone modification logs regularly for unauthorized subdomains.
2. Network Containment & DNS Sinkholing: Block outbound connections to 192.168.239.129 at the perimeter firewall and sinkhole v9a7j4c59.lab.local on internal DNS servers.
3. PowerShell Hardening: Enable PowerShell Script Block Logging (Event ID 4104) and Constrained Language Mode to restrict unauthorized web requests and in-memory script execution.
