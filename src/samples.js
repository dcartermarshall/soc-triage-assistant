const SAMPLES = [
  `[2025-11-14 03:47:22 UTC] ALERT_ID=SIEM-7821 RULE=Brute_Force_SSH SEVERITY=HIGH
Source IP: 185.220.101.47 (TOR Exit Node)
Destination: 10.4.2.18:22 (linux-prod-03.internal)
Attempts: 847 failed authentications in 4 minutes
User Targets: root, admin, ubuntu, svc_backup
Event Type: Authentication Failure Storm
Geo: Netherlands, AS208460 SSTHOSTINGS
Threshold: 50/min | Triggered: 847/min
Correlated Rule: Impossible_Travel_Login (same host 2h prior from Kansas City)`,

  `[2025-11-14 08:12:05 UTC] ALERT_ID=SIEM-7834 RULE=Ransomware_Behavior SEVERITY=CRITICAL
Host: DESKTOP-HW7KL2 (hr-workstation-07)
User: j.morrison (HR Director)
Process: svchost.exe spawning cmd.exe -> powershell.exe -enc <base64>
File Activity: 2,847 files renamed to .encrypted in C:\\Users\\jmorrison\\Documents
Shadow Copy Delete: vssadmin delete shadows /all /quiet (EXECUTED)
Outbound C2: 192.168.1.47 -> 91.108.56.181:443 (Encrypted)
Parent Process: outlook.exe (email attachment vector suspected)
Registry: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run modified`,

  `[2025-11-14 11:33:41 UTC] ALERT_ID=SIEM-7856 RULE=Data_Exfiltration SEVERITY=HIGH
Source: db-server-02.internal (10.0.3.45)
Destination: 104.21.87.235 (Cloudflare CDN - flagged)
Data Volume: 4.7GB transferred in 22 minutes (baseline: 50MB/hr)
User: svc_reporting (service account)
Process: python3 (script: /tmp/.hidden/exfil.py)
DNS Queries: data-backup-cdn.com, cloudupload-secure.net (newly registered domains)
Prior Alert: Privilege Escalation on same host 45 minutes prior`,

  `[2025-11-14 14:08:17 UTC] ALERT_ID=SIEM-7901 RULE=Lateral_Movement SEVERITY=MEDIUM
Source: WORKSTATION-04 (10.1.2.45)
Destination: Multiple internal hosts (10.1.2.*, 10.0.3.*, 10.4.2.*)
Protocol: SMB/445, WMI/135
User: svc_deploy (service account, normally single-host)
Activity: Enumerate network shares, PsExec-like execution on 7 hosts
Tool Signature: Mimikatz credential dump detected (lsass access)
Time: Business hours, normal user activity concurrent`
];

function getRandomSample() {
  return SAMPLES[Math.floor(Math.random() * SAMPLES.length)];
}
