# LOLBINs stands for Living-Off-the-Land Binaries.
•	These are legitimate Windows binaries or scripts that exist in the system by default (built-in tools).
•	Attackers abuse these binaries to carry out malicious activities without dropping malware, making detection harder.
# 🔍 Why They Matter in Threat Hunting:
•	Stealth: They blend into normal system activity.
•	No need for malware: Attackers can execute payloads without dropping files.
•	Examples:
•	certutil.exe – used for downloading payloads
•	mshta.exe – executes malicious HTML apps
•	rundll32.exe – runs DLLs with attacker-controlled logic
•	wmic.exe – performs system reconnaissance
•	powershell.exe – executes obfuscated scripts
•	regsvr32.exe – loads and executes DLLs.
# Why it’s dangerous:
•	Because they are legitimate tools, many security solutions don’t flag them as suspicious by default.
•	Attackers can hide their tracks, evade antivirus software, and use these for lateral movement, persistence, or data exfiltration.
Reference MITRE ATT&CK:
•	LOLBIN techniques are mainly under T1218 – System Binary Proxy Execution.

# LOLBINs Threat Hunting Workflow
1.	Identify Commonly Abused LOLBINs
	* * Examples: rundll32.exe, mshta.exe, wmic.exe, certutil.exe, regsvr32.exe, powershell.exe, cscript.exe, wscript.exe.
	These are legitimate Windows binaries often abused by attackers.
2.	Baseline Normal Usage
	Identify how these binaries are used in your environment (admins, scheduled tasks, security tools).
	Build an allow-list (e.g., signed scripts, known command-line arguments).
3.	Hunting Queries
to	Look for suspicious execution patterns such as:
	LOLBIN is executing from unusual directories.
	Execution with encoded commands (-EncodedCommand).
	Download activity (HTTP/S).
	Dropping or executing files from %TEMP%.
4.	Correlation & Enrichment
	Cross-check with threat intel feeds (e.g., MITRE ATT&CK T1218 sub-techniques).
	Look for parent-child process anomalies (e.g., winword.exe spawning rundll32.exe).
5.	Investigate & Respond to	Pivot into related telemetry: network traffic, file hashes, user logon info.
	Contain the endpoint if malicious activity is confirmed.
________________________________________
# 📊 Example KQL Queries
### 1. Hunt for Common LOLBINs
DeviceProcessEvents
| where FileName in~ ("rundll32.exe", "regsvr32.exe", "mshta.exe", "wmic.exe", "certutil.exe", "powershell.exe", "cscript.exe", "wscript.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
| order by Timestamp desc
________________________________________
## 2. Suspicious Use of rundll32.exe
DeviceProcessEvents
| where FileName =~ "rundll32.exe"
| where ProcessCommandLine has_any ("javascript:", ".js", "http", "url.dll", "shell32.dll,ShellExec_RunDLL")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
________________________________________
## 3. certutil.exe Download Activity
DeviceProcessEvents
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("-urlcache", "-split", "http", "https", "ftp")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
________________________________________
## 4. MSHTA Executing Remote Script
DeviceProcessEvents
| where FileName =~ "mshta.exe"
| where ProcessCommandLine has_any ("http", "https", ".hta", "vbscript:")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
________________________________________
## 5. LOLBIN Spawning From Office Process (Suspicious Parent-Child)
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "outlook.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
________________________________________
**👉 This way, you hunt by process + command-line context + parent process + network behavior.**
