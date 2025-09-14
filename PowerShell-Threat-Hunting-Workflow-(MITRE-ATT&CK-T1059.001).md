# Step 1 – Initial Hunt (Find Suspicious PowerShell)
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "powershell.exe"
| extend CommandLineLower = tolower(ProcessCommandLine)
| where 
    CommandLineLower contains "-enc"
    or CommandLineLower contains "invoke-expression"
    or CommandLineLower contains "iex"
    or CommandLineLower contains "invoke-webrequest"
    or CommandLineLower contains "downloadstring"
    or CommandLineLower contains "-nop"
    or CommandLineLower contains "-w hidden"
    or CommandLineLower matches regex "[A-Za-z0-9+/=]{100,}"  // base64 payloads
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessParentFileName, FileName, ProcessCommandLine, FolderPath
| order by Timestamp desc

# Step 2 – Investigate Parent Process
•	Was PowerShell spawned by legitimate apps (explorer.exe, svchost.exe) or suspicious ones (Word, Excel, Outlook)?
DeviceProcessEvents
| where InitiatingProcessId == <ParentProcessId>
| project Timestamp, DeviceName, FileName, ProcessCommandLine
👉 If PowerShell was launched from winword.exe with a macro → likely phishing.

# Step 3 – Check Child Processes
•	Look for tools executed by PowerShell (e.g., certutil, rundll32, mshta, net.exe, whoami).
•	Example pivot:
DeviceProcessEvents
| where InitiatingProcessId == <SuspiciousPowerShellProcessId>
| project Timestamp, DeviceName, FileName, ProcessCommandLine
👉 If PowerShell drops/executes binaries, that’s malicious activity.
Step 4 – Look for Network Connections
•	Check if the PowerShell made outbound HTTP/HTTPS calls (C2 communication, payload download).
DeviceNetworkEvents
| where InitiatingProcessFileName == "powershell.exe"
| project Timestamp, DeviceName, RemoteIP, RemoteUrl, InitiatingProcessCommandLine
👉 Suspicious if connecting to unknown domains/IPs.
# Step 5 – Decode Base64 Payloads
If you see -EncodedCommand, extract and decode it.
•	Example:
[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String("<Base64StringHere>"))
👉 Reveals hidden script content.
## Step 6 – Correlate with MITRE ATT&CK
•	T1059.001 → Execution: PowerShell
•	T1105 → Ingress Tool Transfer (if downloading files)
•	T1057 → Process Discovery (if running system enumeration)
•	T1027 → Obfuscated Files/Scripts
# Step 7 – Incident Response Actions
If confirmed malicious:
•	Kill the suspicious PowerShell process.
•	Isolate the host from the network.
•	Collect full command-line + scripts for forensic analysis.
•	Block IOCs (hashes, URLs, IPs) in security tools.
•	Search environment-wide for similar activity.
•	✅ How to use in an interview:
### When asked “How do you hunt PowerShell abuse?” → You can confidently say:
•	“I first query for suspicious PowerShell executions (like -EncodedCommand, IEX, or Invoke-WebRequest) using KQL. Then I pivot to check the parent process (to see if it came from Office apps → phishing) and child processes (like certutil/rundll32). Next, I review network events to identify C2 traffic. If I see Base64-encoded payloads, I decode them to analyze intent. Finally, I map findings to MITRE ATT&CK techniques (T1059.001, T1105, etc.) and escalate with containment actions like host isolation, IOC blocking, and forensic collection.”
