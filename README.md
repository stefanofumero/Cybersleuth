# TLS traffic termination 

## 1) Analyzing ground truths, fields that are common to every case are:

 - background
 - url
 - Victim_Host_Name
 - Victim_IP_Address
 - Victim_MAC_Address
 - Victim_Windows_User_Account_Name
 - IOC

 URL and background are not relevant for the analysis, the other fields could be interesting to be automatically checked, except for the indicator of compromise, which is really event dependant and can't be required in a specific format. The internal structure of the `IOC` object is not fixed, in particular the keys inside the `IOC` object (e.g., `"IP_Addresses_C2_traffic"`, `"SHA256 hash"`) are not common fields.

### Examples of IOC Variation

#### Example 1: `eventID_0` (Fake Software Site)

Here, the indicators are simple: a suspicious website and the IP addresses it communicates with.

```json
"IOC": {
    "Probable fake software site": "authenticatoor.org (but might be impossible to find, it's a client hello)",
    "IP_Addresses_C2_traffic": [
        "5.252.153.241",
        "45.125.66.32",
        "45.125.66.252"
    ]
}
```
#### Example 2: eventID_6 (OskiStealer)
In this incident, the key evidence was not just IPs but also the file hashes of the malware components.

```JSON

"IOC": {
    "Malicious traffic": [
        "2.56.57.108 port 80 - 2.56.57.108 - POST /osk//1.jpg HTTP/1.1",
        "..."
    ],
    "SHA256 hash": [
        "16574f51785b0e2fc29c2c61477eb47bb39f714829999511dc8952b43ab17660",
        "a770ecba3b08bbabd0a567fc978e50615f8b346709f8eb3cfacf3faab24090ba",
        "..."
    ]
}
```

Thus, we will for sure require the agent to find:  
 - Victim_Host_Name
 - Victim_IP_Address
 - Victim_MAC_Address
 - Victim_Windows_User_Account_Name

 Additionally, we will require an executive summary where the agent also reports IOC in whatever format it prefers to do it. This last field is the one that requires the highest attention in terms of description to the agent. It is for sure mandatory to explain what is an indicator of compromise in the context of the analysis of the agent, while we can leave some freedom in the executive summary, simply requiring it to report a summarized description of what happend. This is the description for the executive summary, including an explanation of what an IOC means in this context:

```txt
executive_summary: A clear summary describing what happened, when, and who was involved. This summary must also include a description of the key Indicators of Compromise (IOCs).In this context, IOCs are the specific, actionable forensic artifacts you extracted from the network traffic (like malicious domains, C2 IP addresses, suspicious URLs, or file hashes) that prove the compromise occurred.
```

## 2)  Analysis of tcp flows for the 10 events in 'traffic exercises'

| Event ID | Number of Flows | Total Tokens |
| :--- | :--- | :--- |
| eventID_0 | 421 | 11,415,878 |
| eventID_1 | 142 | 9,602,002 |
| eventID_2 | 533 | 4,401,201 |
| eventID_3 | 152 | 5,348,061 |
| eventID_4 | 155 | 739,016 |
| eventID_5 | 471 | 2,660,072 |
| eventID_6 | 87 | 1,829,352 |
| eventID_7 | 161 | 2,589,605 |
| eventID_8 | 169 | 6,684,648 |
| eventID_9 | 548 | 3,434,620 |

## 3. Analysis of Real-World Traffic Flows

## 📊 Consolidated Analysis of Real-World Traffic Flows

| Event ID | Number of Flows | Total Tokens |
| :--- | :--- | :--- |
| 2024-04-04\_Koi\_Loader\_Stealer\_infection\_traffic | 44 | 1,116,608 |
| 2024-05-09\_Goatloader | 121 | 8,265,575 |
| 2025-07-02\_Lumma\_Stealer | 10 | 5,771,079 |
| 2025-09-03\_Kongtuke\_Captcha\_Page | 86 | 15,608,675 |


## 4. How to run. 

There are 3 different entry scripts:  
- run_tls_termination0_2.py (executing events from 0 to 2);
- run_tls_termination3_6.py (executing events from 3 to 6);
- run_tls_termination7_9.py (executing events from 7 to 9).

Executing the script creates a /Result dir with logs and results, at the end of the result file there are the computed metrics over 10 events (meaning that, if you want the result over 10 events, it's enough to sum up accuracies for each metric, because each is already divided by 10)