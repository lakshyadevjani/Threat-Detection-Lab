# Detection rules and investigation walkthrough

All sample events use RFC 5737 documentation-only IP addresses and fictional .example names. No packets are sent to those sources.

| Rule | Initial priority | Evidence | ATT&CK hypothesis |
| --- | --- | --- | --- |
| auth-failure | Low | Failed password/login/authentication, invalid user | None for single failure |
| auth-failure correlated | High | At least five matching events from one source in the preceding five minutes | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) |
| brute-force-reported | High | Explicit reported brute-force attempt | T1110 |
| malware-detection | High | Explicit malware detection/block/quarantine | Not enough detail |
| ransomware-encryption | High | Explicit ransomware encryption attempt or block | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) |
| suspicious-dns | Medium | Explicit suspicious, malicious or blocked DNS indicator | Not mapped from DNS alone |
| phishing-report | Medium | Explicit phishing detection/block/report | [T1566 Phishing](https://attack.mitre.org/techniques/T1566/) |
| exploit-attempt | High | Explicit attempted exploitation | Not mapped without context |
| unclassified | Informational | No explicit matching rule | None |

A mapping is a hypothesis about a reported event, not confirmation of adversary behavior.

## Demo investigation

1. Open the demo and select the repeated authentication failures record for the fictional source 192.0.2.45.
2. Compare its evidence, count, related source timeline and timestamp with the single failed login events.
3. Filter by severity and status. Notice normal SSH, DNS and patch activity remain informational.
4. Mark the event Investigating and save a hypothetical review note. Return to the queue and observe the status and history.
5. Reset the demo to restore the original fixture. Live API reviews use a bounded MongoDB review history and optimistic version checking.

## Known limits

The rules intentionally favor clear indicators rather than classify every possible phrasing. False positives and false negatives remain possible. A repeated failure might reflect a forgotten password or shared NAT. Correlation uses source equality and receipt timestamps, not synchronized endpoint timestamps or per-account grouping. The lab does not automatically block or resolve any event. Inspect source-log quality and authorized context before treating a record as an incident.
