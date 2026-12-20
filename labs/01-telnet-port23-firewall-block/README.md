# Investigating a Blocked Telnet (TCP/23) Connection: Windows Firewall Rule Conflict

**Type:** Home-lab exercise (SOC L1 practice) · **Dates:** 26 Nov 2026 (firewall investigation), 28 Nov 2026 (Wireshark retest)

> This is a lab exercise in my own isolated environment, not a real security incident. The root cause is a misconfiguration, not an attack.

## Summary

A TCP connection from Linux (WSL) to port 23 on the Windows host ended in a **timeout**. The investigation showed that an enabled **Block** rule (`Lab Block SSH and Telnet`) took precedence over an existing **Allow** rule (`LAB Allow 23`) and silently dropped the packets. After the Block rule was disabled, the connection succeeded. The result was confirmed at packet level with Wireshark.

## Environment

- **Host:** Windows, IP 192.168.43.5
- **Test client:** WSL Ubuntu (`nc` / netcat)
- **Service:** test listener on port 23 created with a PowerShell `TcpListener`
- **Evidence sources:** `pfirewall.log`, `netstat -ano`, `Get-NetFirewallRule`, Wireshark

![Listener running on port 23](images/fig1-listener.png)
*Figure 1. The test listener is in LISTENING state on port 23 (PID 4972). The port is open, so the connection result depends on the firewall.*

## Timeline and evidence

| Step | Action | Result |
| --- | --- | --- |
| 1 | `nc -zv -w 3 192.168.43.5 23` (Block rule enabled) | timed out |
| 2 | Firewall log analysis | `DROP TCP 192.168.43.5 → 192.168.43.5`, dst-port 23, flag S, RECEIVE, PID 4972 |
| 3 | `Get-NetFirewallRule` | `Lab Block SSH and Telnet`: Inbound, Block, Enabled=True |
| 4 | Block rule disabled, `nc` repeated | succeeded |
| 5 | Firewall log analysis | `ALLOW TCP ... dst-port 23, RECEIVE` |

**Key observations**

- With the Block rule enabled the connection timed out (Figure 2). Both the Block and the Allow rule were enabled at the same time (Figure 3).
- Repeated DROP lines with the same source port and sequence number were retransmits of a single SYN packet (the client retried because it got no reply).
- The PID in the firewall log matched the PID of the listener in `netstat`, so the packet was addressed to the intended process.
- DROP lines for UDP 137 were NetBIOS broadcast noise unrelated to this event.

![Connection timed out with DROP entries in the log](images/fig2-timeout-drop.png)
*Figure 2. Connection timed out while the Block rule was enabled. The log shows DROP entries for port 23 (flag S = SYN) with the same source port repeated: retransmits of one SYN. The firewall dropped the packet silently.*

## Root cause

When both an Allow and a Block rule are enabled for the same port, Windows Firewall applies the **Block** rule. `LAB Allow 23` existed, but `Lab Block SSH and Telnet` still blocked inbound connections to port 23.

![Both rules enabled](images/fig3-rules.png)
*Figure 3. Both rules are enabled: `Lab Block SSH and Telnet` (Block) and `LAB Allow 23` (Allow). The Block rule wins.*

## Fix

The `Lab Block SSH and Telnet` rule was disabled temporarily (`Disable-NetFirewallRule`). The connection then succeeded and an ALLOW entry appeared in the log. The rule is meant to be re-enabled after the exercise.

![Connection succeeded after disabling the Block rule](images/fig4-succeeded.png)
*Figure 4. After the Block rule was disabled the connection succeeded, confirming it as the cause.*

![ALLOW entry in the firewall log](images/fig5-allow-log.png)
*Figure 5. After the fix the log shows an ALLOW entry for the same port. The PID matches the listener PID in `netstat`.*

## Timeout vs. refused vs. succeeded

- **timeout:** no reply at all. The firewall dropped the packet silently (DROP in the log).
- **refused:** the host replied, but the port is closed (RST). A closed local port on Linux (127.0.0.1:9999) produced this result.
- **succeeded:** the port is open and the firewall allowed the connection (ALLOW in the log).

Note: a timeout was also observed on Windows with the Block rule disabled and no listener running. The exact reason (possibly that Windows Firewall does not answer for a closed port) was **not conclusively proven** in this exercise.

![Refused vs timeout](images/fig6-refused-vs-timeout.png)
*Figure 6. For comparison: a closed port on Linux returns "Connection refused" (RST received). With a packet dropped by the firewall there is no reply at all (timeout).*

## Packet-level validation with Wireshark

I checked the firewall log results at packet level to confirm what the DROP and ALLOW entries correspond to on the network. (Frame size check: 74-byte frame − 14-byte Ethernet header = 60-byte IP packet.)

**Block rule enabled:** Wireshark shows one SYN and two retransmits (about 1 second apart) and no SYN-ACK. This matches the three DROP lines in the firewall log by sequence number (511458531), window (64240), IP packet length (60) and port (23).

![SYN with two retransmits](images/fig7-syn-retransmits.png)
*Figure 7. Block rule enabled: a SYN and its two retransmits (about 1 s apart), no SYN-ACK. The server did not answer because the firewall dropped the packet.*

This shows that the SYN was sent, no SYN-ACK came back, and the client retried after about one second. Wireshark captures the packet before the firewall decision, so the SYN is visible while the missing reply shows that the firewall dropped it.

**Block rule disabled:** Wireshark shows a full TCP handshake (SYN → SYN-ACK → ACK) and a clean close with FIN/ACK. The matching ALLOW line in the log was identified by port (23), listener PID (10588) and time, because ALLOW lines contain no sequence number.

![Full three-way handshake](images/fig8-handshake.png)
*Figure 8. Block rule disabled: SYN → SYN-ACK → ACK, then a clean close with FIN/ACK. This matches the ALLOW entry in the firewall log.*

Additional observations:

- No data exchange (Len=0), because `nc -z` only checks the port.
- No RST: the connection was closed cleanly (FIN), not by an error.
- All packets fall within a single millisecond (12:42:57.112 to .113) because both endpoints are on the same machine.

**Correlation (Wireshark and firewall log):** sequence number, window (64240) and port (23) are identical in both sources. The chance of a 32-bit sequence number matching by coincidence is very low, which strongly indicates the same packet.

![Wireshark and firewall log comparison](images/fig9-correlation.png)
*Figure 9. The same packet in two sources: the SYN in Wireshark and the DROP line in the firewall log match by sequence number (511458531), window (64240) and port (23). The source address (172.25.222.135:48836 vs 192.168.43.5:9854) and the time (~7 s) differ.*

## Limitations and open questions

- In both tests the source IP/port in the firewall log differs from what Wireshark shows, and the log timestamp is consistently about 7 seconds later than Wireshark. **The cause was not determined.**
- The reason for the timeout with the Block rule disabled and no listener running was not proven (see above).

## Recommendations

1. When troubleshooting firewall rules, look for **Block** rules first.
2. Keep firewall logging enabled (both allowed and blocked connections).
3. Correlate the firewall log, `netstat` PID and the connection result together.
4. Avoid unencrypted protocols such as Telnet; use SSH instead.

## Tools used

PowerShell (`Get-NetFirewallRule`, `Set-NetFirewallProfile`, `Select-String`, `Disable-NetFirewallRule`), `netstat`, netcat (`nc`), Windows Firewall log, Wireshark

## Skills demonstrated

Firewall log analysis, TCP handshake and retransmit analysis in Wireshark, cross-source evidence correlation, root-cause analysis, and writing up findings including what is still unexplained.
