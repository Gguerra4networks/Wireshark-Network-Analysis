# Wireshark-Network-Analysis
A hands-on lab demonstrating the capture of live network traffic, apply filters, read TCP handshakes, DNS queries and follow TCP streams
[README.md](https://github.com/user-attachments/files/28819454/README.md)
# Lab 2 — Wireshark & Network Analysis

![Certification](https://img.shields.io/badge/CompTIA-Network%2B-blue) ![Certification](https://img.shields.io/badge/CompTIA-Security%2B-blue) ![Certification](https://img.shields.io/badge/CompTIA-CySA%2B-blue) ![Cost](https://img.shields.io/badge/Cost-%240-brightgreen) ![Duration](https://img.shields.io/badge/Duration-2--4%20hours-yellow) ![Tool](https://img.shields.io/badge/Tool-Wireshark-1679A7)

**Stack:** Wireshark · Local Machine or Azure VM · Network Analysis  
**Roles:** Network Engineer · SOC Analyst · Cloud Security Engineer · Incident Responder · Help Desk

---

## About this lab

Every IT and security professional eventually needs to answer the question: *what is actually happening on this network?* Wireshark lets you see every packet in real time — DNS queries, TCP connections, HTTP requests, and credentials sent in cleartext.

This lab teaches you to read network traffic the way experienced analysts do. The mental model you build here transfers directly to reading cloud flow logs in Azure Network Watcher, VPC flow logs in AWS, and triage views in Microsoft Sentinel.

---

## Architecture — How Wireshark captures traffic

```
  ┌────────────────────┐        raw network packets        ┌──────────────────────┐
  │    Your Machine    │ ◄────────────────────────────────► │  Internet / Server   │
  │  Ethernet/Wi-Fi NIC│                                   │  DNS · HTTP · HTTPS  │
  └────────┬───────────┘                                   └──────────────────────┘
           │ captures all frames
           ▼
  ┌─────────────────────────────────────────────┐
  │              Wireshark                       │
  │     Capture engine · WinPcap / Npcap         │
  └──────────┬──────────────┬───────────────────┘
             │              │              │
             ▼              ▼              ▼
  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐
  │ DNS analysis │  │TCP handshake │  │ HTTP streams │
  │Query vs resp.│  │SYN·SYN-ACK·  │  │Follow TCP    │
  │              │  │ACK           │  │stream        │
  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘
         │                 │                  │
         └─────────────────▼──────────────────┘
                 ┌──────────────────────┐
                 │  Display filters     │
                 │  + export            │
                 │  ip.addr · dns ·     │
                 │  http.request        │
                 └──────────────────────┘
```

**How the flow works:**  
Your network interface card (NIC) sends and receives raw frames. Wireshark sits between the NIC and the OS using Npcap (Windows) or libpcap (macOS/Linux) to capture a copy of every frame passing through. Those frames feed into three primary analysis workflows — DNS, TCP, and HTTP — all of which can be sliced at any time using display filters and exported as `.pcapng` files for evidence or further analysis.

---

<img width="666" height="380" alt="Screenshot WireShark Lab2" src="https://github.com/user-attachments/assets/e299b205-6886-41ad-9553-2b94c570bad5" />


## What you will be able to do after completing this lab

| Skill | Real-world application |
|---|---|
| Capture and filter live traffic | Run a live capture on any interface and use display filters to isolate the packets that matter out of millions |
| Read a TCP three-way handshake | Identify SYN, SYN-ACK, and ACK — and know immediately whether a connection succeeded or was refused |
| Trace DNS lookups | See exactly what domain your machine asked for, what server it asked, and what IP address came back — the invisible step before every connection |
| Spot cleartext credentials in HTTP | See with your own eyes why HTTPS matters — extract a username and password from an unencrypted POST request |
| Follow and reconstruct TCP streams | Reassemble a full conversation between two hosts from individual packets — the core technique in incident investigation |

---

<img width="1024" height="559" alt="TCP THREE-WAY HANDSHAKE BLOCK" src="https://github.com/user-attachments/assets/ca81ee38-a3ff-456b-b0d9-f29369c743a3" />





## Prerequisites

- A Windows, macOS, or Linux machine (physical or VM)
- Admin/sudo rights to install software and capture packets
- No prior Wireshark experience required

---

## Key concepts

Read these before starting. They will make every step in the lab make sense.

### What is a packet?
A packet is a small unit of data that travels across a network. Data is broken into hundreds or thousands of packets, each with a header (source IP, destination IP, port) and a payload (the actual data). Packets travel independently and are reassembled at the destination. Wireshark captures and shows you each individual packet.

### What is a network protocol?
A protocol is a set of rules defining how data is formatted and transmitted. DNS translates domain names to IPs. HTTP transfers web content. TCP ensures reliable delivery. ICMP handles ping and diagnostics. Each has its own port number and packet structure.

<img width="1024" height="559" alt="Common Port and Protocols" src="https://github.com/user-attachments/assets/6bef7eb3-3a8b-4904-8140-e31e2092bdc9" />




### What is the TCP three-way handshake?
Before two computers can exchange data, they perform a three-step connection setup:

```
Client           Server
  │── SYN ──────────►│   "I want to connect"
  │◄─ SYN-ACK ───────│   "Got it — connection accepted"
  │── ACK ──────────►│   "Confirmed — sending data now"
```

If you see a SYN with no SYN-ACK following it, the connection was refused or the server is unreachable. A RST packet means the connection was forcibly closed.

### What is DNS?
DNS translates human-readable domain names (`google.com`) into IP addresses (`142.250.80.46`). It happens invisibly before every website visit, API call, and email. When DNS breaks, nothing works — users cannot reach websites, apps cannot connect to databases, email cannot be delivered.

### What is HTTP vs HTTPS?
HTTP is unencrypted — anyone on the network path can read every request and response, including login credentials. HTTPS adds TLS encryption so the payload is unreadable in transit. This lab demonstrates exactly why HTTPS is mandatory for anything handling sensitive data.

### What is promiscuous mode?
By default, a NIC only captures packets addressed to your machine. In promiscuous mode it captures every packet on the segment. Wireshark enables this automatically. On switched networks you primarily see your own traffic plus broadcast traffic.

---

## Step 1 — Install Wireshark

Wireshark is completely free and open source. No account, no trial, no licence.

**Download:** [wireshark.org/download.html](https://www.wireshark.org/download.html)

| OS | Package | Notes |
|---|---|---|
| Windows | Windows x64 Installer (.exe) | Accept all defaults. Install **Npcap** when prompted — required for packet capture |
| macOS | macOS Arm or Intel (.dmg) | If prompted about ChmodBPF, allow it — grants permission to access network interfaces |
| Linux | Package manager | `sudo apt install wireshark` (Ubuntu/Debian) |

```bash
# Linux only — add yourself to the wireshark group so you can capture without root
sudo usermod -aG wireshark $USER
# Log out and back in, then verify:
wireshark --version
```

---

## Step 2 — Your first capture

1. Open Wireshark. The welcome screen shows all network interfaces with live traffic graphs.
2. Double-click your active interface — the one with the most activity in the wave graph (usually **Wi-Fi** or **Ethernet**).
3. Wireshark starts capturing immediately. Packets appear in the list in real time.
4. Open a browser and navigate to any website.
5. After 30 seconds, click the **red square** Stop button in the toolbar.

You now have a capture in memory containing every frame that passed through your interface. The volume is intentionally overwhelming — this is exactly why display filters exist.

---

## Step 3 — Essential display filters

Type a filter into the filter bar at the top of the window and press **Enter**. The packet list updates instantly.

> **Display filters vs capture filters:**  
> *Capture filters* limit what gets recorded. *Display filters* limit what you see without discarding anything. Always use display filters for this lab — they let you inspect the same capture through different lenses without re-capturing.

| Filter | What it shows |
|---|---|
| `dns` | All DNS queries and responses |
| `http` | Unencrypted HTTP traffic only |
| `tcp` | All TCP traffic |
| `tcp.flags.syn == 1` | TCP SYN packets — connection attempts |
| `tcp.flags.reset == 1` | TCP RST packets — connection resets or refusals |
| `icmp` | All ICMP traffic including ping |
| `ip.addr == 192.168.1.1` | All traffic to or from a specific IP |
| `ip.src == 10.0.0.5` | Traffic from a specific source IP only |
| `tcp.port == 443` | All HTTPS traffic |
| `http.request` | HTTP GET and POST requests only |

---

## Step 4 — Guided exercises

Work through each exercise in order. Each one builds on the previous and teaches a technique used in real-world network analysis.

---

### Exercise A — Capture a DNS lookup

**Before you start:** `nslookup` is a command-line tool that manually triggers a DNS lookup. You run it on your local machine (not inside Wireshark). Wireshark captures the DNS traffic that `nslookup` generates in the background.

**How to open a terminal:**
- Windows: `Windows key` → type `cmd` → `Enter`
- macOS: `Cmd + Space` → type `Terminal` → `Enter`
- Linux: `Ctrl + Alt + T`

**Steps:**

1. In Wireshark, start a capture on your active interface (blue shark fin icon or double-click the interface name).
2. Open a terminal and run:
   ```
   nslookup google.com
   ```
3. Note the IP address(es) returned in the terminal output — you will verify these in Wireshark.
4. Switch back to Wireshark and click **Stop**.
5. Apply the filter: `dns`
6. Find the query packet — look in the **Info** column for `Standard query A google.com`.
7. Find the response packet — look for `Standard query response A google.com`.
8. Click the response packet. In the **Packet Detail** pane (bottom half), expand `Domain Name System (response)` → `Answers`. Confirm the A record IP matches what `nslookup` returned.

**What you just saw:** Your machine sent a DNS query asking for `google.com`. The DNS server replied with an IP. Your browser then used that IP to make the actual connection. This lookup happens before every website visit, API call, and email your machine sends. In practice, unexpected DNS queries to unusual domains are often the first sign of malware calling home to a command-and-control server.

---

### Exercise B — Watch the TCP three-way handshake

1. Start a capture.
2. Open a browser and navigate to `http://example.com` (HTTP, not HTTPS — makes the handshake easier to isolate).
3. Stop the capture.
4. Run `nslookup example.com` to get the server IP, then apply the filter:
   ```
   tcp and ip.addr == [IP from nslookup]
   ```
5. Find three sequential packets:

| Packet | Flags | Meaning |
|---|---|---|
| 1st | SYN | Your machine: "I want to connect. Here is my sequence number." |
| 2nd | SYN, ACK | Server: "Got it. Here is my sequence number. Connection accepted." |
| 3rd | ACK | Your machine: "Confirmed. Ready to send data." |

If you see SYN with no SYN-ACK, the connection was refused or the server is unreachable. An RST packet means the connection was forcibly terminated.

---

### Exercise C — Spot cleartext credentials in HTTP

> ⚠️ **Educational exercise only.** Only capture on networks and systems you own or have explicit written permission to analyse. Never use this technique on systems you do not own.

1. Set up a test HTTP login form on your local machine, or use a test site that serves over HTTP (not HTTPS).
2. Start a capture.
3. Submit a login form with a test username and password.
4. Stop the capture.
5. Apply the filter:
   ```
   http.request.method == POST
   ```
6. Click the POST packet. In the Packet Detail pane, find the **HTML Form URL Encoded** layer.
7. You will see the username and password in plaintext.

**Why this matters:** Without TLS, anyone on the network path — your ISP, a coffee shop router, an attacker performing a man-in-the-middle attack — can read credentials exactly as typed. Wireshark is how security teams prove this vulnerability to developers who resist adding HTTPS.

---

### Exercise D — Follow a full TCP stream

1. Capture any HTTP traffic by navigating to an HTTP website.
2. Find any HTTP packet in the capture list.
3. Right-click → **Follow** → **TCP Stream**.
4. Wireshark reassembles all packets from that connection into a readable conversation.
   - **Red text** = your browser's request
   - **Blue text** = the server's response

This is how incident responders reconstruct what happened during a network event. Individual packets are fragments — the stream view shows the complete conversation, revealing what data was transferred and what the server responded with.

---

## Step 5 — Save and export captures

Always save interesting captures. They are evidence of your skills and portfolio entries for this lab.

```bash
# Save a full capture
# File → Save As → choose .pcapng format

# Export only the packets matching your current filter
# Apply display filter first → File → Export Specified Packets → Displayed

# Re-open a saved capture
# File → Open → select your .pcapng file

# Command-line capture with tshark (included with Wireshark — useful on remote servers)
tshark -i eth0 -w capture.pcapng -c 1000
# -i: interface name   -w: output file   -c: stop after this many packets
```

---

## Verification checklist

Use this to confirm each skill before considering the lab complete.

| Skill | How to verify |
|---|---|
| DNS capture | Apply `dns` filter and identify a query and its response — confirm they share matching transaction IDs |
| TCP handshake | Find three sequential SYN / SYN-ACK / ACK packets — explain each without referring to notes |
| Display filters | Filter by IP address, port, and protocol from memory |
| Stream reconstruction | Follow a TCP stream and read the full HTTP request and response as a conversation |
| File management | Save a capture, close Wireshark, reopen it, load the file — confirm all packets are present |

---

## Portfolio captures included in this repo

| File | Contents | What it demonstrates |
|---|---|---|
| `dns-lookup.pcapng` | DNS query and response for `google.com` | Name resolution flow, A record structure, transaction ID matching |
| `tcp-handshake.pcapng` | Three-way handshake to `example.com` | SYN, SYN-ACK, ACK sequence — normal connection establishment |
| `http-stream.pcapng` | Full TCP stream follow of an HTTP session | Complete request/response reconstruction, cleartext payload visibility |

---

## How this applies to cloud environments

The skills in this lab transfer directly to cloud-native tooling:

| Wireshark skill | Cloud equivalent |
|---|---|
| Reading DNS queries and responses | Azure DNS diagnostics · Route 53 query logging |
| Filtering traffic by IP and port | Azure Network Security Group flow logs · VPC flow logs |
| Identifying connection failures via SYN/RST | Azure Network Watcher connection troubleshoot |
| Reconstructing sessions from packet captures | Microsoft Sentinel network session tables · CloudTrail + VPC flow log correlation |

---

## Resources

- [Wireshark official documentation](https://www.wireshark.org/docs/)
- [Wireshark display filter reference](https://www.wireshark.org/docs/dfref/)
- [CompTIA Network+ certification](https://www.comptia.org/certifications/network)
- [CompTIA Security+ certification](https://www.comptia.org/certifications/security)
- [CompTIA CySA+ certification](https://www.comptia.org/certifications/cybersecurity-analyst)
