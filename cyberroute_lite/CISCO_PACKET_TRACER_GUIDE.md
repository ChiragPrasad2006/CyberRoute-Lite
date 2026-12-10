# Cisco Packet Tracer Build & Demo Guide — CyberRoute Lite

This guide provides step-by-step instructions to build the **CyberRoute Lite** enterprise network topology in **Cisco Packet Tracer** in ~10 minutes, capture/simulate normal vs. malicious traffic, integrate with the CyberRoute Lite ML dashboard (`data/packet_tracer_capture.csv`), and apply Cisco IOS Layer-2/Layer-3 defenses for your VTU CNS demo.

> **Completed Packet Tracer project:** [CyberRouteLite_PacketTracer_Demo.pkt](./CyberRouteLite_PacketTracer_Demo.pkt). It includes the addressed topology, server services, router interfaces, Switch1 port security, ACL 101, and a DHCP pool used by User-PC2. Scenario 1 contains a successful User-PC1-to-Server0 ICMP PDU. The saved project is in the mitigated state; to demonstrate the attack before mitigation, remove the ACL binding with `interface GigabitEthernet0/1` followed by `no ip access-group 101 in`, then reapply Section 2C after the alert.

---

## 1. Network Topology & IP Addressing

```text
  [Internal Server Subnet: 192.168.10.0/24]          [Client & External Subnet: 192.168.20.0/24]

   Server0 (192.168.10.10)                            User-PC1 (192.168.20.10)
   IDS-Monitor-PC (192.168.10.20)                     User-PC2 (192.168.20.11)
            \         /                               Attacker-Laptop (192.168.20.99)
             \       /                                      \       |       /
           [ Switch0 ]                                       [   Switch1   ]
          (Cisco 2960)                                        (Cisco 2960)
               |                                                    |
           Gig0/0 (192.168.10.1)                        Gig0/1 (192.168.20.1)
               +--------------------[ Router0 ]---------------------+
                                   (Cisco 2911)
```

### Devices & Cabling Table

Use **Copper Straight-Through** cables for all connections below:

| Device | Model / Type | Interface | Connected To | IPv4 Address | Subnet Mask | Default Gateway |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Router0** | Cisco 2911 | `Gig0/0` | `Switch0 (Fa0/1)` | `192.168.10.1` | `255.255.255.0` | N/A |
| **Router0** | Cisco 2911 | `Gig0/1` | `Switch1 (Fa0/4)` | `192.168.20.1` | `255.255.255.0` | N/A |
| **Switch0** | Cisco 2960-24TT | `Fa0/1`–`Fa0/3` | `Fa0/1`: Router0; `Fa0/2`: Server0; `Fa0/3`: IDS-Monitor-PC | — | — | — |
| **Switch1** | Cisco 2960-24TT | `Fa0/1`–`Fa0/4` | `Fa0/1`: User-PC1; `Fa0/2`: User-PC2; `Fa0/3`: Attacker-Laptop; `Fa0/4`: Router0 | — | — | — |
| **Server0** | Server-PT | `FastEthernet0` | `Switch0 (Fa0/2)` | `192.168.10.10` | `255.255.255.0` | `192.168.10.1` |
| **IDS-Monitor-PC** | PC-PT | `FastEthernet0` | `Switch0 (Fa0/3)` | `192.168.10.20` | `255.255.255.0` | `192.168.10.1` |
| **User-PC1** | PC-PT | `FastEthernet0` | `Switch1 (Fa0/1)` | `192.168.20.10` | `255.255.255.0` | `192.168.20.1` |
| **User-PC2** | PC-PT | `FastEthernet0` | `Switch1 (Fa0/2)` | `192.168.20.11` (DHCP) | `255.255.255.0` | `192.168.20.1` |
| **Attacker-Laptop** | Laptop-PT | `FastEthernet0` | `Switch1 (Fa0/3)` | `192.168.20.99` | `255.255.255.0` | `192.168.20.1` |

### Server0 Services Setup
1. Click **Server0** -> **Services** tab:
   - **HTTP**: Ensure **HTTP** and **HTTPS** are **ON**.
   - **DNS**: Turn **ON**, add an A-record: `cyberroute.local` -> `192.168.10.10`.
   - **FTP**: Turn **ON** (default user `cisco` / `cisco`; the default permission set displays `RWDNL`).
2. Click **Desktop -> IP Configuration** on each PC, Laptop, and Server0. Configure the static addresses from the table, except for User-PC2: configure Router0's DHCP pool in Section 2D, then select **DHCP** on User-PC2. It receives `192.168.20.11`, gateway `192.168.20.1`, and DNS `192.168.10.10`. Verify that IDS-Monitor-PC's `FastEthernet0` interface is enabled; its static address is `192.168.10.20/24` with gateway `192.168.10.1`.

---

## 2. Exact Cisco IOS CLI Commands

### A. Router0 — Interface IP Configuration
Open **Router0 -> CLI** (answer `no` if asked to enter initial configuration dialog) and paste:

```ios
enable
configure terminal
hostname Router0

interface GigabitEthernet0/0
 description Internal-Server-Subnet
 ip address 192.168.10.1 255.255.255.0
 no shutdown
exit

interface GigabitEthernet0/1
 description Client-External-Subnet
 ip address 192.168.20.1 255.255.255.0
 no shutdown
exit

end
write memory
```

Verify connectivity from `User-PC1 -> Desktop -> Command Prompt`:
```cmd
ping 192.168.10.10
```

### B. Switch1 — Layer-2 Port Security (CNS Defense)
Open **Switch1 -> CLI** and paste to lock down client access ports (`Fa0/1`–`Fa0/3`) so rogue MAC spoofing or unauthorized devices are restricted. In this topology, `Fa0/4` is the Router0 uplink and is intentionally excluded:

```ios
enable
configure terminal
hostname Switch1

interface range FastEthernet0/1 - 3
 switchport mode access
 switchport port-security
 switchport port-security maximum 1
 switchport port-security mac-address sticky
 switchport port-security violation restrict
exit

end
write memory
```

Verify with `show port-security` on `Switch1`.

The saved project was tested with `User-PC1` pinging `192.168.10.10` successfully (3/3 replies) after ACL 101 was applied; `Attacker-Laptop` ping was blocked (0/2 replies). Before applying the ACL, the attacker ping succeeded (2/2 replies).

### C. Router0 — Extended ACL 101 (Block Attacker After ML Alert)
> **Note:** Apply this **after** demonstrating the attack and seeing CyberRoute Lite flag `192.168.20.99` as a High-Severity threat.

Open **Router0 -> CLI** and paste:

```ios
enable
configure terminal

access-list 101 deny ip host 192.168.20.99 192.168.10.0 0.0.0.255
access-list 101 permit ip any any

interface GigabitEthernet0/1
 ip access-group 101 in
exit

end
write memory
```

Verify ACL hit counters later with `show access-lists`.

### D. Router0 — DHCP for User-PC2 (Binding Verification)

The current demo uses DHCP for User-PC2 only; the other endpoints retain the static addresses shown in the table. On **Router0 -> CLI**, configure the client-subnet pool:

```ios
enable
configure terminal
ip dhcp excluded-address 192.168.20.1 192.168.20.10
ip dhcp excluded-address 192.168.20.99
ip dhcp pool CYBERROUTE-CLIENTS
 network 192.168.20.0 255.255.255.0
 default-router 192.168.20.1
 dns-server 192.168.10.10
exit
end
write memory
```

On `User-PC2`, select **Desktop -> IP Configuration -> DHCP**. Verify the lease on Router0 with `show ip dhcp binding`; the completed demo shows `192.168.20.11` as an automatic binding. The router interface screenshot can be reproduced with `show ip interface brief`; `GigabitEthernet0/0` and `GigabitEthernet0/1` should both be up/up.

---

## 3. Simulation Mode Walkthrough for VTU Demo

The completed project opens with a successful Simple PDU check saved in **Scenario 1**:

| Source | Destination | Expected result |
| :--- | :--- | :--- |
| User-PC1 (`192.168.20.10`) | Server0 (`192.168.10.10`) | Successful |

Select **Scenario 1** in the PDU list and use **Capture / Forward** to step through the ICMP request and reply. The saved evidence screenshots are in `Downloads\cns\CyberRouteLite_PacketTracer_Screenshots`.

Follow this 4-step live demo sequence during your VTU evaluation:

1. **Switch to Simulation Mode & Filter Protocols**:
   - In the bottom-right corner of Cisco Packet Tracer, click **Simulation**.
   - Click **Edit Filters** -> check **TCP**, **UDP**, **HTTP**, **DNS**, and **ICMP** (uncheck noisy background protocols like STP/CDP/ARP if desired).

2. **Generate Normal vs. Attack Traffic & Inspect OSI Headers**:
   - **Normal Traffic**: On `User-PC1` (`192.168.20.10`), open **Desktop -> Web Browser**, enter `http://192.168.10.10` (or `http://cyberroute.local`), and click **Go**. Step through the Simulation **Capture / Forward** button.
   - **Attack Burst**: On `Attacker-Laptop` (`192.168.20.99`), open **Desktop -> Web Browser** or **Command Prompt** and send rapid requests/probes (`ping -n 10 192.168.10.10` or repeated HTTP requests to `192.168.10.10`).
   - Click any colored PDU envelope in the **Event List** -> **Inbound PDU Details / Outbound PDU Details** to show the examiner:
     - **Layer 3 (IPv4)**: `Src IP = 192.168.20.99`, `Dst IP = 192.168.10.10`
     - **Layer 4 (TCP)**: `Src Port` (ephemeral), `Dst Port = 80` (HTTP), `22` (SSH), `21` (FTP), and **TCP Flags** (`SYN`, `ACK`).

3. **Analyze Capture in CyberRoute Lite ML Dashboard**:
   - Start CyberRoute Lite (`python app.py`) and open `http://127.0.0.1:5000`.
   - Upload `data/packet_tracer_capture.csv` (generated by `generate_pt_demo.py`, matching this exact topology).
   - Point out the dashboard results:
     - **Normal Traffic (`145` flows)** from `192.168.20.10` and `192.168.20.11` (`BENIGN`).
     - **Attack Alerts (`105` flows)** all originating from `192.168.20.99`: **DoS** (Port 80 SYN flood), **PortScan** (Ports 20–1024), and **BruteForce** (Ports 21/22).

4. **Mitigate with Router0 ACL 101**:
   - Paste **Extended ACL 101** (Section 2C above) into `Router0` CLI.
   - Return to Simulation Mode and send traffic from `Attacker-Laptop` (`192.168.20.99`) toward `Server0` (`192.168.10.10`).
   - Show the packet reaching `Router0` (`Gig0/1`) and being **dropped (red X)** by `ACL 101`, while `User-PC1` (`192.168.20.10`) continues to reach `Server0` normally.
