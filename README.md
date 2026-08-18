# GNS3 Network Intrusion Detection System (Mini-NIDS)

This project implements a custom Network Intrusion Detection System (NIDS) written in C, deployed within a simulated enterprise network using **GNS3** and **VirtualBox**.

Unlike a standard host-based IDS, this system is strategically placed to analyze mirrored traffic (Port Mirroring) from a central network Hub. It actively monitors incoming traffic to a DMZ server, parsing raw network packets using the `libpcap` library.

## 🚀 Key Technical Features
* **VLAN Trunking Support (802.1Q):** The raw socket logic dynamically calculates offsets to bypass VLAN tags injected by the GNS3 infrastructure, accurately reading the underlying EtherType.
* **ICMP Monitoring:** Intercepts and logs Echo Requests (Pings) across subnets.
* **TCP SYN Detection:** Identifies the initial TCP handshake packets (SYN).
* **SSH Alerting:** Triggers critical alerts when unauthorized SSH access (Port 22) is attempted against the DMZ servers.

## 🏗️ Network Architecture
![Network Topology](assets/gns3_topology.png)

The infrastructure consists of:
1. **Attacker VPCS / Cisco Router:** Generates ICMP and TCP traffic.
2. **Central Hub/Switch:** Forwards traffic and mirrors it to the NIDS.
3. **DMZ Server:** The target machine (10.0.20.50).
4. **Debian NIDS VM:** Operates in Promiscuous Mode, utilizing a dedicated interface (`enp0s8`) to sniff the wire passively.

## 💻 Compilation and Execution
To compile the NIDS sentinel, the `libpcap-dev` library is required:

```bash
gcc src/main.c -o mini_ids -lpcap
sudo ip link set enp0s8 up
sudo ./mini_ids
```

## 🎥 Laboratory Results & Live Demonstrations
Below are the practical results of the NIDS intercepting live traffic from the GNS3 environment.

### 1. ICMP Sweep Detection (Ping)
The VPCS attacker attempts to discover the DMZ server via ICMP Echo requests. The NIDS instantly intercepts and logs the flow in real-time.

https://github.com/user-attachments/assets/00075c83-885a-48f4-905a-2036fa97285e


### 2. Critical SSH Access Attempt
The Cisco Router is used as an attack vector to initiate an unauthorized SSH connection (`ssh -l admin 10.0.20.50`). The NIDS successfully decodes the TCP SYN packet and raises a critical alert on the terminal.



https://github.com/user-attachments/assets/1e8db7d7-4b1b-4b14-9d1b-8c0c169c5f72


