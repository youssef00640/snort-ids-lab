# Network Intrusion Detection Lab — Snort

A self-built network IDS lab: a Linux server running **Apache + Snort** watches a
host-only network, and a Windows machine plays the attacker. I wrote the detection
rules, generated the attacks, and analysed what Snort caught (and why some things
only fire under the right conditions).

**Stack:** Snort 2.9.7, Lubuntu 18.04, VirtualBox (host-only networking), Apache2, Windows 10 attacker.

---

## 1. Topology

| Machine  | System            | Role                              | Network / IP                         |
|----------|-------------------|-----------------------------------|--------------------------------------|
| Attacker | Windows 10        | ping, scan, curl, browser         | Host-Only `Ethernet 3` — `10.10.10.10` |
| Server   | Lubuntu 18.04     | Apache web server + Snort IDS     | NAT (`enp0s3`) + Host-Only (`enp0s8`) — `10.10.10.20` |

The server has two NICs: **NAT** for package installs (internet) and a **Host-Only**
adapter the attacker lives on. Host-only (not Internal Network) is deliberate — the
attacker is the real Windows host, and only host-only lets the physical machine and
the VM talk. Snort listens on `enp0s8`, the host-only interface, with the adapter set
to **Promiscuous: Allow All** so it sees every packet on that segment.

---

## 2. Install

```bash
sudo apt update
sudo apt install -y apache2 snort net-tools curl
sudo systemctl enable --now apache2
sudo systemctl stop snort && sudo systemctl disable snort   # start Snort by hand
snort -V                                                    # -> Version 2.9.7.0
```

Snort's service is disabled on purpose so I control exactly when it runs and with
which flags.

![apt update](screenshots/01-apt-update.png)
![install packages](screenshots/02-install-packages.png)
![services + snort -V](screenshots/03-services-snort-version.png)

---

## 3. Addressing

**Server** — static IP on the host-only NIC via NetworkManager:

```bash
sudo nmcli con add type ethernet ifname enp0s8 con-name idslab \
     ipv4.method manual ipv4.addresses 10.10.10.20/24
sudo nmcli con up idslab
ip a show enp0s8      # -> inet 10.10.10.20/24
```

![interfaces before](screenshots/04-interfaces-before.png)
![server static IP](screenshots/05-server-static-ip.png)

**Attacker (Windows, admin cmd):**

```bat
netsh interface ip set address "Ethernet 3" static 10.10.10.10 255.255.255.0
ping 10.10.10.20
```

Reachability confirmed — 4 sent, 4 received, 0 % loss.

![windows IP + ping](screenshots/06-windows-ip-ping.png)

---

## 4. Snort configuration

Back up first, then set the protected network, the external network, and the custom
rules file in `/etc/snort/snort.conf`:

```
ipvar HOME_NET 10.10.10.0/24
ipvar EXTERNAL_NET any
include /etc/snort/rules/local.rules
```

![backup + edit](screenshots/07-backup-and-edit-conf.png)
![HOME_NET](screenshots/08-conf-home-net.png)
![vars](screenshots/09-conf-vars.png)

### Detection rules

Full file with per-option comments: [`rules/local.rules`](rules/local.rules).

| SID     | Name                 | Fires on                                                        |
|---------|----------------------|----------------------------------------------------------------|
| 1000001 | ICMP recon           | Any echo request (`itype:8`) into the network                  |
| 1000002 | TCP SYN scan         | ≥ 20 SYN packets (`flags:S`) from one source in 5 s            |
| 1000004 | High-rate ICMP flood | ≥ 50 echo requests from one source in 5 s                      |
| 1000005 | HTTP access          | New SYN to port 80                                              |
| 1000006 | SQL injection        | `union` **and** `select` in the request URI (`http_uri`)       |

The thresholds in 1000002 and 1000004 (`detection_filter`) are the interesting part:
they're what separates a scan or flood from ordinary traffic. One SYN or one ping is
noise; 20 SYNs or 50 pings from the same source inside 5 seconds is intent.

![local.rules](screenshots/10-local-rules.png)

### Validate the config

```bash
sudo snort -T -c /etc/snort/snort.conf -i enp0s8
```

![snort -T](screenshots/13-snort-test-mode.png)

**On the 683 warnings.** The test prints 683 warnings — they are *not* errors and
Snort runs fine. They fall into a few groups: community rules that duplicate an
earlier SID (`Ignoring old rule`), ip4/tcp/icmp normalizations disabled because Snort
runs as an **IDS, not inline (IPS)**, no dynamic rule libraries present, the
deprecated `threshold` keyword, and flowbits that are set but never checked. Knowing
*why* they appear matters more than the count.

---

## 5. Attacks and detection

Snort is run in console mode so alerts print live:

```bash
sudo snort -A console -q -c /etc/snort/snort.conf -i enp0s8
```

### Reconnaissance — `ping 10.10.10.20`
Fires `[1:1000001:1] ICMP recon` for every echo request from `10.10.10.10`.

### ICMP flood — `ping -t -l 1000 10.10.10.20`
Continuous 1000-byte pings. Snort flags the oversized traffic with the built-in
`[1:499:4] ICMP Large ICMP Packet` (Potentially Bad Traffic, priority 2), alongside
the ICMP PING rules — captured here ten seconds apart to show it sustaining:

![flood a](screenshots/11-icmp-flood-a.jpg)
![flood b](screenshots/12-icmp-flood-b.jpg)

### Web access — browser to `http://10.10.10.20`
Apache serves its default page and Snort raises
`[1:1000005:1] HTTP access to web server` (TCP `10.10.10.10 -> 10.10.10.20:80`).

![http alert](screenshots/14-http-alert.jpg)

---

## 6. Problem met and fix (the useful bit)

The **SQL injection** rule (1000006) did not fire at first, even though the request
reached Apache. Cause: the VM's NIC does **checksum offloading**, so by the time Snort
inspected the packets the checksums looked invalid and its stream engine never marked
the TCP session `established` — so `flow:to_server,established` never matched.

Two fixes:

```bash
# Option A — tell Snort to ignore checksums
sudo snort -A console -q -k none -c /etc/snort/snort.conf -i enp0s8

# Option B — disable offloading on the NIC
sudo ethtool -K enp0s8 tx off rx off
```

Takeaway: a rule being correct isn't enough — the capture path has to actually hand
Snort inspectable packets. This is a classic gotcha when running Snort inside a VM.

---

## 7. Analysis — why "alert" and not "drop"

Every rule uses `alert`, never `drop`. This lab runs Snort as an **IDS**: it detects
and reports, it does not block. Dropping would require **inline/IPS** mode, which is
also why the config warns that normalizations are disabled ("not inline"). An IDS
tells you what happened; an IPS sits in the traffic path and stops it — different
deployment, different risk (a false positive in IPS mode drops legitimate traffic).

| Time     | Source       | Dest            | Proto | Signature                    | Severity |
|----------|--------------|-----------------|-------|------------------------------|----------|
| 23:47:59 | 10.10.10.10  | 10.10.10.20:80  | TCP   | HTTP access to web server    | Low      |
| 23:53:20 | 10.10.10.10  | 10.10.10.20     | ICMP  | ICMP recon                   | Low      |
| 23:55:13 | 10.10.10.10  | 10.10.10.20     | ICMP  | ICMP Large ICMP Packet       | Medium   |

---

## 8. Next steps

- [ ] Run the same attacks through **Suricata** on the same traffic and compare
      (multi-threading, EVE JSON output, alert differences on identical rules).
- [ ] Add rules for directory traversal (`../`) and a full-connect vs SYN scan.
- [ ] Demonstrate false-positive tuning: trigger a noisy rule, then suppress/threshold
      it and show before/after.

---

*Built and documented by Youssef Ayadi as a hands-on network-security lab.*
