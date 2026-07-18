# Counsel of the Grey Pilgrim

> *"All that is gold does not glitter, not all those who wander are lost..."*

---

## Security Posture

| | |
|---|---|
| **Score** | **70/100** (Grade: **C**) |
| **Verdict** | *Passable, but the Enemy probes for exactly these weaknesses.* |

### Category Breakdown

| Category | Score | Weight | Assessment |
|----------|-------|--------|------------|
| Attack Surface | 90/100 | 20% | Moderate attack surface. Review whether all services are necessary. |
| Critical Exposure | 92/100 | 30% | 1 service(s) warrant attention but nothing immediately critical. |
| Encryption Posture | 0/100 | 20% | 1 of 1 service(s) lack encrypted alternatives. |
| Version Hygiene | 79/100 | 15% | 2 service(s) with unknown versions. Cannot verify patch status. |
| Network Topology | 90/100 | 15% | Minor topology concerns. Review gateway configuration. |

<details>
<summary><strong>Attack Surface</strong> — Moderate attack surface. Review whether all services are necessary.</summary>

- 3 host(s) with 6 total open port(s)
-   192.168.4.1: 2 open — 53, 80
-   192.168.7.199: 2 open — 5000, 49152
-   192.168.7.225: 2 open — 5000, 49152

</details>

<details>
<summary><strong>Critical Exposure</strong> — 1 service(s) warrant attention but nothing immediately critical.</summary>

- 🟡 192.168.4.1:80 — HTTP: HTTP without HTTPS? The Eye of Sauron sees all that passes.

</details>

<details>
<summary><strong>Encryption Posture</strong> — 1 of 1 service(s) lack encrypted alternatives.</summary>

- ✗ 192.168.4.1:80 (HTTP) — no encrypted alternative detected

</details>

<details>
<summary><strong>Version Hygiene</strong> — 2 service(s) with unknown versions. Cannot verify patch status.</summary>

- ? 192.168.4.1:53 — domain: version unknown
- ? 192.168.4.1:80 — Golang net/http server: version unknown

</details>

<details>
<summary><strong>Network Topology</strong> — Minor topology concerns. Review gateway configuration.</summary>

- 🏰 192.168.4.1 — Likely gateway/router (ports: 53, 80)
-   ⚠ Router admin on HTTP only (no HTTPS detected)
-   ✓ DNS resolver active (expected for gateway)
- 📱 192.168.7.199 — Consumer/IoT services: 5000/AirPlay/UPnP, 49152/Ephemeral
- 📱 192.168.7.225 — Consumer/IoT services: 5000/AirPlay/UPnP, 49152/Ephemeral
- Small network (3 hosts). Typical home topology.

</details>


---

## Assessment Summary

| Attribute | Value |
|-----------|-------|
| **Target** | 192.168.4.0/22 |
| **Timestamp** | 2026-02-04 23:18:56 |
| **Timing Mode** | Default |
| **Total Findings** | 2 |

---

## Network Topology

*3 host(s) surveyed.*

| Host | Role | Hostname | Open Ports | Services |
|------|------|----------|------------|----------|
| 🏰 192.168.4.1 | Gateway/Router | — | 2 | DNS(53), HTTP(80) |
| 📱 192.168.7.199 | Consumer Device | — | 2 | AirPlay/UPnP(5000), Ephemeral(49152) |
| 📱 192.168.7.225 | Consumer Device | — | 2 | AirPlay/UPnP(5000), Ephemeral(49152) |


---

## Open Gates

*"There are many doors in this realm, and some should remain shut."*

### 192.168.4.1

| Port | Protocol | State | Service | Version |
|------|----------|-------|---------|---------|
| 53 | TCP | Open | domain |  |
| 80 | TCP | Open | http | Golang net/http server |

### 192.168.7.199

| Port | Protocol | State | Service | Version |
|------|----------|-------|---------|---------|
| 5000 | TCP | Open | upnp |  |
| 49152 | TCP | Open | Unknown |  |

### 192.168.7.225

| Port | Protocol | State | Service | Version |
|------|----------|-------|---------|---------|
| 5000 | TCP | Open | upnp |  |
| 49152 | TCP | Open | Unknown |  |


---

## Shadows and Flames

*The Grey Pilgrim has identified the following concerns...*



### 🟡 Warning Findings (2)

*"I would not take this road without caution."*

#### Unencrypted HTTP Service

- **Host:** 192.168.4.1
- **Port:** 80
- **Description:** HTTP service on port 80 transmits data without encryption.
- **Recommendation:** Redirect HTTP to HTTPS and enable TLS encryption.

#### Router Admin Interface Over HTTP

- **Host:** 192.168.4.1
- **Port:** 80
- **Description:** The gateway at 192.168.4.1 serves its admin interface over unencrypted HTTP (port 80) with no HTTPS alternative (443) detected. Admin credentials could be intercepted on the local network.
- **Recommendation:** Check if your router supports HTTPS admin access and enable it. Consider updating router firmware for TLS support.




---
