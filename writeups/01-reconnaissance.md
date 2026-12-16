# Phase 1: Host & Service Reconnaissance

## 1. Objective
Map the network attack surface across the three **GOAD-Light** target hosts (`192.168.56.10`, `192.168.56.11`, and `192.168.56.22`) by identifying all open TCP ports, running services, OS build versions, domain structures, and SMB signing configurations.

---

## 2. Methodology & Commands Executed

### Full TCP Port Sweep
Conducted a high-speed, full-range TCP port scan (`-p-`) with host discovery disabled (`-Pn`) to ensure Windows Defender Firewall ICMP filtering did not obscure active hosts:
```bash
nmap -Pn -p- --min-rate 5000 -T4 -oA nmap_allports 192.168.56.10 192.168.56.11 192.168.56.22
```

### Detailed Service Version & NSE Script Enumeration
Extracted all open ports from the initial sweep and performed service fingerprinting (`-sV`) alongside default Nmap Scripting Engine (`-sC`) checks:
```bash
PORTS=\$(grep -oE '[0-9]+/open' nmap_allports.gnmap | cut -d/ -f1 | sort -nu | paste -sd,)
nmap -Pn -sC -sV -p "\$PORTS" -oA nmap_detailed 192.168.56.10 192.168.56.11 192.168.56.22
```

---

## 3. Target Attack Surface Summary

| Hostname | IP Address | Domain | OS Build | SMB Signing | Key Open Services |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`KINGSLANDING` (`DC01`)** | `192.168.56.10` | `sevenkingdoms.local` (Forest Root) | Windows Server 2019 (`10.0.17763`) | **Required** (`True`) | DNS (`53`), IIS HTTP (`80`), Kerberos (`88`), RPC (`135`), LDAP/LDAPS (`389`/`636`), SMB (`445`), Global Catalog (`3268`/`3269`), RDP (`3389`), WinRM (`5985`/`5986`), ADWS (`9389`) |
| **`WINTERFELL` (`DC02`)** | `192.168.56.11` | `north.sevenkingdoms.local` (Child Domain) | Windows Server 2016 (`10.0.17763`) | **Required** (`True`) | DNS (`53`), Kerberos (`88`), RPC (`135`), LDAP/LDAPS (`389`/`636`), SMB (`445`), Global Catalog (`3268`/`3269`), RDP (`3389`), WinRM (`5985`/`5986`), ADWS (`9389`) |
| **`CASTELBLACK` (`SRV02`)** | `192.168.56.22` | `north.sevenkingdoms.local` (Member Server) | Windows Server 2016 (`10.0.17763`) | **Not Required** (`False`) | HTTP (`80`), RPC (`135`), SMB (`445`), MSSQL Server 2019 (`1433`, `49841`), RDP (`3389`), WinRM (`5985`/`5986`) |

---

## 4. Key Security Observations & Next Steps

1. **SMB Signing Disabled on Member Server (`192.168.56.22`):**
   * While both Domain Controllers (`DC01` and `DC02`) enforce SMB message signing (`Message signing enabled and required`), `CASTELBLACK` (`192.168.56.22`) has signing enabled **but not required**.
   * **Implication:** `CASTELBLACK` is vulnerable as an **NTLM relay target** if authentication can be coerced or captured on the network.
2. **HTTP Services on `DC01` and `SRV02`:**
   * `KINGSLANDING` (`192.168.56.10`) exposes **Microsoft IIS 10.0** on port `80` (uncommon for a Domain Controller unless hosting ADCS Web Enrollment `/certsrv` or an internal portal).
   * `CASTELBLACK` (`192.168.56.22`) exposes an HTTP service on port `80` requiring further directory and header inspection.
3. **Database Attack Surface (`192.168.56.22`):**
   * `CASTELBLACK` runs **Microsoft SQL Server 2019 RTM (`15.00.2000.00`)** on ports `1433` and `49841` with no post-SP patches applied, exposing NTLM domain metadata (`NORTH\CASTELBLACK`).
4. **Domain Trust Confirmation:**
   * NTLM authentication info across LDAP, RDP, and MSSQL confirms a two-domain forest structure: parent domain `SEVENKINGDOMS` (`sevenkingdoms.local`) and child domain `NORTH` (`north.sevenkingdoms.local`).


