# Phase 2: Unauthenticated Enumeration & Initial Access

## 1. Objective
Identify unauthenticated exposure across SMB, RPC, LDAP and HTTP services on `KINGSLANDING` (`192.168.56.10`), `WINTERFELL` (`192.168.56.11`), and `CASTELBLACK` (`192.168.56.22`) to harvest valid domain user accounts, password policies, and initial credentials.

---

## 2. Methodology & Findings

### A. Anonymous LDAP Enumeration
Tested unauthenticated LDAP binds against both Domain Controllers (`192.168.56.10` and `192.168.56.11`):
```bash
ldapsearch -x -H ldap://192.168.56.10 -b "DC=sevenkingdoms,DC=local" "(objectClass=user)" sAMAccountName description
ldapsearch -x -H ldap://192.168.56.11 -b "DC=north,DC=sevenkingdoms,DC=local" "(objectClass=user)" sAMAccountName description
```
* **Result:** Both Domain Controllers enforced authenticated binds (`LdapErr: DSID-0C090A5C, comment: In order to perform this operation a successful bind must be completed`), preventing anonymous LDAP enumeration.

### B. Web Application Discovery (`CASTELBLACK`)
Probed the HTTP services discovered on `192.168.56.10` and `192.168.56.22`:
```bash
curl -i -s http://192.168.56.22
```
* **Result:** `CASTELBLACK` (`192.168.56.22`) hosts an active Microsoft IIS 10.0 / ASP.NET portal exposing an unauthenticated file upload endpoint at `/Default.aspx`.

### C. Domain Password Policy Enumeration (`NORTH`)
Queried the child domain password policy via SMB null session against `WINTERFELL` (`192.168.56.11`):
```bash
nxc smb 192.168.56.11 -u '' -p '' --pass-pol
```

| Policy Attribute | Configured Value | Security Impact |
| :--- | :--- | :--- |
| **Minimum Password Length** | `5` characters | Allows short, easily guessable passwords |
| **Password Complexity** | `0` (Disabled) | Does not require uppercase, numbers, or symbols |
| **Account Lockout Threshold** | `5` failed attempts | Requires low-and-slow spraying to avoid lockouts |
| **Lockout Duration / Reset Window** | `5 minutes` | Counter resets after 5 minutes of inactivity |

### D. SMB Guest Share Enumeration & Information Disclosure
Enumerated SMB share permissions across all three targets using `guest` authentication:
```bash
nxc smb 192.168.56.10 192.168.56.11 192.168.56.22 -u 'guest' -p '' --shares
```

| Target Host | Share Name | Guest Permissions | Remark |
| :--- | :--- | :--- | :--- |
| `KINGSLANDING` (`192.168.56.10`) | — | `STATUS_ACCOUNT_DISABLED` | Guest account disabled on Forest Root DC |
| `WINTERFELL` (`192.168.56.11`) | — | `STATUS_ACCOUNT_DISABLED` | Guest account disabled on Child DC |
| `CASTELBLACK` (`192.168.56.22`) | `all` | **`READ, WRITE`** | `Basic RW share for all` (World-accessible) |
| `CASTELBLACK` (`192.168.56.22`) | `public` | No Access | `Basic Read share for all domain users` |

Inspected and retrieved the contents of the world-readable `all` share on `CASTELBLACK`:
```bash
smbclient //192.168.56.22/all -U "guest%" -c "get arya.txt" && cat arya.txt
```
* **Discovered Artifact (`arya.txt`):** An internal message addressed to **Arya** from **John**, referencing a gift named **"Needle"** left in her room.

  ```text
  Subject: Quick Departure

  Hey Arya,

  I hope this message finds you well. Something urgent has come up, and I have to leave for a while. Don't worry; I'll be back soon.

  I left a little surprise for you in your room – the sword You've named "Needle." It felt fitting, given your skills. Take care of it, and it'll take care of you.

  I'll explain everything when I return. Until then, stay sharp, sis.

  Best,
  John
  ```


---

## 3. Initial Access Exploitation

### Credential Validation
Using the naming convention `<first>.<last>` for the child domain (`north.sevenkingdoms.local`) and the password clue extracted from `arya.txt` (which satisfied the 5-character, non-complex password policy), validated the credentials against `WINTERFELL` (`192.168.56.11`):

```bash
nxc smb 192.168.56.11 -u arya.stark -p 'Needle'
```

* **Output:**
  ```text
  SMB  192.168.56.11  445  WINTERFELL  [+] north.sevenkingdoms.local\arya.stark:Needle
  ```
* **MITRE ATT&CK Mapping:** `T1552.001` (Unsecured Credentials: Credentials In Files) & `T1078.002` (Valid Accounts: Domain Accounts).
* **Impact:** Achieved authenticated domain user access in `north.sevenkingdoms.local`, unlocking authenticated SMB share enumeration (`public`), LDAP queries, BloodHound graph collection and Kerberos/ADCS auditing.

---

## 4. Defensive Remediation & Blue Team Detection

1. **Disable Guest SMB Access:**
   * Configure Group Policy (`Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > Accounts: Guest account status`) to **Disabled** across all domain-joined member servers (`CASTELBLACK`).
2. **Restrict File Share ACLs & Data Hygiene:**
   * Remove `Everyone` / `Anonymous Logon` / `Guest` read and write permissions from `\\CASTELBLACK\all` and audit shared folders for sensitive messages or password hints.
3. **Enforce Strong Domain Password Policies:**
   * Update the Default Domain Policy on `NORTH` to require **Minimum password length ≥ 12–14 characters** and enable **Password must meet complexity requirements**.
4. **Blue Team Detection:**
   * Monitor Windows Security **Event ID 4624** (An account was successfully logged on) with `Logon Type: 3` (Network) for `Guest` logons, and **Event ID 5140** (A network share object was accessed) on sensitive shares.
  
