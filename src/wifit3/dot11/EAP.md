# EAP methods with known problems

wifit3 shows which EAP methods it hears, and checks for none of the problems below.
The constants and their RFCs are in `eap.py`.

## What can be seen over the air

- Only the outer method. What runs inside PEAP, TTLS, FAST or TEAP is encrypted.
- **An AP offering a method doesn't mean anyone uses it.** FreeRADIUS offers MD5 first unless it's configured otherwise
  (`default_eap_type = md5`), and clients answer with a Nak that names the method they want, such as PEAP.
  A method is in use when a client answers with it.

## Weak by design

| Type | Problem |
|---|---|
| 4 MD5-Challenge | The challenge and response can be cracked offline (`hashcat -m 4800`). The client can't check the server. It makes no keys, so it can't secure Wi-Fi: RFC 4017 section 2.5 rules it out |
| 5 OTP, 6 GTC | Outside a tunnel, the response is sent unencrypted. Ruled out by the same RFC section |
| 17 LEAP | Cracked offline with `asleap` or `hashcat -m 5500` |
| 26 MSCHAPv2 | Cracked offline the same way when it runs outside a tunnel. Normally it's inside PEAP, where it can't be seen |

## Depends on the setup

| Type | Problem |
|---|---|
| 25 PEAP, 21 TTLS | A client that doesn't check the server's certificate logs in to an evil twin, which gets its MSCHAPv2 response or its password |
| 43 FAST | It can be set up without checking the server ("Server-Unauthenticated Provisioning", RFC 5422), which allows a man in the middle |
| 52 pwd | Dragonblood (2019): hostapd before 2.8 let an attacker log in without the password (CVE-2019-9498), and wpa_supplicant before 2.8 accepted a fake AP that didn't know it (CVE-2019-9499) |
| 18 SIM, 23 AKA, 50 AKA' | The identity can contain the SIM's subscriber number (IMSI), unencrypted. It allows tracking, not logging in |
| 1 Identity | Always unencrypted. It's often a username or email address, unless the client is set to send an anonymous one |

## Not an EAP problem: BlastRADIUS

CVE-2024-3596 forges RADIUS replies on the wire between the AP and the RADIUS server, using MD5 collisions. It can't be seen
over Wi-Fi, and [its authors](https://www.blastradius.fail/) say EAP logins are protected: RADIUS packets that carry EAP must
have a Message-Authenticator, which the attack can't forge.
