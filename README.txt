# NTLM Audit

Attack surface analyzer for NTLM-based attacks in Active Directory environments.

## Features

- SMB Signing checks
- LDAP Signing & Channel Binding analysis
- NTLM Relay opportunities
- LLMNR / NBT-NS poisoning detection
- IPv6 / mitm6 attack surface
- Exchange (PrivExchange) detection
- WinRM relay possibilities

## Output

- Risk-based classification:
  - CRITICAL
  - HIGH
  - MEDIUM

- Ready-to-use attack commands:
  - ntlmrelayx
  - responder
  - mitm6
  - privexchange
  - secretsdump

## Usage

```bash
python3 ntlm_audit.py