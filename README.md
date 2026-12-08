# naa-check

Checks the ConfigMgr Network Access Account (NAA) configured on a machine and
reports what Active Directory knows about that account (group membership,
adminCount, delegation flags).

## Usage

```powershell
# Default: read the NAA account name if stored in clear text, check its AD
# rights. Sealed policy secrets are left untouched.
.\Get-NaaDomainCheck.ps1

# Opt-in decryption: unseal the policy secret, run the same checks against
# the decrypted account. Password is verified but not printed.
.\Get-NaaDomainCheck.ps1 -Decrypt

# Also print the recovered password. Only use with a trusted output
# destination.
.\Get-NaaDomainCheck.ps1 -Decrypt -ShowPassword

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -Command `"& 'C:\Programmering\naa-check\Get-NaaDomainCheck.ps1' -Decrypt | Out-File -LiteralPath 'C:\Programmering\naa-check\out.txt' -Encoding utf8`""
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'NaaCheck' -Action $action -Principal $principal -Force
Start-ScheduledTask -TaskName 'NaaCheck'
```

Run elevated (or as a ConfigMgr script, which runs as SYSTEM) — reading the
CCM policy store and unsealing DPAPI-protected secrets both require that
context.

## Decryption behaviour

- Nothing is decrypted unless `-Decrypt` is passed explicitly.
- A sealed username value is unsealed via DPAPI, trying the `LocalMachine`
  scope first and then the `CurrentUser` scope (which is what the ConfigMgr
  client uses when it seals secrets as SYSTEM), and then goes through the
  normal account/rights checks.
- The password is only read from the policy when `-Decrypt` is set, and is
  only printed when `-ShowPassword` is also set.
- If unsealing fails (wrong context, corrupted secret), the value counts as
  still sealed and the script prints the sanitized failure reason — DPAPI
  error text carries no secret material, so it is safe to log.
- The reason line unwraps to the inner DPAPI error (a bare `0x80131501` is
  just PowerShell's method-call wrapper, not the real error) and, when the
  blob header parses, names the machine master key that sealed the secret
  and whether that key is still present under
  `System32\Microsoft\Protect\S-1-5-18` on the host.

## Troubleshooting "could not be unsealed"

The failure reason line tells you which case you are in:

- `Key not valid for use in specified state (0x8009000B)` even though you ran
  as SYSTEM: the process is probably not genuine SYSTEM. SYSTEM tokens
  created by some elevation tools (AdvancedRun, token duplication) fail DPAPI
  machine-key calls. Compare with `psexec -s -i powershell.exe` or a
  scheduled task running as SYSTEM.
- The same error under genuine SYSTEM (psexec/scheduled task): the secret was
  sealed with a DPAPI machine key this host no longer holds — the machine was
  imaged/sysprepped, the machine key rotated, or the policy arrived from
  another host. Update the NAA entry in ConfigMgr so it re-seals locally,
  then run the script again.
- `Data is invalid (0x8007000D)` or "no usable DPAPI blob": the sealed value
  did not parse. Grab the failure line and open an issue.
