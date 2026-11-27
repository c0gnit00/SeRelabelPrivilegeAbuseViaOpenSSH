# SeRelabelPrivilege Abuse via OpenSSH PKCS#11 Provider

A proof-of-concept showing how the Windows privilege `SeRelabelPrivilege`
("Modify an object label") can be abused to obtain `NT AUTHORITY\SYSTEM`,
and how a fake PKCS#11 provider DLL can be used to execute code through the
signed Windows OpenSSH client.

---

## 1. Background: what is SeRelabelPrivilege?

Windows assigns every securable object (files, processes, tokens, registry
keys, and so on) a **mandatory integrity level**. Typical levels are:

| Level | SID | Used by |
|---|---|---|
| Low | `S-1-16-4096` | sandboxed processes, browser renderers |
| Medium | `S-1-16-8192` | normal user processes |
| High | `S-1-16-12288` | elevated administrator processes |
| System | `S-1-16-16384` | services and `NT AUTHORITY\SYSTEM` |

`SeRelabelPrivilege` is a Windows user right that allows a process to change
the integrity label of an object. Microsoft documents it as the ability to
"modify an object label", which sounds harmless: it lets you raise or lower
the integrity level of a file or process.

The important detail is that the privilege also allows a process to **take
ownership of an object whose integrity level is higher than its own**. This is
stronger than `SeTakeOwnershipPrivilege`, which cannot cross an integrity
boundary. Once the caller owns the object, Windows implicitly allows the owner
to read and rewrite the object's discretionary access control list (DACL),
which means the owner can grant itself full control.

In practice, `SeRelabelPrivilege` is very close to `SeDebugPrivilege` in
impact. It can be used to take over a high-integrity process such as
`winlogon.exe` and use it to launch a child process with a `SYSTEM` token.

The privilege is only effective when the calling process is already running at
**High** integrity (for example, an elevated command prompt or a service
logon). A Medium-integrity process cannot use it to cross into System
integrity.

---

## 2. The primitive

The exploit performs the following sequence:

1. Enable `SeRelabelPrivilege` in the current process token.
2. Find a `SYSTEM` process, normally `winlogon.exe`.
3. Open that process with `WRITE_OWNER`.
4. Set the process owner to the current user, and set its mandatory label,
   using `OWNER_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION`.
5. Reopen the process with `WRITE_DAC` and grant the current user
   `PROCESS_ALL_ACCESS`.
6. Reopen the process with `PROCESS_CREATE_PROCESS`.
7. Create a new child process and set the `SYSTEM` process as its parent with
   `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`.
8. The child inherits the parent's `SYSTEM` token and runs as
   `NT AUTHORITY\SYSTEM`.

The child command is defined at the top of the source:

```c
#define CHILD_CMD "C:\\Windows\\System32\\cmd.exe"
```

Changing this value changes what is launched as `SYSTEM`.

Key API calls used by the DLL:

- `OpenProcessToken`, `AdjustTokenPrivileges` - enable the privilege
- `OpenProcess(WRITE_OWNER)`, `SetSecurityInfo` - take ownership and relabel
- `OpenProcess(WRITE_DAC)`, `SetEntriesInAcl`, `SetSecurityInfo` - grant
  full control
- `OpenProcess(PROCESS_CREATE_PROCESS)` - obtain a parent handle
- `InitializeProcThreadAttributeList`,
  `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)`,
  `CreateProcess` - spawn the `SYSTEM` child

---

## 3. Why OpenSSH is used to load the DLL

The exploit is packaged as a DLL. The challenge is getting that DLL loaded
inside a suitable process without relying on a separate loader executable.

Windows OpenSSH supports hardware security tokens and smart cards through the
**PKCS#11** standard. PKCS#11 is a vendor-neutral API for cryptographic
devices. OpenSSH can be pointed at a PKCS#11 provider with the `-I` option:

```cmd
ssh.exe -I C:\path\to\provider.dll user@host
```

When `-I` is supplied, OpenSSH starts a helper process named
`ssh-pkcs11-helper.exe`. The helper loads the provider DLL with
`LoadLibrary`, resolves the exported function `C_GetFunctionList`, and then
uses the provider to enumerate keys and sign authentication challenges.

Loading a DLL on Windows always runs its `DllMain` entry point before any
exported function is called. Therefore, if the path passed to `-I` points to an
attacker-controlled DLL, that DLL's `DllMain` executes inside
`ssh-pkcs11-helper.exe`. The helper runs in the same logon context as the user
who launched `ssh.exe`, so the code runs with that user's token and integrity
level.

This is useful because `ssh.exe` and `ssh-pkcs11-helper.exe` are signed
Microsoft binaries. Code execution happens through a trusted, signed
executable rather than through a separate loader that might be restricted.

Two practical notes:

- The DLL does not need to be a valid PKCS#11 provider. `DllMain` runs before
  `C_GetFunctionList` is resolved. If the export is missing, OpenSSH prints
  `dlsym(C_GetFunctionList) failed`, but the exploit has already executed.
- The SSH connection does not need to succeed. It only needs to reach the
  point where OpenSSH initializes the provider, which happens during
  authentication. A reachable SSH server is required so the client gets far
  enough to start the helper. Authentication can fail afterwards; the DLL has
  already run.

---

## 4. Building

The DLL must match the architecture of `ssh-pkcs11-helper.exe`. On a 64-bit
Windows system, build a 64-bit DLL.

Using MinGW-w64 on Linux:

```bash
x86_64-w64-mingw32-gcc pkcs11-relabel-root.c -shared -O2 -o pkcs11-relabel-root.dll -ladvapi32 -lws2_32
```

Using MSVC on Windows:

```cmd
cl /LD /O2 pkcs11-relabel-root.c /link advapi32.lib
```

The result is a single DLL with no runtime dependencies beyond the standard
Windows libraries.

---

## 5. Usage

### 5.1 Copy the DLL to the target

Place `pkcs11-relabel-root.dll` somewhere the target user can read it. For
example:

```cmd
copy \\tsclient\shared\pkcs11-relabel-root.dll C:\Users\Public\pkcs11-relabel-root.dll
```

### 5.2 Trigger the load

Run the signed OpenSSH client with the DLL as the PKCS#11 provider. The
connection target must be a reachable SSH server; it can be any host and any
port.

```cmd
C:\Windows\System32\OpenSSH\ssh.exe -I C:\Users\Public\pkcs11-relabel-root.dll -o BatchMode=yes -o UserKnownHostsFile=NUL -o StrictHostKeyChecking=no -o ConnectTimeout=5 -p 2222 user@10.0.0.1 exit
```

`ssh-pkcs11-helper.exe` loads the DLL, `DllMain` runs the relabel primitive,
and a new `cmd.exe` is created as `NT AUTHORITY\SYSTEM`.

The SSH command itself will usually fail after the provider is loaded. That is
expected and does not affect the exploit.

### 5.3 Verify

On the target:

```cmd
tasklist /fi "imagename eq cmd.exe" /v
```

The spawned process appears with `NT AUTHORITY\SYSTEM` in the `User Name`
column.

---

## 6. Requirements and limitations

- The user running `ssh.exe` must have `SeRelabelPrivilege` and must be at
  High integrity. A Medium-integrity token cannot use this primitive.
- A `SYSTEM` process such as `winlogon.exe` must be running.
- The DLL must be loadable by `ssh-pkcs11-helper.exe` from the chosen path.
- A reachable SSH endpoint is needed to make OpenSSH initialize the provider.
- The technique relies on the current behavior of the OpenSSH client and its
  PKCS#11 helper. Future versions may change how providers are loaded.
- The primitive grants `SYSTEM` in the session where the helper runs. If the
  helper runs in a non-interactive service session, the child process may not
  appear on an interactive desktop.

---

## 7. References

- Microsoft, "Modify an object label" user right:
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/modify-an-object-label
- James Forshaw, "The Much Misunderstood SeRelabelPrivilege":
  https://www.tiraniddo.dev/2021/06/the-much-misunderstood.html
- Decoder, "Abusing the SeRelabelPrivilege":
  https://decoder.cloud/2024/05/30/abusing-the-serelabelprivilege/
- Decoder, RelabelAbuse proof of concept:
  https://github.com/decoder-it/RelabelAbuse
- OpenSSH PKCS#11 provider documentation (`-I` option and
  `ssh-pkcs11-helper`).

---

## 8. Disclaimer

This code is provided for educational purposes and authorized security
testing only. Do not use it on systems you do not own or have explicit
permission to test. The authors are not responsible for misuse or damage.
