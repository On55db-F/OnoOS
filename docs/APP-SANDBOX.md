# App Sandbox

OnoOS gives every installed application its own identity and its own sandbox, in the spirit of GrapheneOS on Android: an app gets **only what it needs, granted explicitly, per app** — not everything its user can reach. This note is the design (what is built today, what comes next, and why), for contributors and for the parts of the system that will enforce permissions: the file broker, the network stack, the graphics and input subsystem, device drivers.

The headers are the reference: `include/onoos/appsandbox.h` (shared types, permissions), `kernel/include/onoos/sb.h` (kernel interface). The code is in `kernel/sb/`.

## Goals

1. **Identity per application, not per user.** On Windows, two programs started by the same user share one token, one object namespace, one profile folder and one registry hive: any of them can read the others' data, open their named objects, inject into their windows. On OnoOS each app has its own SID, its own token, its own named objects and its own data folder.
2. **Least privilege by default.** Network, camera, microphone, location, devices, the clipboard, the user's folders, removable media, screen capture and input injection are **off** until granted to that app. User files reach an app through a **picker** (the user chooses them), never through a blanket right to the whole disk.
3. **Graduated compatibility.** Modern apps run in the strict sandbox. Old Windows programs that expect to see the whole system get a more permissive profile, still with their own identity and still kept away from the user's private data and from other apps.
4. **Performance is a hard requirement.** Games, the OS itself and heavy professional software must not slow down. Every check happens when a handle is **created**, or is **one bit test per system call**. Reading, writing, mapping, waiting and GPU work on handles an app already holds cost exactly the same as outside a sandbox (see [Performance](#performance)).
5. **No telemetry.** The sandbox records nothing about what apps do. Refusals are return codes, not log entries; there is no event log (see [SECURITY.md](SECURITY.md), "Privacy").

Non-goals: protecting an app from a user who is an administrator of the machine; protecting against firmware or hardware attacks (see [HARDENING.md](HARDENING.md), [SECURE-BOOT.md](SECURE-BOOT.md)).

## Threat model

An app is assumed **hostile or compromised** (malicious installer, exploited parser, malicious update). It must not be able to:

- read or change another app's data, settings, named objects, windows or memory;
- read the user's private files except those the user picked for it;
- use the network, camera, microphone, location, devices or clipboard without a grant;
- gain privileges, impersonate a stronger identity, load drivers, create tokens or logon sessions;
- persist outside its own folder or start processes outside its sandbox.

The **trusted computing base** is the kernel, the in-box drivers, the LSA and the brokers (file picker, launcher, permission service). Everything else is outside it.

## Profiles

A profile is chosen at install time from the app's manifest; the user can make it stricter, never silently looser.

| | **Strict** | **Compat** | **Performance** | None |
| --- | --- | --- | --- | --- |
| For | Modern third-party apps (default) | Legacy Win32 programs that expect a broad view of the system | Big games, pro suites (3D, video, CAD, DAW) | System components only |
| Integrity level | Low | Medium (never above the creator) | Medium | Creator's |
| Second access check | AppContainer (lowbox) token: package SID + capabilities | App SID, Everyone, Users, Authenticated Users, Interactive | Same as compat | — |
| Objects only the user's own SID opens (the user's private data) | No | No | No | Yes |
| World/Users-readable system objects | No | Read only | Read only | Yes |
| Named objects | Own directory | Own directory | Own directory | Global |
| Files | Own folder; system files read-only | Own folder; system read-only; elsewhere read-only | Same as compat | All |
| System calls | **Allowlist** (fail closed) | Denylist | Denylist | All |
| GPU | Basic rendering | Basic rendering | **Full** (all engines, compute) | Full |
| Permissions | Explicit grants | Explicit grants | Explicit grants (+ full GPU) | All |

- **Strict** is what the sandbox is for. A system service added to the kernel later is **refused to strict apps** until someone reviews it and adds it to the allowlist in `kernel/sb/sandbox.c` (fail closed, like a seccomp allowlist).
- **Compat** keeps old programs working: they can read the shared parts of the system (fonts, system DLLs, world-readable configuration) but cannot write there, cannot read what is ACL'd to the user alone, and cannot see other apps.
- **Performance** is a **dedicated compartment** for demanding software: compat-level compatibility, full GPU, its own data folder, and no access to the user's everyday private data (mail, documents, browser profile) unless the user picks files for it. A game launcher and its games can share one compartment (one app identity with several executables) so that they can see each other's files, still separate from the rest.
- **None** is for system components started by the system, never for installed apps. An administrator can run a program unsandboxed explicitly; the launcher shows a warning, and the choice is per program, never global.

**A sandbox is never left.** A process created by a sandboxed process lands in the same sandbox with the same permissions (`PsCreateSandboxedProcess` refuses any other sandbox). Two launches of one app share one sandbox (one SID, one object directory); a second launch with another profile or other permissions is refused while the first instance runs.

## Identity

- **App SID**: `S-1-15-2-a-b-c-d-e-f-g`, the AppContainer package SID form documented by Microsoft (authority 15, `SECURITY_APP_PACKAGE_BASE_RID` 2, seven sub-authorities). OnoOS derives a..g from the app's name: the first 28 bytes of SHA-256 over the name lower-cased (ASCII A-Z only) as UTF-16LE without terminator, read as seven little-endian 32-bit words (`SbDeriveAppSid`; ntdll uses the same derivation). Names are 1 to 63 characters of `[A-Za-z0-9._-]`, compared without case, e.g. `org.example.editor`.
- **App key**: eight hex digits from the first sub-authority, the name of the data folder (FAT 8.3-safe). The installer refuses a second app whose key collides.
- **App number**: unique per boot, never reused while the system runs.
- **Token** (`SbCreateAppToken`): built from the creator's token (normally the user's limited logon token): same user and logon session; **Administrators and every owner group deny-only**; the **app SID** as an enabled, mandatory group and the only owner; integrity from the profile; **one privilege**, `SeChangeNotifyPrivilege`; **default DACL "app SID and SYSTEM: full control"** so that the app's unnamed objects, process, threads and token are its own; restricting SIDs from the profile (two access checks, both must grant, see [SECURITY.md](SECURITY.md)). The token is marked filtered, so the trusted-caller rules for linked tokens never apply to it.
- **AppContainer tokens (strict).** A strict app's token is then made an AppContainer ("lowbox") token of the app (`SeCreateLowBoxToken`, see [SECURITY.md](SECURITY.md), "AppContainers and capabilities"): the container pass of the access check sees only the package SID, its capabilities and `ALL APPLICATION PACKAGES`. The app's permissions become **capability SIDs**, so that object ACLs can grant a capability directly: network → `internetClient` (S-1-15-3-1), `internetClientServer` (-2), `privateNetworkClientServer` (-3); shared folders → the pictures, videos, music and documents library capabilities (-4 to -7); removable storage (-10); camera and microphone → the capabilities derived from the names `webcam` and `microphone` (S-1-15-3-1024-..., same derivation as ntdll). Compat and performance keep the restricted-token form (restricting SIDs), which is what lets them read shared system objects.

## Object namespace

Each app has a private directory `\Sessions\0\AppContainerNamedObjects\<app SID>` (the location Windows uses for AppContainers): **the app SID and SYSTEM get full control, inherited** by everything created inside, and it carries a **low integrity label** (no-write-up, inherited) so that a strict app can create objects in it. Other apps cannot even list it. Its parent is readable only by SYSTEM and administrators.

For a sandboxed process, the object manager replaces the directory `\BaseNamedObjects` by the app's own directory **wherever the walk reaches it**: absolute names, a `RootDirectory` handle, symbolic links such as `\??\GLOBALROOT\BaseNamedObjects`. It is one pointer comparison per directory crossed in `Lookup` (`kernel/ob/obinit.c`), only for user-mode requests. Consequences:

- two apps that both create `Local\MyMutex` get two different objects: no squatting, no cross-app signalling, no "single instance" interference;
- the classic sandbox escapes through `\BaseNamedObjects` (pre-creating an object another program will open, sharing sections) are closed by construction;
- the directory leaves the namespace with the app's last process; objects still open inside keep it alive until closed.

`\RPC Control` (the ALPC ports of the LSA, brokers and services) stays shared, so that apps can **connect** to the services they are allowed to reach (each port's DACL decides, normally with an ACE for the app SID, the package or a capability). **No sandboxed app may put a name there** (object manager, `InsertName`), so it cannot squat a service's port name. Strict apps may connect, send and disconnect, never create, accept or impersonate on ports (system-call filter).

`Global\` and `Local\` prefixes map to the app's directory in the Win32 layer (as for AppContainers on Windows). Apps that must talk to each other declare a **named channel** in their manifests; the broker creates it with an ACL naming both app SIDs (not implemented yet).

## Files and storage

- **Data folder**: `\SystemRoot\APPS\<key>\` (Local, Roaming and Temp below it), the app's alone. Windows apps' `%LOCALAPPDATA%`, `%APPDATA%` and `%TEMP%` point there.
- **System files** (`\SystemRoot\SYSTEM\`): read and execute, never written, attributes included.
- **Other apps' folders and the list of apps**: never.
- **Everything else**: strict apps see nothing; compat and performance apps read, never write.
- **Names**: a sandboxed caller's file name may not contain `.` or `..` components, `:` (alternate streams, device names) or start with `\Device\` (raw volumes and other disks go through the broker). The check is on the name before the open and on the **canonical file key** after it (`SbCheckFilePath`, `SbCheckFileOpen` in `kernel/io/filesvc.c`), so aliases such as `\ONOOS\...` on the boot volume are caught too. Any right that changes a file (write, append, attributes, extended attributes, delete, DACL, owner) counts as a write.
- **User files: picker, not access.** The user's Documents, Pictures, Downloads and removable media are not reachable by name. The **file broker** (a trusted user-mode service) shows the picker; the user's choice becomes a **handle duplicated into the app** with exactly the rights asked for. The app never learns more of the disk than the file it was given. Grants the user wants to keep ("always allow this folder") are stored per app by the broker and replayed as handles at launch. `ONO_SBP_SHARED_FOLDERS` gives a whole folder for apps that genuinely need it (a photo manager), still never another app's data.
- **Compat file virtualisation** (planned): writes of legacy programs to `Program Files` or to the system root are redirected into their own folder, as UAC virtualisation does, instead of failing.

Today the FAT driver cannot create files yet, so the data folder is enforced but not created; the broker and the picker come with the Win32 layer.

## Permissions

Explicit, per app, off by default (`ONO_SBP_*` in `appsandbox.h`). Kernel subsystems test them with `SbCheckPermission`; brokers read them with `NtQueryInformationProcess(ProcessOnoAppSandboxInformation)`.

| Permission | Enforced by (when it exists) |
| --- | --- |
| `NETWORK_CLIENT`, `NETWORK_SERVER`, `LOCAL_NETWORK` | network stack, at socket creation (as GrapheneOS's network toggle) |
| `CAMERA`, `MICROPHONE` | media device drivers' open, plus an on-screen indicator while in use |
| `LOCATION` | location service |
| `DEVICES` | USB/Bluetooth/HID/serial device interface open |
| `CLIPBOARD_READ` | clipboard service: without it, an app reads the clipboard only on a user paste into its own focused window; writing is always allowed |
| `SHARED_FOLDERS`, `REMOVABLE_STORAGE` | file broker |
| `GPU_FULL` | graphics kernel driver: compute and all engines (always on for performance) |
| `BACKGROUND`, `NOTIFICATIONS` | session manager |
| `SCREEN_CAPTURE`, `INPUT_INJECTION` | window manager (accessibility tools, remote desktop) |
| `RAW_DEVICES` | never granted to an app (masked out) |

Grants can be **one-time** (until the app exits) or **permanent**, and revoked at any time; revoking closes the matching handles the broker gave out. Nothing about grants or their use is sent anywhere.

## Performance

| Check | When | Cost |
| --- | --- | --- |
| Token / restricted second access check | opening a handle | one more ACL walk (a few ACEs), only on open |
| `\BaseNamedObjects` redirection | name lookup | one pointer compare per directory crossed |
| File policy | file open | a prefix compare on a ≤ 96-byte key |
| System-call filter | every system call of a sandboxed process | one load and one bit test (`KiSystemServiceDispatch`); unsandboxed processes take a never-taken branch |
| Permissions | opening a device or socket | one AND |

There is **no per-I/O, per-page or per-frame cost**: once a game has its file, section, GPU or socket handle, reads, writes, mapped memory, waits and command submissions run exactly as outside a sandbox. The sandbox adds no process, no copy and no hop on the data path; brokers only intervene when a handle is first handed out. The performance compartment additionally gets the full GPU, normal scheduling priority classes and large-page and working-set rights like any desktop program.

What could cost something later, and how it is kept off the hot path: the Win32/GUI isolation checks are done when a window, hook or clipboard handle is created, not per message; the network permission is checked at socket creation, not per packet.

## Win32, GUI and IPC isolation (design)

On Windows the window manager (`user32`/`win32k`), window messages, hooks, atoms, the clipboard and `\BaseNamedObjects` have been the main ways out of sandboxes. OnoOS designs their isolation **before** writing the subsystem:

- **The window manager is not in the kernel.** The graphics/window server runs as a user-mode service; the kernel only gives it the display, GPU memory and input. A bug in window or font code is a bug in a service, not in ring 0. Apps that need no GUI (servers, tools) have the GUI services absent from their system-call filter, like Chrome's "win32k lockdown".
- **Messages and hooks**: an app may send messages only to its own windows (same app SID), as UIPI does for integrity levels but per app; global hooks (`SetWindowsHookEx` with a thread id of 0), journal hooks and `SendInput` into other apps' windows need `INPUT_INJECTION`; `WM_COPYDATA`, DDE and `PostThreadMessage` across apps are refused.
- **Windows of other apps**: an app cannot enumerate, read the title or pixels of, move, or close windows of other apps (`SCREEN_CAPTURE` for pixels, used by recorders and remote desktop).
- **Atoms, window classes, desktop heap**: per app; global atom tables are virtualised per app SID.
- **Clipboard**: the broker owns it; reading requires a user paste into the focused window of that app, or `CLIPBOARD_READ`. Drag and drop goes through the broker as a one-shot file grant.
- **Accessibility** tools get `INPUT_INJECTION` and `SCREEN_CAPTURE` explicitly, shown in the permission UI as "can see and control all apps".
- **IPC**: named pipes, ALPC ports and sections follow the namespace rules above; cross-app channels are declared in manifests and created by the broker with an ACL naming both app SIDs. The LSA and other system services check the caller's app SID, never only its user.

## Trust boundary of Windows drivers (design)

OnoOS aims to load Windows x64 drivers (WDM/KMDF). On NT a kernel driver runs in **ring 0**: one bug or one malicious driver compromises the whole machine, sandbox included. Rules:

1. **Every kernel driver is signed** and verified before it runs ([CODE-INTEGRITY.md](CODE-INTEGRITY.md)); OnoOS does not accept Microsoft's signature as a reason to trust a driver.
2. **Tiers.** *In-box* drivers (OnoOS's own) are trusted. *Essential third-party* drivers (GPU, network, storage controllers the machine cannot run without) are loaded only if signed, listed by the administrator, and run with the kernel mitigations (NX, W^X sections, CFG on indirect calls, KASLR, stack cookies; driver ASLR is planned, see [HARDENING.md](HARDENING.md)). *Non-essential* drivers — RGB and fan tools, virtual devices, filter drivers, anti-cheat, "optimizers" — are **refused in the kernel** by default and should run as **user-mode drivers** in their own sandboxed host process (a UMDF-style framework), where a crash or exploit stays in that process.
3. **DMA isolation**: each device gets its own IOMMU domain, mapped only to the buffers of its own I/O, so a malicious or broken device or driver cannot read arbitrary memory.
4. **Hardened I/O interfaces**: device objects are created with a secure default descriptor (SYSTEM and administrators only) unless the driver declares a broader one; sandboxed apps never open `\Device\...` directly (they go through brokers and permissions); third-party drivers' `METHOD_NEITHER` IOCTLs are refused unless declared; buffers are captured by the I/O manager and probed; the system-call fuzzer is extended to IOCTLs of every loaded driver.
5. **Anti-cheat** kernel drivers are incompatible with rule 2; games that require them will need a user-mode or attestation-based alternative. This is a deliberate trade-off.

## Install and launch (design)

1. **Install**: the installer reads the manifest (name, executables, profile, requested permissions, declared channels), derives the SID and key, creates the data folder with an ACL for the app SID, and records the app. Nothing is granted yet.
2. **First use of a permission**: the permission service asks the user (allow once, allow, deny); the decision is per app.
3. **Launch**: the launcher (a broker) calls the kernel to create the process in the app's sandbox (`PsCreateSandboxedProcess`; a user-mode service for it comes with `NtCreateUserProcess`), passing pre-opened handles for persistent file grants.
4. **Uninstall** removes the folder, the grants and the record.

## Status

| Piece | State |
| --- | --- |
| App SID derivation, app key, app number | Done (`kernel/sb/sandbox.c`) |
| Strict profile on AppContainer (lowbox) tokens with capability SIDs; compat / performance on per-app restricted tokens | Done |
| Private named-object directory and `\BaseNamedObjects` redirection | Done (`kernel/ob/obinit.c`) |
| File policy (own folder, system read-only, no `..`/streams/raw devices) | Done (`kernel/io/filesvc.c`) |
| System-call filter (strict allowlist, deny-always list) | Done (`kernel/ke/syscall.c`) |
| Sandbox inherited by child processes, never left | Done (`kernel/ps/create.c`) |
| `NtQueryInformationProcess(ProcessOnoAppSandboxInformation)` | Done |
| Permission bits and `SbCheckPermission` | Done; enforced as each subsystem arrives |
| Boot tests: ~25 kernel checks, ONOSBTST.EXE run as a strict and as a compat app from user mode | Done |
| `\RPC Control` shared for connections, closed to names from sandboxed apps | Done |
| Data folder creation, file broker and picker, permission prompts | With file creation in the FAT driver and the Win32 layer |
| Launcher service, manifests, installer | With `NtCreateUserProcess` |
| Win32/GUI/IPC isolation, user-mode driver host, IOMMU domains | Design above |

## Provenance (clean room)

Written for OnoOS from public documentation only: Microsoft Learn ("AppContainer isolation", "Implementing an AppContainer", "Restricted Tokens", "Mandatory Integrity Control", "User Interface Privilege Isolation", "Kernel object namespaces", "Object Namespaces", "Well-known SIDs", "Security Identifiers", "Windows Driver Kit: Securing device objects", "IOMMU-based DMA remapping", "User-Mode Driver Framework"); GrapheneOS's public feature and permission documentation; the Chromium project's public sandbox design document. No code of Windows, ReactOS, Wine, Chromium, Android or GrapheneOS was used or read. Numeric values that applications see (SID formats, status codes) follow the documentation; the structures and policies are OnoOS's own.
