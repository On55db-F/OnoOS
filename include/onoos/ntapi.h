// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Native API exported by ntdll.dll, for native programs (onoinit) and the
// other system DLLs. Prototypes follow the Microsoft Learn documentation of
// the Nt*/Zw* and Rtl* routines. Only what OnoOS implements is declared.

#ifndef ONOOS_NTAPI_H
#define ONOOS_NTAPI_H

#include <stdarg.h>
#include <onoos/ntdef.h>
#include <onoos/peb.h>
#include <onoos/ntseapi.h>
#include <onoos/context.h>
#include <onoos/ntsysinfo.h>
#include <onoos/ntversion.h>

#ifdef ONOOS_BUILDING_NTDLL
#define NTSYSAPI
#else
#define NTSYSAPI __declspec(dllimport)
#endif

#include <onoos/rtlsec.h>
#include <onoos/ntlpcapi.h>

// System services (one SYSCALL each, see include/onoos/syscall.h).
NTSYSAPI NTSTATUS NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus);
NTSYSAPI NTSTATUS NtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus);
NTSYSAPI NTSTATUS NtDisplayString(const UNICODE_STRING *String);
NTSYSAPI NTSTATUS NtAllocateVirtualMemory(HANDLE ProcessHandle, void **BaseAddress, ULONG_PTR ZeroBits,
                                          SIZE_T *RegionSize, ULONG AllocationType, ULONG Protect);
NTSYSAPI NTSTATUS NtFreeVirtualMemory(HANDLE ProcessHandle, void **BaseAddress, SIZE_T *RegionSize,
                                      ULONG FreeType);
NTSYSAPI NTSTATUS NtProtectVirtualMemory(HANDLE ProcessHandle, void **BaseAddress, SIZE_T *RegionSize,
                                         ULONG NewProtect, ULONG *OldProtect);
NTSYSAPI NTSTATUS NtYieldExecution(void);
NTSYSAPI NTSTATUS NtQuerySystemTime(LARGE_INTEGER *SystemTime);
NTSYSAPI NTSTATUS NtQueryVirtualMemory(HANDLE ProcessHandle, const void *BaseAddress, ULONG MemoryInformationClass,
                                       void *MemoryInformation, SIZE_T Length, SIZE_T *ReturnLength);
NTSYSAPI NTSTATUS NtClose(HANDLE Handle);
NTSYSAPI NTSTATUS NtDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle,
                                    HANDLE *TargetHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes,
                                    ULONG Options);
NTSYSAPI NTSTATUS NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, const LARGE_INTEGER *Timeout);
NTSYSAPI NTSTATUS NtWaitForMultipleObjects(ULONG Count, const HANDLE *Handles, WAIT_TYPE WaitType,
                                           BOOLEAN Alertable, const LARGE_INTEGER *Timeout);
NTSYSAPI NTSTATUS NtDelayExecution(BOOLEAN Alertable, const LARGE_INTEGER *DelayInterval);
NTSYSAPI NTSTATUS NtCreateEvent(HANDLE *EventHandle, ACCESS_MASK DesiredAccess,
                                const OBJECT_ATTRIBUTES *ObjectAttributes, EVENT_TYPE EventType,
                                BOOLEAN InitialState);
NTSYSAPI NTSTATUS NtOpenEvent(HANDLE *EventHandle, ACCESS_MASK DesiredAccess,
                              const OBJECT_ATTRIBUTES *ObjectAttributes);
NTSYSAPI NTSTATUS NtSetEvent(HANDLE EventHandle, LONG *PreviousState);
NTSYSAPI NTSTATUS NtResetEvent(HANDLE EventHandle, LONG *PreviousState);
NTSYSAPI NTSTATUS NtClearEvent(HANDLE EventHandle);
NTSYSAPI NTSTATUS NtCreateSection(HANDLE *SectionHandle, ACCESS_MASK DesiredAccess,
                                  const OBJECT_ATTRIBUTES *ObjectAttributes, const LARGE_INTEGER *MaximumSize,
                                  ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle);
NTSYSAPI NTSTATUS NtOpenSection(HANDLE *SectionHandle, ACCESS_MASK DesiredAccess,
                                const OBJECT_ATTRIBUTES *ObjectAttributes);
NTSYSAPI NTSTATUS NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, void **BaseAddress,
                                     ULONG_PTR ZeroBits, SIZE_T CommitSize, LARGE_INTEGER *SectionOffset,
                                     SIZE_T *ViewSize, SECTION_INHERIT InheritDisposition, ULONG AllocationType,
                                     ULONG Win32Protect);
NTSYSAPI NTSTATUS NtUnmapViewOfSection(HANDLE ProcessHandle, void *BaseAddress);
NTSYSAPI NTSTATUS NtQuerySection(HANDLE SectionHandle, ULONG SectionInformationClass, void *SectionInformation,
                                 SIZE_T Length, SIZE_T *ReturnLength);
NTSYSAPI NTSTATUS NtQueryInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass,
                                            void *ProcessInformation, ULONG Length, ULONG *ReturnLength);
NTSYSAPI NTSTATUS NtFlushVirtualMemory(HANDLE ProcessHandle, void **BaseAddress, SIZE_T *RegionSize,
                                       IO_STATUS_BLOCK *IoStatus);

// Files. Names are "\\SystemRoot\\..." or "\\Device\\<volume>\\..."; files are
// opened (FILE_OPEN), not created, and writes stay inside their size.
NTSYSAPI NTSTATUS NtCreateFile(HANDLE *FileHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *ObjectAttributes,
                               IO_STATUS_BLOCK *IoStatusBlock, const LARGE_INTEGER *AllocationSize,
                               ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions,
                               void *EaBuffer, ULONG EaLength);
NTSYSAPI NTSTATUS NtOpenFile(HANDLE *FileHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *ObjectAttributes,
                             IO_STATUS_BLOCK *IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions);
NTSYSAPI NTSTATUS NtReadFile(HANDLE FileHandle, HANDLE Event, void *ApcRoutine, void *ApcContext,
                             IO_STATUS_BLOCK *IoStatusBlock, void *Buffer, ULONG Length,
                             const LARGE_INTEGER *ByteOffset, const ULONG *Key);
NTSYSAPI NTSTATUS NtWriteFile(HANDLE FileHandle, HANDLE Event, void *ApcRoutine, void *ApcContext,
                              IO_STATUS_BLOCK *IoStatusBlock, const void *Buffer, ULONG Length,
                              const LARGE_INTEGER *ByteOffset, const ULONG *Key);
NTSYSAPI NTSTATUS NtQueryInformationFile(HANDLE FileHandle, IO_STATUS_BLOCK *IoStatusBlock, void *FileInformation,
                                         ULONG Length, ULONG FileInformationClass);
NTSYSAPI NTSTATUS NtSetInformationFile(HANDLE FileHandle, IO_STATUS_BLOCK *IoStatusBlock,
                                       const void *FileInformation, ULONG Length, ULONG FileInformationClass);

// User APCs: Routine(Argument1, Argument2, Argument3) runs in the target
// thread at its next alertable wait or NtTestAlert.
typedef void (*PPS_APC_ROUTINE)(void *Argument1, void *Argument2, void *Argument3);
NTSYSAPI NTSTATUS NtQueueApcThread(HANDLE ThreadHandle, PPS_APC_ROUTINE ApcRoutine, void *Argument1,
                                   void *Argument2, void *Argument3);
NTSYSAPI NTSTATUS NtTestAlert(void);
NTSYSAPI NTSTATUS NtAlertThread(HANDLE ThreadHandle);
NTSYSAPI NTSTATUS NtContinue(const CONTEXT *Context, BOOLEAN TestAlert);

// Security (tokens, access checks, object security).
NTSYSAPI NTSTATUS NtOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, HANDLE *TokenHandle);
NTSYSAPI NTSTATUS NtOpenProcessTokenEx(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes,
                                       HANDLE *TokenHandle);
NTSYSAPI NTSTATUS NtOpenThreadToken(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf,
                                    HANDLE *TokenHandle);
NTSYSAPI NTSTATUS NtOpenThreadTokenEx(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf,
                                      ULONG HandleAttributes, HANDLE *TokenHandle);
NTSYSAPI NTSTATUS NtQueryInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
                                          void *TokenInformation, ULONG TokenInformationLength,
                                          ULONG *ReturnLength);
NTSYSAPI NTSTATUS NtSetInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
                                        void *TokenInformation, ULONG TokenInformationLength);
NTSYSAPI NTSTATUS NtAdjustTokenPrivileges(HANDLE TokenHandle, BOOLEAN DisableAllPrivileges,
                                          TOKEN_PRIVILEGES *NewState, ULONG BufferLength,
                                          TOKEN_PRIVILEGES *PreviousState, ULONG *ReturnLength);
NTSYSAPI NTSTATUS NtDuplicateToken(HANDLE ExistingTokenHandle, ACCESS_MASK DesiredAccess,
                                   const OBJECT_ATTRIBUTES *ObjectAttributes, BOOLEAN EffectiveOnly,
                                   TOKEN_TYPE TokenType, HANDLE *NewTokenHandle);
NTSYSAPI NTSTATUS NtAccessCheck(PSECURITY_DESCRIPTOR SecurityDescriptor, HANDLE ClientToken,
                                ACCESS_MASK DesiredAccess, const GENERIC_MAPPING *GenericMapping,
                                PRIVILEGE_SET *PrivilegeSet, ULONG *PrivilegeSetLength,
                                ACCESS_MASK *GrantedAccess, NTSTATUS *AccessStatus);
NTSYSAPI NTSTATUS NtPrivilegeCheck(HANDLE ClientToken, PRIVILEGE_SET *RequiredPrivileges, BOOLEAN *Result);
NTSYSAPI NTSTATUS NtQuerySecurityObject(HANDLE Handle, SECURITY_INFORMATION SecurityInformation,
                                        PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Length,
                                        ULONG *LengthNeeded);
NTSYSAPI NTSTATUS NtSetSecurityObject(HANDLE Handle, SECURITY_INFORMATION SecurityInformation,
                                      PSECURITY_DESCRIPTOR SecurityDescriptor);
NTSYSAPI NTSTATUS NtAdjustGroupsToken(HANDLE TokenHandle, BOOLEAN ResetToDefault, TOKEN_GROUPS *NewState,
                                      ULONG BufferLength, TOKEN_GROUPS *PreviousState, ULONG *ReturnLength);
NTSYSAPI NTSTATUS NtCreateToken(HANDLE *TokenHandle, ACCESS_MASK DesiredAccess,
                                const OBJECT_ATTRIBUTES *ObjectAttributes, TOKEN_TYPE TokenType,
                                LUID *AuthenticationId, LARGE_INTEGER *ExpirationTime, TOKEN_USER *User,
                                TOKEN_GROUPS *Groups, TOKEN_PRIVILEGES *Privileges, TOKEN_OWNER *Owner,
                                TOKEN_PRIMARY_GROUP *PrimaryGroup, TOKEN_DEFAULT_DACL *DefaultDacl,
                                TOKEN_SOURCE *Source);
NTSYSAPI NTSTATUS NtFilterToken(HANDLE ExistingTokenHandle, ULONG Flags, TOKEN_GROUPS *SidsToDisable,
                                TOKEN_PRIVILEGES *PrivilegesToDelete, TOKEN_GROUPS *RestrictedSids,
                                HANDLE *NewTokenHandle);
NTSYSAPI NTSTATUS NtCompareTokens(HANDLE FirstTokenHandle, HANDLE SecondTokenHandle, BOOLEAN *Equal);
NTSYSAPI NTSTATUS NtAllocateLocallyUniqueId(LUID *Luid);
NTSYSAPI NTSTATUS NtAccessCheckByType(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID PrincipalSelfSid,
                                      HANDLE ClientToken, ACCESS_MASK DesiredAccess,
                                      const OBJECT_TYPE_LIST *ObjectTypeList, ULONG ObjectTypeListLength,
                                      const GENERIC_MAPPING *GenericMapping, PRIVILEGE_SET *PrivilegeSet,
                                      ULONG *PrivilegeSetLength, ACCESS_MASK *GrantedAccess,
                                      NTSTATUS *AccessStatus);
NTSYSAPI NTSTATUS NtAccessCheckByTypeResultList(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID PrincipalSelfSid,
                                                HANDLE ClientToken, ACCESS_MASK DesiredAccess,
                                                const OBJECT_TYPE_LIST *ObjectTypeList, ULONG ObjectTypeListLength,
                                                const GENERIC_MAPPING *GenericMapping, PRIVILEGE_SET *PrivilegeSet,
                                                ULONG *PrivilegeSetLength, ACCESS_MASK *GrantedAccessList,
                                                NTSTATUS *AccessStatusList);

// OnoOS logon sessions, for the LSA (SeTcbPrivilege): a new session for
// NtCreateToken, and its end (it goes away with its last token).
NTSYSAPI NTSTATUS NtCreateLogonSession(LUID *LogonId);
NTSYSAPI NTSTATUS NtDeleteLogonSession(const LUID *LogonId);

// Random bytes from the kernel's generator (at most 4096 per call).
NTSYSAPI NTSTATUS NtGetRandomBytes(void *Buffer, ULONG Length);
NTSYSAPI NTSTATUS NtQuerySystemInformation(ULONG SystemInformationClass, void *SystemInformation, ULONG Length,
                                           ULONG *ReturnLength);

// NT 10.0 version and KUSER_SHARED_DATA readers (ntdll, no system call).
NTSYSAPI ULONG NtGetTickCount(void);
NTSYSAPI NTSTATUS NtQueryPerformanceCounter(LARGE_INTEGER *PerformanceCounter, LARGE_INTEGER *PerformanceFrequency);
NTSYSAPI BOOLEAN RtlQueryPerformanceCounter(LARGE_INTEGER *PerformanceCounter);
NTSYSAPI BOOLEAN RtlQueryPerformanceFrequency(LARGE_INTEGER *PerformanceFrequency);
NTSYSAPI BOOLEAN RtlIsProcessorFeaturePresent(ULONG ProcessorFeature);
NTSYSAPI NTSTATUS RtlGetVersion(RTL_OSVERSIONINFOW *VersionInformation);
NTSYSAPI void RtlGetNtVersionNumbers(ULONG *MajorVersion, ULONG *MinorVersion, ULONG *BuildNumber);
NTSYSAPI NTSTATUS RtlVerifyVersionInfo(RTL_OSVERSIONINFOEXW *VersionInformation, ULONG TypeMask,
                                       uint64_t ConditionMask);
NTSYSAPI uint64_t VerSetConditionMask(uint64_t ConditionMask, ULONG TypeMask, uint8_t Condition);

// Asks the person at the console about Request, still pending on
// PortHandle (ntseapi.h ONO_SECURE_PROMPT). SeTcbPrivilege only.
NTSYSAPI NTSTATUS NtSecurePrompt(HANDLE PortHandle, PORT_MESSAGE *Request, ONO_SECURE_PROMPT *Prompt);

// AppContainers: a lowbox copy of ExistingTokenHandle confined to the
// package PackageSid with the given capability SIDs (HandleCount must be 0
// for now). See docs/SECURITY.md.
NTSYSAPI NTSTATUS NtCreateLowBoxToken(HANDLE *TokenHandle, HANDLE ExistingTokenHandle, ACCESS_MASK DesiredAccess,
                                      const OBJECT_ATTRIBUTES *ObjectAttributes, PSID PackageSid,
                                      ULONG CapabilityCount, SID_AND_ATTRIBUTES *Capabilities, ULONG HandleCount,
                                      HANDLE *Handles);
// The package SID of an AppContainer name (S-1-15-2 + 7 values: the first
// 28 bytes of SHA-256 over the name, ASCII letters lowered, as UTF-16LE,
// read as little-endian 32-bit values) and the SID of a named capability
// (S-1-15-3-1024 + 8 values: SHA-256 over the name, ASCII letters raised,
// as UTF-16LE). Sid must hold SECURITY_MAX_SID_SIZE bytes. Names: 1 to
// 256 UTF-16 code units.
NTSYSAPI NTSTATUS RtlDeriveAppContainerSidFromName(const WCHAR *Name, PSID Sid);
NTSYSAPI NTSTATUS RtlDeriveCapabilitySidFromName(const WCHAR *Name, PSID Sid);

// Impersonation. NtSetInformationThread supports ThreadImpersonationToken
// (a token handle, or NULL to stop impersonating).
NTSYSAPI NTSTATUS NtSetInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass,
                                         void *ThreadInformation, ULONG ThreadInformationLength);
NTSYSAPI NTSTATUS NtImpersonateThread(HANDLE ServerThreadHandle, HANDLE ClientThreadHandle,
                                      SECURITY_QUALITY_OF_SERVICE *SecurityQos);
NTSYSAPI NTSTATUS NtImpersonateAnonymousToken(HANDLE ThreadHandle);

// Enables or disables a privilege in the process token (or, with
// CurrentThread, the token the thread impersonates: STATUS_NO_TOKEN if none).
NTSYSAPI NTSTATUS RtlAdjustPrivilege(ULONG Privilege, BOOLEAN Enable, BOOLEAN CurrentThread, BOOLEAN *WasEnabled);
// Makes the calling thread impersonate a copy of its process token at the
// given level (ImpersonateSelf).
NTSYSAPI NTSTATUS RtlImpersonateSelf(SECURITY_IMPERSONATION_LEVEL ImpersonationLevel);

// NtQueryVirtualMemory information classes, NtDuplicateObject options.
#define MemoryBasicInformation    0
#ifndef DUPLICATE_CLOSE_SOURCE
#define DUPLICATE_CLOSE_SOURCE    0x00000001u
#define DUPLICATE_SAME_ACCESS     0x00000002u
#define DUPLICATE_SAME_ATTRIBUTES 0x00000004u
#endif

// Run-time library.
NTSYSAPI void RtlInitUnicodeString(UNICODE_STRING *Destination, const WCHAR *Source);
NTSYSAPI void RtlInitAnsiString(ANSI_STRING *Destination, const char *Source);
NTSYSAPI SIZE_T RtlCompareMemory(const void *Source1, const void *Source2, SIZE_T Length);
NTSYSAPI ONOOS_PEB *RtlGetCurrentPeb(void);

// Loader.
NTSYSAPI NTSTATUS LdrGetProcedureAddress(void *DllBase, const ANSI_STRING *Name, ULONG Ordinal, void **Address);

// C run-time routines that ntdll exports (as on Windows).
NTSYSAPI int _vsnprintf(char *Buffer, size_t Count, const char *Format, va_list Args);
NTSYSAPI int _snprintf(char *Buffer, size_t Count, const char *Format, ...);
NTSYSAPI size_t strlen(const char *String);
NTSYSAPI size_t wcslen(const WCHAR *String);
NTSYSAPI void *memcpy(void *Destination, const void *Source, size_t Count);
NTSYSAPI void *memmove(void *Destination, const void *Source, size_t Count);
NTSYSAPI void *memset(void *Destination, int Value, size_t Count);
NTSYSAPI int memcmp(const void *A, const void *B, size_t Count);

static inline ONOOS_TEB *NtCurrentTeb(void)
{
    ONOOS_TEB *Teb;
    __asm__("movq %%gs:0x30, %0" : "=r"(Teb));
    return Teb;
}

// Entry point of a native executable (subsystem NATIVE), called by ntdll
// once the process is initialised. Its return value is the exit status.
typedef NTSTATUS (*PNATIVE_PROCESS_STARTUP)(ONOOS_PEB *Peb);

#endif
