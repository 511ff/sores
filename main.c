#include <ntifs.h>
#include <ntddk.h>
#include <wdm.h>
#include <ntstrsafe.h>
#include "Native.h"
#include "Global.h"
#include "ObCallbacks.h"
#include "PsNotify.h"
#include "Utils.h"

// تعريف المتغيرات العامة
PDRIVER_OBJECT g_pDriverObject = NULL;
DYNDATA g_DynData = { 0 };
DRIVERINFO DriverInfo = { 0 };

// تعريفات أساسية
typedef UCHAR BYTE;
typedef USHORT WORD;
typedef ULONG DWORD;
typedef WORD* PWORD;
typedef DWORD* PDWORD;

// تعريف RTL_CRITICAL_SECTION
typedef struct _RTL_CRITICAL_SECTION {
    PVOID DebugInfo;
    LONG LockCount;
    LONG RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
} RTL_CRITICAL_SECTION, * PRTL_CRITICAL_SECTION;

// تعريف GDI_HANDLE_BUFFER
#define GDI_BATCH_BUFFER_SIZE 64
typedef HANDLE GDI_HANDLE_BUFFER[GDI_BATCH_BUFFER_SIZE];

// تعريف FLS_MAXIMUM_AVAILABLE
#define FLS_MAXIMUM_AVAILABLE 128

// تعريف IMAGE_DOS_SIGNATURE وغيرها
#define IMAGE_DOS_SIGNATURE 0x5A4D     // MZ
#define IMAGE_NT_SIGNATURE 0x00004550  // PE00
#define IMAGE_DIRECTORY_ENTRY_EXPORT 0
#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES 16

// تعريف IMAGE_DATA_DIRECTORY
typedef struct _IMAGE_DATA_DIRECTORY {
    ULONG VirtualAddress;
    ULONG Size;
} IMAGE_DATA_DIRECTORY, * PIMAGE_DATA_DIRECTORY;

// تعريف IMAGE_FILE_HEADER
typedef struct _IMAGE_FILE_HEADER {
    USHORT Machine;
    USHORT NumberOfSections;
    ULONG TimeDateStamp;
    ULONG PointerToSymbolTable;
    ULONG NumberOfSymbols;
    USHORT SizeOfOptionalHeader;
    USHORT Characteristics;
} IMAGE_FILE_HEADER, * PIMAGE_FILE_HEADER;

// تعريف IMAGE_OPTIONAL_HEADER64
typedef struct _IMAGE_OPTIONAL_HEADER64 {
    USHORT Magic;
    UCHAR MajorLinkerVersion;
    UCHAR MinorLinkerVersion;
    ULONG SizeOfCode;
    ULONG SizeOfInitializedData;
    ULONG SizeOfUninitializedData;
    ULONG AddressOfEntryPoint;
    ULONG BaseOfCode;
    ULONGLONG ImageBase;
    ULONG SectionAlignment;
    ULONG FileAlignment;
    USHORT MajorOperatingSystemVersion;
    USHORT MinorOperatingSystemVersion;
    USHORT MajorImageVersion;
    USHORT MinorImageVersion;
    USHORT MajorSubsystemVersion;
    USHORT MinorSubsystemVersion;
    ULONG Win32VersionValue;
    ULONG SizeOfImage;
    ULONG SizeOfHeaders;
    ULONG CheckSum;
    USHORT Subsystem;
    USHORT DllCharacteristics;
    ULONGLONG SizeOfStackReserve;
    ULONGLONG SizeOfStackCommit;
    ULONGLONG SizeOfHeapReserve;
    ULONGLONG SizeOfHeapCommit;
    ULONG LoaderFlags;
    ULONG NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER64, * PIMAGE_OPTIONAL_HEADER64;

// تعريف IMAGE_NT_HEADERS64
typedef struct _IMAGE_NT_HEADERS64 {
    ULONG Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64, * PIMAGE_NT_HEADERS64;

typedef IMAGE_NT_HEADERS64 IMAGE_NT_HEADERS;
typedef PIMAGE_NT_HEADERS64 PIMAGE_NT_HEADERS;

// تعريف IMAGE_DOS_HEADER
typedef struct _IMAGE_DOS_HEADER {
    USHORT e_magic;
    USHORT e_cblp;
    USHORT e_cp;
    USHORT e_crlc;
    USHORT e_cparhdr;
    USHORT e_minalloc;
    USHORT e_maxalloc;
    USHORT e_ss;
    USHORT e_sp;
    USHORT e_csum;
    USHORT e_ip;
    USHORT e_cs;
    USHORT e_lfarlc;
    USHORT e_ovno;
    USHORT e_res[4];
    USHORT e_oemid;
    USHORT e_oeminfo;
    USHORT e_res2[10];
    LONG e_lfanew;
} IMAGE_DOS_HEADER, * PIMAGE_DOS_HEADER;

// تعريف IMAGE_EXPORT_DIRECTORY
typedef struct _IMAGE_EXPORT_DIRECTORY {
    ULONG Characteristics;
    ULONG TimeDateStamp;
    USHORT MajorVersion;
    USHORT MinorVersion;
    ULONG Name;
    ULONG Base;
    ULONG NumberOfFunctions;
    ULONG NumberOfNames;
    ULONG AddressOfFunctions;
    ULONG AddressOfNames;
    ULONG AddressOfNameOrdinals;
} IMAGE_EXPORT_DIRECTORY, * PIMAGE_EXPORT_DIRECTORY;

// تعريف PEB_LDR_DATA
typedef struct _PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    HANDLE SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
    PVOID EntryInProgress;
    BOOLEAN ShutdownInProgress;
    HANDLE ShutdownThreadId;
} PEB_LDR_DATA, * PPEB_LDR_DATA;

typedef struct _RTL_USER_PROCESS_PARAMETERS {
    BYTE Reserved1[16];
    PVOID Reserved2[10];
    UNICODE_STRING ImagePathName;
    UNICODE_STRING CommandLine;
} RTL_USER_PROCESS_PARAMETERS, * PRTL_USER_PROCESS_PARAMETERS;

typedef struct _PEB {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    union {
        BOOLEAN BitField;
        struct {
            BOOLEAN ImageUsesLargePages : 1;
            BOOLEAN IsProtectedProcess : 1;
            BOOLEAN IsImageDynamicallyRelocated : 1;
            BOOLEAN SkipPatchingUser32Forwarders : 1;
            BOOLEAN IsPackagedProcess : 1;
            BOOLEAN IsAppContainer : 1;
            BOOLEAN IsProtectedProcessLight : 1;
            BOOLEAN SpareBits : 1;
        };
    };
    HANDLE Mutant;
    PVOID ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
    PVOID SubSystemData;
    PVOID ProcessHeap;
    PRTL_CRITICAL_SECTION FastPebLock;
    PVOID AtlThunkSListPtr;
    PVOID IFEOKey;
    union {
        ULONG CrossProcessFlags;
        struct {
            ULONG ProcessInJob : 1;
            ULONG ProcessInitializing : 1;
            ULONG ProcessUsingVEH : 1;
            ULONG ProcessUsingVCH : 1;
            ULONG ProcessUsingFTH : 1;
            ULONG ReservedBits0 : 27;
        };
    };
    union {
        PVOID KernelCallbackTable;
        PVOID UserSharedInfoPtr;
    };
    ULONG SystemReserved[1];
    ULONG AtlThunkSListPtr32;
    PVOID ApiSetMap;
    ULONG TlsExpansionCounter;
    PVOID TlsBitmap;
    ULONG TlsBitmapBits[2];
    PVOID ReadOnlySharedMemoryBase;
    PVOID HotpatchInformation;
    PVOID* ReadOnlyStaticServerData;
    PVOID AnsiCodePageData;
    PVOID OemCodePageData;
    PVOID UnicodeCaseTableData;
    ULONG NumberOfProcessors;
    ULONG NtGlobalFlag;
    LARGE_INTEGER CriticalSectionTimeout;
    SIZE_T HeapSegmentReserve;
    SIZE_T HeapSegmentCommit;
    SIZE_T HeapDeCommitTotalFreeThreshold;
    SIZE_T HeapDeCommitFreeBlockThreshold;
    ULONG NumberOfHeaps;
    PVOID* ProcessHeaps;
    PVOID GdiSharedHandleTable;
    PVOID ProcessStarterHelper;
    ULONG GdiDCAttributeList;
    PRTL_CRITICAL_SECTION LoaderLock;
    ULONG OSMajorVersion;
    ULONG OSMinorVersion;
    USHORT OSBuildNumber;
    USHORT OSCSDVersion;
    ULONG OSPlatformId;
    ULONG ImageSubsystem;
    ULONG ImageSubsystemMajorVersion;
    ULONG ImageSubsystemMinorVersion;
    ULONG_PTR ImageProcessAffinityMask;
    GDI_HANDLE_BUFFER HandleTable;
    PVOID PostProcessInitRoutine;
    PVOID TlsExpansionBitmap;
    ULONG TlsExpansionBitmapBits[32];
    ULONG SessionId;
    ULARGE_INTEGER AppCompatFlags;
    ULARGE_INTEGER AppCompatFlagsUser;
    PVOID pShimData;
    PVOID AppCompatInfo;
    UNICODE_STRING CSDVersion;
    PVOID ActivationContextData;
    PVOID ProcessAssemblyStorageMap;
    PVOID SystemDefaultActivationContextData;
    PVOID SystemAssemblyStorageMap;
    SIZE_T MinimumStackCommit;
    PVOID* FlsCallback;
    LIST_ENTRY FlsListHead;
    PVOID FlsBitmap;
    ULONG FlsBitmapBits[FLS_MAXIMUM_AVAILABLE / (sizeof(ULONG) * 8)];
    ULONG FlsHighIndex;
    PVOID WerRegistrationData;
    PVOID WerShipAssertPtr;
    PVOID pContextData;
    PVOID pImageHeaderHash;
    union {
        ULONG TracingFlags;
        struct {
            ULONG HeapTracingEnabled : 1;
            ULONG CritSecTracingEnabled : 1;
            ULONG LibLoaderTracingEnabled : 1;
            ULONG SpareTracingBits : 29;
        };
    };
    ULONGLONG CsrServerReadOnlySharedMemoryBase;
} PEB, * PPEB;

// تعريف LDR_DATA_TABLE_ENTRY
typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
    ULONG Flags;
    USHORT LoadCount;
    USHORT TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
} LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;

// تعريف PsLoadedModuleList و PsThreadType
extern PLIST_ENTRY PsLoadedModuleList;
extern POBJECT_TYPE* PsThreadType;

// تعريفات لـ Hook Ricochet Telemetry
typedef NTSTATUS(*PBD_EVENT_LOG_RECORD_EVENTS_MIXED)(PVOID This, PVOID Events, ULONG Count);
PBD_EVENT_LOG_RECORD_EVENTS_MIXED OriginalRecordEventsMixed = NULL;

// تعريف دوال غير معرفة
NTSYSAPI PPEB NTAPI PsGetProcessPeb(PEPROCESS Process);
NTSYSAPI POBJECT_TYPE NTAPI ObGetObjectType(PVOID Object);
NTSYSAPI NTSTATUS NTAPI ObReferenceObjectByName(
    PUNICODE_STRING ObjectName,
    ULONG Attributes,
    PACCESS_STATE AccessState,
    ACCESS_MASK DesiredAccess,
    POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode,
    PVOID ParseContext,
    PVOID* Object
);

// تعريف PLOAD_IMAGE_NOTIFY_ROUTINE باستخدام IMAGE_INFO من ntddk.h
typedef VOID(*PLOAD_IMAGE_NOTIFY_ROUTINE)(
    PUNICODE_STRING FullImageName,
    HANDLE ProcessId,
    PIMAGE_INFO ImageInfo
    );

// دالة stub للـ hook
NTSTATUS MyHookStub(PVOID This, PVOID Events, ULONG Count) {
    UNREFERENCED_PARAMETER(This);
    UNREFERENCED_PARAMETER(Events);
    UNREFERENCED_PARAMETER(Count);
    return STATUS_SUCCESS;
}

// دالة للعثور على PID لعملية COD باستخدام ZwQuerySystemInformation
HANDLE GetCodPid() {
    ULONG bufferSize = 0;
    PVOID buffer = NULL;
    PSYSTEM_PROCESS_INFORMATION spi = NULL;
    NTSTATUS status = STATUS_SUCCESS;
    UNICODE_STRING processName;
    RtlInitUnicodeString(&processName, L"cod.exe");

    ZwQuerySystemInformation(5 /* SystemProcessInformation */, NULL, 0, &bufferSize);
    buffer = ExAllocatePoolWithTag(NonPagedPool, bufferSize, 'Grok');
    if (!buffer) return NULL;

    status = ZwQuerySystemInformation(5 /* SystemProcessInformation */, buffer, bufferSize, NULL);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(buffer, 'Grok');
        return NULL;
    }

    spi = (PSYSTEM_PROCESS_INFORMATION)buffer;
    HANDLE pid = NULL;
    while (spi->NextEntryOffset) {
        if (RtlEqualUnicodeString(&spi->ImageName, &processName, TRUE)) {
            pid = spi->UniqueProcessId;
            break;
        }
        spi = (PSYSTEM_PROCESS_INFORMATION)((PCHAR)spi + spi->NextEntryOffset);
    }

    ExFreePoolWithTag(buffer, 'Grok');
    return pid;
}

// دالة للحصول على base address لموديول في عملية أخرى
PVOID GetModuleBaseInProcess(PEPROCESS Process, UNICODE_STRING* ModuleName) {
    PPEB Peb = PsGetProcessPeb(Process);
    if (!Peb) return NULL;

    KAPC_STATE ApcState;
    KeStackAttachProcess((PRKPROCESS)Process, &ApcState);

    PPEB_LDR_DATA Ldr = Peb->Ldr;
    if (!Ldr) {
        KeUnstackDetachProcess(&ApcState);
        return NULL;
    }

    for (PLIST_ENTRY Entry = Ldr->InLoadOrderModuleList.Flink; Entry != &Ldr->InLoadOrderModuleList; Entry = Entry->Flink) {
        PLDR_DATA_TABLE_ENTRY LdrEntry = CONTAINING_RECORD(Entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        if (RtlEqualUnicodeString(&LdrEntry->BaseDllName, ModuleName, TRUE)) {
            PVOID Base = LdrEntry->DllBase;
            KeUnstackDetachProcess(&ApcState);
            return Base;
        }
    }

    KeUnstackDetachProcess(&ApcState);
    return NULL;
}

// دالة للحصول على عنوان دالة exported في موديول
PVOID GetExportAddress(PVOID ModuleBase, const char* ExportName) {
    PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)ModuleBase;
    if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((PUCHAR)ModuleBase + DosHeader->e_lfanew);
    if (NtHeaders->Signature != IMAGE_NT_SIGNATURE) return NULL;

    PIMAGE_EXPORT_DIRECTORY ExportDir = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)ModuleBase + NtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    if (!ExportDir) return NULL;

    PDWORD Names = (PDWORD)((PUCHAR)ModuleBase + ExportDir->AddressOfNames);
    PWORD Ordinals = (PWORD)((PUCHAR)ModuleBase + ExportDir->AddressOfNameOrdinals);
    PDWORD Functions = (PDWORD)((PUCHAR)ModuleBase + ExportDir->AddressOfFunctions);

    for (ULONG i = 0; i < ExportDir->NumberOfNames; i++) {
        const char* Name = (const char*)((PUCHAR)ModuleBase + Names[i]);
        if (strcmp(Name, ExportName) == 0) {
            return (PVOID)((PUCHAR)ModuleBase + Functions[Ordinals[i]]);
        }
    }
    return NULL;
}

// دالة للحصول على عنوان دالة في عملية أخرى
PVOID GetProcAddressInProcess(PEPROCESS Process, const char* FuncName) {
    UNICODE_STRING ModuleName;
    RtlInitUnicodeString(&ModuleName, L"cod.exe");

    PVOID ModuleBase = GetModuleBaseInProcess(Process, &ModuleName);
    if (!ModuleBase) return NULL;

    return GetExportAddress(ModuleBase, FuncName);
}

NTSTATUS HookRicochetTelemetry() {
    PEPROCESS codProcess = NULL;
    NTSTATUS status = PsLookupProcessByProcessId(GetCodPid(), &codProcess);
    if (NT_SUCCESS(status) && codProcess) {
        PVOID targetFunc = GetProcAddressInProcess(codProcess, "bdEventLog::RecordEventsMixed");
        if (targetFunc) {
            KIRQL oldIrql;
            KeRaiseIrql(HIGH_LEVEL, &oldIrql);
            OriginalRecordEventsMixed = (PBD_EVENT_LOG_RECORD_EVENTS_MIXED)InterlockedExchangePointer((PVOID*)&targetFunc, (PVOID)MyHookStub);
            KeLowerIrql(oldIrql);
        }
        ObDereferenceObject(codProcess);
    }
    return STATUS_SUCCESS;
}

NTSTATUS RestoreRicochetTelemetry() {
    if (OriginalRecordEventsMixed) {
        PEPROCESS codProcess = NULL;
        NTSTATUS status = PsLookupProcessByProcessId(GetCodPid(), &codProcess);
        if (NT_SUCCESS(status) && codProcess) {
            PVOID targetFunc = GetProcAddressInProcess(codProcess, "bdEventLog::RecordEventsMixed");
            if (targetFunc) {
                KIRQL oldIrql;
                KeRaiseIrql(HIGH_LEVEL, &oldIrql);
                InterlockedExchangePointer((PVOID*)&targetFunc, (PVOID)OriginalRecordEventsMixed);
                KeLowerIrql(oldIrql);
            }
            ObDereferenceObject(codProcess);
        }
    }
    return STATUS_SUCCESS;
}

// دالة لإخفاء ثريد من PspCidTable
VOID HideThread(HANDLE ThreadId) {
    PETHREAD ThreadObject;
    NTSTATUS status = PsLookupThreadByThreadId(ThreadId, &ThreadObject);
    if (NT_SUCCESS(status)) {
        PLIST_ENTRY CidEntry = (PLIST_ENTRY)((ULONG_PTR)ThreadObject + 0x4b8);
        if (MmIsAddressValid(CidEntry)) {
            RemoveEntryList(CidEntry);
        }
        ObDereferenceObject(ThreadObject);
    }
}

// دالة لتغيير اسم الدرايفر ديناميكيًا
VOID RandomizeDriverName(UNICODE_STRING* DriverName) {
    LARGE_INTEGER time;
    KeQuerySystemTime(&time);
    WCHAR randomName[64];
    RtlStringCbPrintfW(randomName, sizeof(randomName), L"\\Driver\\Sys%08X", (ULONG)(time.QuadPart & 0xFFFFFFFF));
    RtlInitUnicodeString(DriverName, randomName);
}

// Hook لـ PsSetLoadImageNotifyRoutine
PLOAD_IMAGE_NOTIFY_ROUTINE OriginalImageNotifyRoutine = NULL;

VOID MyPsLoadImageNotifyRoutine(
    PUNICODE_STRING FullImageName,
    HANDLE ProcessId,
    PIMAGE_INFO ImageInfo
) {
    UNREFERENCED_PARAMETER(FullImageName);
    UNREFERENCED_PARAMETER(ProcessId);
    if (ImageInfo && g_pDriverObject && ImageInfo->ImageBase == g_pDriverObject->DriverStart) {
        return;
    }
    if (OriginalImageNotifyRoutine) {
        OriginalImageNotifyRoutine(FullImageName, ProcessId, ImageInfo);
    }
}

NTSTATUS HookPsSetLoadImageNotifyRoutine() {
    NTSTATUS status = PsSetLoadImageNotifyRoutine(MyPsLoadImageNotifyRoutine);
    if (NT_SUCCESS(status)) {
        OriginalImageNotifyRoutine = MyPsLoadImageNotifyRoutine;
    }
    return status;
}

NTSTATUS CheckOSVersion() {
    RTL_OSVERSIONINFOEXW VersionInfo = { 0 };
    VersionInfo.dwOSVersionInfoSize = sizeof(VersionInfo);
    NTSTATUS status = RtlGetVersion(&VersionInfo);
    if (!NT_SUCCESS(status)) return STATUS_UNSUCCESSFUL;
    if (VersionInfo.dwMajorVersion == 10 && VersionInfo.dwMinorVersion == 0 && VersionInfo.dwBuildNumber >= 10240)
        return STATUS_SUCCESS;
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS LoadBlocker() {
    NTSTATUS status = InitDynamicData();
    if (!NT_SUCCESS(status)) return STATUS_UNSUCCESSFUL;
    return STATUS_SUCCESS;
}

VOID HideDriver() {
    UNICODE_STRING driverName;
    RtlInitUnicodeString(&driverName, L"\\Driver\\RTKT00");
    PDRIVER_OBJECT driverObject = NULL;
    POBJECT_TYPE objectType = NULL;
    NTSTATUS status;

    if (!g_pDriverObject) return;

    objectType = ObGetObjectType(g_pDriverObject);
    if (!objectType) return;

    status = ObReferenceObjectByName(&driverName, OBJ_CASE_INSENSITIVE, NULL, 0, objectType, KernelMode, NULL, (PVOID*)&driverObject);
    if (NT_SUCCESS(status)) {
        if (PsLoadedModuleList && MmIsAddressValid(PsLoadedModuleList)) {
            KIRQL oldIrql = KeRaiseIrqlToDpcLevel();
            for (PLIST_ENTRY link = PsLoadedModuleList->Flink; link != PsLoadedModuleList; link = link->Flink) {
                if (!MmIsAddressValid(link)) break;
                PLDR_DATA_TABLE_ENTRY entry = CONTAINING_RECORD(link, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
                if (!MmIsAddressValid(entry)) continue;
                if (entry->DllBase == g_pDriverObject->DriverStart) {
                    RemoveEntryList(&entry->InLoadOrderLinks);
                    break;
                }
            }
            KeLowerIrql(oldIrql);
        }
        ObDereferenceObject(driverObject);
    }
}

NTSTATUS IOControl(DEVICE_OBJECT* pDeviceObject, IRP* Irp) {
    UNREFERENCED_PARAMETER(pDeviceObject);
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    IO_STACK_LOCATION* pStackLoc = IoGetCurrentIrpStackLocation(Irp);
    if (pStackLoc) {
        switch (pStackLoc->Parameters.DeviceIoControl.IoControlCode) {
        case CTL_GET_DRIVERINFO:
            if (Irp->AssociatedIrp.SystemBuffer) {
                DRIVERNAME name = *(DRIVERNAME*)Irp->AssociatedIrp.SystemBuffer;
                GetDriverInformation(name.Name, g_pDriverObject, &DriverInfo.Base, &DriverInfo.Size);
                status = STATUS_SUCCESS;
            }
            else {
                status = STATUS_INVALID_PARAMETER;
            }
            break;
        case CTL_DISABLE_OB_CALLBACKS:
            DisableObCallbacks();
            status = STATUS_SUCCESS;
            break;
        case CTL_RESTORE_OB_CALLBACKS:
            RestoreObCallbacks();
            status = STATUS_SUCCESS;
            break;
        case CTL_DISABLE_IMAGE_CALLBACK:
            DisablePsImageCallback();
            status = STATUS_SUCCESS;
            break;
        case CTL_DISABLE_PROCESS_CALLBACK:
            DisablePsProcessCallback();
            status = STATUS_SUCCESS;
            break;
        case CTL_DISABLE_THREAD_CALLBACK:
            DisablePsThreadCallback();
            status = STATUS_SUCCESS;
            break;
        default:
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        Irp->IoStatus.Status = status;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
    }
    return status;
}

NTSTATUS MJCreateAndClose(DEVICE_OBJECT* pDeviceObject, IRP* Irp) {
    UNREFERENCED_PARAMETER(pDeviceObject);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT pDriver) {
    UNICODE_STRING usDosDeviceName;
    RtlInitUnicodeString(&usDosDeviceName, L"\\DosDevices\\RTKT00");
    IoDeleteSymbolicLink(&usDosDeviceName);
    RestoreObCallbacks();
    RestoreRicochetTelemetry();
    PsRemoveLoadImageNotifyRoutine(MyPsLoadImageNotifyRoutine);
    IoDeleteDevice(pDriver->DeviceObject);
}

PVOID GetSystemModuleBase(LPCWSTR name) {
    if (!PsLoadedModuleList || !MmIsAddressValid(PsLoadedModuleList)) return NULL;
    UNICODE_STRING DriverName;
    RtlInitUnicodeString(&DriverName, name);
    KIRQL oldIrql = KeRaiseIrqlToDpcLevel();
    for (PLIST_ENTRY link = PsLoadedModuleList->Flink; link != PsLoadedModuleList; link = link->Flink) {
        if (!MmIsAddressValid(link)) break;
        PLDR_DATA_TABLE_ENTRY entry = CONTAINING_RECORD(link, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        if (!MmIsAddressValid(entry) || !MmIsAddressValid(entry->BaseDllName.Buffer)) continue;
        if (RtlEqualUnicodeString(&DriverName, &entry->BaseDllName, TRUE)) {
            PVOID base = entry->DllBase;
            KeLowerIrql(oldIrql);
            return base;
        }
    }
    KeLowerIrql(oldIrql);
    return NULL;
}

BOOLEAN IsDriverValid(PVOID driverBase) {
    if (!driverBase || !MmIsAddressValid(driverBase)) return FALSE;
    UCHAR* driverCode = (UCHAR*)driverBase;
    return (driverCode[0] == 'M' && driverCode[1] == 'Z');
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    NTSTATUS status = CheckOSVersion();
    if (!NT_SUCCESS(status)) return status;

    if (DriverObject == NULL) return STATUS_SUCCESS; // kdmapper mode

    g_pDriverObject = DriverObject;
    status = LoadBlocker();
    if (!NT_SUCCESS(status)) return status;

    UNICODE_STRING usDosDeviceName, usSymLinkName;
    RtlInitUnicodeString(&usDosDeviceName, L"\\DosDevices\\RTKT00");
    RandomizeDriverName(&usDosDeviceName);
    RtlInitUnicodeString(&usSymLinkName, L"\\??\\RTKT00");
    RandomizeDriverName(&usSymLinkName);

    PDEVICE_OBJECT DeviceObject = NULL;

    status = IoCreateDevice(DriverObject, 0, &usDosDeviceName, FILE_DEVICE_UNKNOWN, 0, FALSE, &DeviceObject);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&usSymLinkName, &usDosDeviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(DeviceObject);
        return status;
    }

    HideDriver();
    HookPsSetLoadImageNotifyRoutine();

    PVOID ricochetDriver = GetSystemModuleBase(L"randgrid.sys");
    if (ricochetDriver && IsDriverValid(ricochetDriver)) {
        DRIVERNAME gemmaDriverName = { L"randgrid.sys" };
        GetDriverInformation(gemmaDriverName.Name, g_pDriverObject, &DriverInfo.Base, &DriverInfo.Size);
        DisableObCallbacks();
        HookRicochetTelemetry();
    }

    HANDLE currentThreadId = PsGetCurrentThreadId();
    HideThread(currentThreadId);

    DriverObject->MajorFunction[IRP_MJ_CREATE] = MJCreateAndClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = MJCreateAndClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = IOControl;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}