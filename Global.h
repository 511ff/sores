#pragma once

#ifndef GLOBAL_H
#define GLOBAL_H

#include <ntifs.h>
#include <ntddk.h>

#define kprintf(FORMAT, ...) DbgPrintEx(77, 0, FORMAT, __VA_ARGS__)

#define DeviceName L"\\Device\\RTKT00"
#define DosDeviceName L"\\DosDevices\\RTKT00"

#define CTL_GET_DRIVERINFO CTL_CODE(FILE_DEVICE_UNKNOWN, 0x701, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define CTL_DISABLE_OB_CALLBACKS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x702, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define CTL_RESTORE_OB_CALLBACKS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x703, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define CTL_DISABLE_IMAGE_CALLBACK CTL_CODE(FILE_DEVICE_UNKNOWN, 0x704, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define CTL_DISABLE_PROCESS_CALLBACK CTL_CODE(FILE_DEVICE_UNKNOWN, 0x705, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define CTL_DISABLE_THREAD_CALLBACK CTL_CODE(FILE_DEVICE_UNKNOWN, 0x706, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)

typedef struct _DRIVERINFO {
    UINT64 Base;
    UINT64 Size;
} DRIVERINFO, * PDRIVERINFO;

typedef struct _DRIVERNAME {
    wchar_t Name[32];
} DRIVERNAME, * PDRIVERNAME;

typedef struct _DYNDATA {
    UINT64 CallbackListOffset;
} DYNDATA, * PDYNDATA;

NTSYSAPI NTSTATUS NTAPI ZwWaitForSingleObject(
    _In_ HANDLE Handle,
    _In_ BOOLEAN Alertable,
    _In_opt_ PLARGE_INTEGER Timeout
);

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    _In_ ULONG SystemInformationClass,
    _Out_writes_bytes_opt_(SystemInformationLength) PVOID SystemInformation,
    _In_ ULONG SystemInformationLength,
    _Out_opt_ PULONG ReturnLength
);

extern PDRIVER_OBJECT g_pDriverObject;
extern DYNDATA g_DynData;
extern DRIVERINFO DriverInfo;

#endif // !GLOBAL_H