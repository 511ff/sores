#pragma once

#ifndef NATIVE_H
#define NATIVE_H

#include <ntifs.h>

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

#define Mask3Bits(Ptr) ((PVOID)((ULONG_PTR)(Ptr) & ~0x7))

#endif // !NATIVE_H