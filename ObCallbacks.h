#pragma once

#ifndef OBCALLBACKS_H
#define OBCALLBACKS_H

#include <ntifs.h>
#include <ntddk.h>
#include "Global.h"

// تعريفات الأنواع إذا لم تكن موجودة في ntifs.h
typedef struct _OB_PRE_OPERATION_INFORMATION* POB_PRE_OPERATION_INFORMATION;
typedef struct _OB_POST_OPERATION_INFORMATION* POB_POST_OPERATION_INFORMATION;

typedef enum _OB_PREOP_CALLBACK_STATUS {
    OB_PREOP_SUCCESS = 0
} OB_PREOP_CALLBACK_STATUS;

typedef OB_PREOP_CALLBACK_STATUS(*OB_PRE_OPERATION_CALLBACK)(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation
    );

typedef VOID(*OB_POST_OPERATION_CALLBACK)(
    _In_ PVOID RegistrationContext,
    _In_ POB_POST_OPERATION_INFORMATION OperationInformation
    );

typedef struct _OBJECT_CALLBACK_ENTRY {
    LIST_ENTRY CallbackList;
    PVOID PreOperation;
    PVOID PostOperation;
    UNICODE_STRING Altitude;
} OBJECT_CALLBACK_ENTRY, * POBJECT_CALLBACK_ENTRY;

typedef struct _OB_CALLBACK_ADDRESSES {
    PVOID pProcPreCallback;
    PVOID pProcPostCallback;
    PVOID pThreadPreCallback;
    PVOID pThreadPostCallback;
    OB_PRE_OPERATION_CALLBACK OrigProcPre;
    OB_POST_OPERATION_CALLBACK OrigProcPost;
    OB_PRE_OPERATION_CALLBACK OrigThreadPre;
    OB_POST_OPERATION_CALLBACK OrigThreadPost;
} OB_CALLBACK_ADDRESSES, * POB_CALLBACK_ADDRESSES;

VOID SaveOrigObCallbacks();
VOID DisableObCallbacks();
VOID RestoreObCallbacks();
VOID EnumerateObCallbacks(
    _In_ POBJECT_TYPE ObjectType,
    _In_ UINT64 Base,
    _In_ UINT64 Size,
    _Out_ UINT64* pPreCallbackAddress,
    _Out_ UINT64* pPostCallbackAddress
);
OB_PREOP_CALLBACK_STATUS DummyObjectPreCallback(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation
);
VOID DummyObjectPostCallback(
    _In_ PVOID RegistrationContext,
    _In_ POB_POST_OPERATION_INFORMATION OperationInformation
);

#endif // !OBCALLBACKS_H