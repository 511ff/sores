#include <ntddk.h>
#include "Global.h"
#include "Native.h"
#include "ObCallbacks.h"

OB_CALLBACK_ADDRESSES ObAddys = { 0 };

VOID SaveOrigObCallbacks()
{
    if (DriverInfo.Base && DriverInfo.Size) {
        EnumerateObCallbacks(*PsProcessType, DriverInfo.Base, DriverInfo.Size, &ObAddys.pProcPreCallback, &ObAddys.pProcPostCallback);
        EnumerateObCallbacks(*PsThreadType, DriverInfo.Base, DriverInfo.Size, &ObAddys.pThreadPreCallback, &ObAddys.pThreadPostCallback);

        if (ObAddys.pProcPreCallback && MmIsAddressValid(ObAddys.pProcPreCallback))
            ObAddys.OrigProcPre = *(OB_PRE_OPERATION_CALLBACK*)ObAddys.pProcPreCallback;

        if (ObAddys.pThreadPreCallback && MmIsAddressValid(ObAddys.pThreadPreCallback))
            ObAddys.OrigThreadPre = *(OB_PRE_OPERATION_CALLBACK*)ObAddys.pThreadPreCallback;

        if (ObAddys.pProcPostCallback && MmIsAddressValid(ObAddys.pProcPostCallback))
            ObAddys.OrigProcPost = *(OB_POST_OPERATION_CALLBACK*)ObAddys.pProcPostCallback;

        if (ObAddys.pThreadPostCallback && MmIsAddressValid(ObAddys.pThreadPostCallback))
            ObAddys.OrigThreadPost = *(OB_POST_OPERATION_CALLBACK*)ObAddys.pThreadPostCallback;
    }
}

VOID DisableObCallbacks() {
    PVOID handle = NULL; // يجب تخزين المقبض عند تسجيل الـ Callback
    if (handle) {
        ObUnRegisterCallbacks(handle);
        kprintf("ObCallbacks unregistered\n");
    }
}

VOID RestoreObCallbacks()
{
    if (ObAddys.pProcPreCallback && MmIsAddressValid(ObAddys.pProcPreCallback))
        *(OB_PRE_OPERATION_CALLBACK*)ObAddys.pProcPreCallback = ObAddys.OrigProcPre;

    if (ObAddys.pThreadPreCallback && MmIsAddressValid(ObAddys.pThreadPreCallback))
        *(OB_PRE_OPERATION_CALLBACK*)ObAddys.pThreadPreCallback = ObAddys.OrigThreadPre;

    if (ObAddys.pProcPostCallback && MmIsAddressValid(ObAddys.pProcPostCallback))
        *(OB_POST_OPERATION_CALLBACK*)ObAddys.pProcPostCallback = ObAddys.OrigProcPost;

    if (ObAddys.pThreadPostCallback && MmIsAddressValid(ObAddys.pThreadPostCallback))
        *(OB_POST_OPERATION_CALLBACK*)ObAddys.pThreadPostCallback = ObAddys.OrigThreadPost;
}

VOID EnumerateObCallbacks(
    _In_ POBJECT_TYPE ObjectType,
    _In_ UINT64 Base,
    _In_ UINT64 Size,
    _Out_ UINT64* pPreCallbackAddress,
    _Out_ UINT64* pPostCallbackAddress
)
{
    if (!ObjectType || !pPreCallbackAddress || !pPostCallbackAddress || !Base || !Size)
        return;

    __try
    {
        POBJECT_CALLBACK_ENTRY pCallbackEntry = *(POBJECT_CALLBACK_ENTRY*)((UCHAR*)ObjectType + g_DynData.CallbackListOffset);
        POBJECT_CALLBACK_ENTRY Head = pCallbackEntry;
        while (TRUE)
        {
            if (MmIsAddressValid(pCallbackEntry) && MmIsAddressValid(pCallbackEntry->Altitude.Buffer))
            {
                UINT64 PreOp = (UINT64)pCallbackEntry->PreOperation;
                UINT64 PostOp = (UINT64)pCallbackEntry->PostOperation;

                if (PreOp > Base && PreOp < (Base + Size))
                {
                    kprintf("%s: Found PreOperation Callback at: %p\n", __FUNCTION__, pCallbackEntry->PreOperation);
                    *pPreCallbackAddress = (UINT64)&pCallbackEntry->PreOperation;
                }

                if (PostOp > Base && PostOp < (Base + Size))
                {
                    kprintf("%s: Found PostOperation Callback at: %p\n", __FUNCTION__, pCallbackEntry->PostOperation);
                    *pPostCallbackAddress = (UINT64)&pCallbackEntry->PostOperation;
                }
            }

            pCallbackEntry = (POBJECT_CALLBACK_ENTRY)pCallbackEntry->CallbackList.Flink;
            if (Head == pCallbackEntry || !MmIsAddressValid(pCallbackEntry))
                break;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        kprintf("%s: Exception!\n", __FUNCTION__);
        return;
    }
}

OB_PREOP_CALLBACK_STATUS DummyObjectPreCallback(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation
)
{
    UNREFERENCED_PARAMETER(RegistrationContext);
    UNREFERENCED_PARAMETER(OperationInformation);
    return OB_PREOP_SUCCESS;
}

VOID DummyObjectPostCallback(
    _In_ PVOID RegistrationContext,
    _In_ POB_POST_OPERATION_INFORMATION OperationInformation
)
{
    UNREFERENCED_PARAMETER(RegistrationContext);
    UNREFERENCED_PARAMETER(OperationInformation);
    return;
}