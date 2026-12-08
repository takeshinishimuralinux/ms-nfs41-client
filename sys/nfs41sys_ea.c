/* NFSv4.1 client for Windows
 * Copyright (C) 2012 The Regents of the University of Michigan
 * Copyright (C) 2023-2026 Roland Mainz <roland.mainz@nrubsig.org>
 *
 * Olga Kornievskaia <aglo@umich.edu>
 * Casey Bodley <cbodley@umich.edu>
 * Roland Mainz <roland.mainz@nrubsig.org>
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at
 * your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * without any warranty; without even the implied warranty of merchantability
 * or fitness for a particular purpose.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 */

#ifndef _KERNEL_MODE
#error module requires kernel mode
#endif

#if ((__STDC_VERSION__-0) < 201710L)
#error Code requires ISO C17
#endif

/* FIXME: Why does VS22 need this, but not VC19 ? */
#if _MSC_VER >= 1900
#if defined(_WIN64) && defined(_M_X64)
#ifndef _AMD64_
#define _AMD64_
#endif
#elif defined(_WIN32) && defined(_M_IX86)
#ifndef _X86_
#define _X86_
#endif
#elif defined(_WIN64) && defined(_M_ARM64)
#ifndef _ARM64_
#define _ARM64_
#endif
#elif defined(_WIN32) && defined(_M_ARM)
#ifndef _ARM_
#define _ARM_
#endif
#else
#error Unsupported arch
#endif
#endif /* _MSC_VER >= 1900 */

#define MINIRDR__NAME MRxNFS41
#include <rx.h>
#include <windef.h>
#include <winerror.h>

#include <Ntstrsafe.h>

#include "nfs41sys_buildconfig.h"

#include "nfs41_driver.h"
#include "nfs41sys_debug.h"
#include "nfs41_build_features.h"

#include "nfs41sys_driver.h"
#include "nfs41sys_util.h"

void unmapdaemonresources_nfs41_easet(nfs41_updowncall_entry *restrict entry)
{
    if (entry->u.SetEa.mdl_buf != NULL) {
        NTSTATUS status = nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
            entry->u.SetEa.mdl_buf, entry->u.SetEa.mdl);
        if (status != STATUS_SUCCESS)
            DbgP("unmapdaemonresources_nfs41_easet: unmap failed: 0x%lx\n", (long)status);
        entry->u.SetEa.mdl_buf = NULL;
    }
}
void unmapdaemonresources_nfs41_eaget(nfs41_updowncall_entry *restrict entry)
{
    if (entry->u.QueryEa.mdl_buf != NULL) {
        (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
            entry->u.QueryEa.mdl_buf, entry->u.QueryEa.mdl);
    }
}

NTSTATUS marshal_nfs41_easet(
    nfs41_updowncall_entry *restrict entry,
    unsigned char *restrict buf,
    ULONG buf_len,
    ULONG *restrict len)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG header_len = 0;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        goto out;
    tmp += *len;

    header_len = *len + sizeof(DWORD) + sizeof(ULONG) + sizeof(PVOID);
    if (header_len > buf_len) {
        DbgP("marshal_nfs41_easet: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    UPDOWNCALL_MEMCPY(tmp, &entry->u.SetEa.mode, sizeof(DWORD));
    tmp += sizeof(DWORD);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.SetEa.buf_len, sizeof(ULONG));
    tmp += sizeof(ULONG);
    if (entry->u.SetEa.mdl != NULL) {
        status = nfs41_MapLockedPagesInNfsDaemonAddressSpace(
            &entry->u.SetEa.mdl_buf, entry->u.SetEa.mdl,
            MmCached, NormalPagePriority|MdlMappingNoExecute);
        if (status != STATUS_SUCCESS) {
            DbgP("marshal_nfs41_easet: map failed: 0x%lx\n", (long)status);
            goto out;
        }
    }
    UPDOWNCALL_MEMCPY(tmp, &entry->u.SetEa.mdl_buf, sizeof(PVOID));
    tmp += sizeof(PVOID);

    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_easet: *len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

#ifdef DEBUG_MARSHAL_DETAIL
    DbgP("marshal_nfs41_easet: "
        "filename='%wZ',buflen=%d,buf=0x%p,mode=0%lo\n",
        entry->filename,
        (int)entry->u.SetEa.buf_len,
        entry->u.SetEa.buf,
        (long)entry->u.SetEa.mode);
#endif
out:
    return status;
}

NTSTATUS unmarshal_nfs41_easet(
    nfs41_updowncall_entry *restrict cur,
    const unsigned char *restrict *restrict buf)
{
    unmarshal_nfs41_getchangeattr(cur, &cur->changeattr, buf);
    return STATUS_SUCCESS;
}

NTSTATUS marshal_nfs41_eaget(
    nfs41_updowncall_entry *restrict entry,
    unsigned char *restrict buf,
    ULONG buf_len,
    ULONG *restrict len)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG header_len = 0;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        goto out;
    tmp += *len;

    header_len = *len + 3 * sizeof(ULONG) +
        entry->u.QueryEa.EaListLength + 2 * sizeof(BOOLEAN) + sizeof(PVOID);

    if (header_len > buf_len) {
        DbgP("marshal_nfs41_eaget: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryEa.EaIndex, sizeof(ULONG));
    tmp += sizeof(ULONG);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryEa.RestartScan, sizeof(BOOLEAN));
    tmp += sizeof(BOOLEAN);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryEa.ReturnSingleEntry, sizeof(BOOLEAN));
    tmp += sizeof(BOOLEAN);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryEa.buf_len, sizeof(ULONG));
    tmp += sizeof(ULONG);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryEa.EaListLength, sizeof(ULONG));
    tmp += sizeof(ULONG);
    if (entry->u.QueryEa.EaList && entry->u.QueryEa.EaListLength) {
        UPDOWNCALL_MEMCPY(tmp, entry->u.QueryEa.EaList,
            entry->u.QueryEa.EaListLength);
        tmp += entry->u.QueryEa.EaListLength;
    }

    if (entry->u.QueryEa.mdl != NULL) {
        status = nfs41_MapLockedPagesInNfsDaemonAddressSpace(
            &entry->u.QueryEa.mdl_buf, entry->u.QueryEa.mdl,
            MmCached, NormalPagePriority|MdlMappingNoExecute);
        if (status != STATUS_SUCCESS) {
            DbgP("marshal_nfs41_eaget: map failed: 0x%lx\n", (long)status);
            goto out;
        }
    }
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryEa.mdl_buf, sizeof(PVOID));
    tmp += sizeof(PVOID);
    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_eaget: *len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

#ifdef DEBUG_MARSHAL_DETAIL
    DbgP("marshal_nfs41_eaget: filename='%wZ', index=%d list_len=%d "
        "rescan=%d single=%d\n", entry->filename,
        entry->u.QueryEa.EaIndex, entry->u.QueryEa.EaListLength,
        entry->u.QueryEa.RestartScan, entry->u.QueryEa.ReturnSingleEntry);
#endif
out:
    return status;
}

NTSTATUS unmarshal_nfs41_eaget(
    nfs41_updowncall_entry *restrict cur,
    const unsigned char *restrict *restrict buf)
{
    UPDOWNCALL_MEMCPY(&cur->u.QueryEa.Overflow, *buf, sizeof(ULONG));
    *buf += sizeof(ULONG);
    UPDOWNCALL_MEMCPY(&cur->u.QueryEa.buf_len, *buf, sizeof(ULONG));
    *buf += sizeof(ULONG);
    if ((cur->u.QueryEa.buf_len > cur->u.QueryEa.capacity) &&
        (cur->u.QueryEa.Overflow != ERROR_INSUFFICIENT_BUFFER)) {
        DbgP("unmarshal_nfs41_eaget: length exceeds capacity\n");
        cur->marshall_error = ERROR_INSUFFICIENT_BUFFER;
    }

    return STATUS_SUCCESS;
}

static void print_nfs3_attrs(
    nfs3_attrs *attrs)
{
    DbgP("type=%d mode=0%o nlink=%d "
        "size=%lld used=%lld"
        "atime=(tv_sec=%ld,tv_nsec=%lu) "
        "mtime=(tv_sec=%ld,tv_nsec=%lu) "
        "ctime=(tv_sec=%ld,tv_nsec=%lu)\n",
        attrs->type, attrs->mode, attrs->nlink,
        (long long)attrs->size, (long long)attrs->used,
        (long)attrs->atime.tv_sec, (unsigned long)attrs->atime.tv_nsec,
        (long)attrs->mtime.tv_sec, (unsigned long)attrs->mtime.tv_nsec,
        (long)attrs->ctime.tv_sec, (unsigned long)attrs->ctime.tv_nsec);
}

static void file_time_to_nfs_time(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN const PLARGE_INTEGER file_time,
    OUT nfs3_attrs_timestruc_t *nfs_time)
{
    if (file_time->QuadPart == FILE_INFO_TIME_NOT_SET) {
        /*
         * Return tv_sec==-1 to indicate that this
         * value is not supported
         */
        nfs_time->tv_sec = -1L;
        nfs_time->tv_nsec = ~0UL;
        return;
    }

    /*
     * Win32 timestamps (|time_file|) use 100-nanosecond intervals
     * (10000000 intervals == one second) since January 1, 1601 (UTC),
     * while "old UNIX" timestamps count in seconds since 00:00:00 UTC
     * on 1 January 1970
     */
    LARGE_INTEGER diff = DevExt->unix_time_diff;
    diff.QuadPart = file_time->QuadPart - diff.QuadPart;
    nfs_time->tv_sec  = (INT32)(diff.QuadPart / 10000000LL);
    nfs_time->tv_nsec = (UINT32)((diff.QuadPart % 10000000LL) * 100LL);
}

static void create_nfs3_attrs(
    PNFS41_DEVICE_EXTENSION restrict DevExt,
    nfs3_attrs *restrict attrs,
    PNFS41_FCB nfs41_fcb)
{
    RtlZeroMemory(attrs, sizeof(nfs3_attrs));
    if (nfs41_fcb->BasicInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        attrs->type = NF3LNK;
    else if (nfs41_fcb->StandardInfo.Directory)
        attrs->type = NF3DIR;
    else
        attrs->type = NF3REG;
    attrs->mode = nfs41_fcb->mode;
#ifdef NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES
    attrs->uid = nfs41_fcb->local_uid;
    attrs->gid = nfs41_fcb->local_gid;
#endif /* NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES */
    attrs->nlink = nfs41_fcb->StandardInfo.NumberOfLinks;
    attrs->size = nfs41_fcb->StandardInfo.EndOfFile.QuadPart;
    attrs->used = nfs41_fcb->StandardInfo.AllocationSize.QuadPart;

    /*
     * NFSv4.1 |nfs41_fsid| contains two 64bit fields (|major|,
     * |minor|), but the |nfs3_attrs.fsid| field is only one 64bit
     * value.
     *
     * For now we XOR both |nfs41_fsid.major|^|nfs41_fsid.minor|
     * to avoid loosing data and to deal with NFSv4.1 filesystems
     * which might have |0| in either |nfs41_fsid.major| or
     * |nfs41_fsid.minor|.
     */
    attrs->fsid = nfs41_fcb->fsid_major ^ nfs41_fcb->fsid_minor;
    attrs->fileid = nfs41_fcb->fileid;
    file_time_to_nfs_time(DevExt,
        &nfs41_fcb->BasicInfo.LastAccessTime, &attrs->atime);
    file_time_to_nfs_time(DevExt,
        &nfs41_fcb->BasicInfo.LastWriteTime, &attrs->mtime);
    file_time_to_nfs_time(DevExt,
        &nfs41_fcb->BasicInfo.ChangeTime, &attrs->ctime);
}


NTSTATUS map_setea_error(
    DWORD error)
{
    switch (error) {
    case NO_ERROR:                      return STATUS_SUCCESS;
    case ERROR_FILE_NOT_FOUND:          return STATUS_NO_EAS_ON_FILE;
    case ERROR_ACCESS_DENIED:           return STATUS_ACCESS_DENIED;
    case ERROR_NETWORK_ACCESS_DENIED:   return STATUS_NETWORK_ACCESS_DENIED;
    case ERROR_NETNAME_DELETED:         return STATUS_NETWORK_NAME_DELETED;
    case ERROR_FILE_TOO_LARGE:          return STATUS_EA_TOO_LARGE;
    case ERROR_BUFFER_OVERFLOW:         return STATUS_BUFFER_OVERFLOW;
    case ERROR_INSUFFICIENT_BUFFER:     return STATUS_BUFFER_TOO_SMALL;
    case ERROR_INVALID_EA_HANDLE:       return STATUS_NONEXISTENT_EA_ENTRY;
    case ERROR_NO_MORE_FILES:           return STATUS_NO_MORE_EAS;
    case ERROR_EAS_NOT_SUPPORTED:       return STATUS_EAS_NOT_SUPPORTED;
    case ERROR_EA_FILE_CORRUPT:         return STATUS_EA_CORRUPT_ERROR;
    case ERROR_DISK_FULL:               return STATUS_DISK_FULL;
    case ERROR_DISK_QUOTA_EXCEEDED:     return STATUS_DISK_QUOTA_EXCEEDED;
    case ERROR_INTERNAL_ERROR:          return STATUS_INTERNAL_ERROR;
    default:
        print_error("map_setea_error: "
            "failed to map windows ERROR_0x%lx to NTSTATUS; "
            "defaulting to STATUS_INVALID_PARAMETER\n",
            (long)error);
    case ERROR_INVALID_PARAMETER:       return STATUS_INVALID_PARAMETER;
    }
}

NTSTATUS check_nfs41_setea_args(
    IN PRX_CONTEXT RxContext)
{
    NTSTATUS status;
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(RxContext->pRelevantSrvOpen->pVNetRoot);
    __notnull PFILE_FULL_EA_INFORMATION ea =
        (PFILE_FULL_EA_INFORMATION)RxContext->Info.Buffer;

    status = check_nfs41_dirquery_args(RxContext);
    if (status) goto out;

    if (ea == NULL) {
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    if ((RxContext->pRelevantSrvOpen->DesiredAccess & FILE_WRITE_EA) == 0) {
        print_error("check_nfs41_setattr_args: "
            "(DesiredAccess & FILE_WRITE_EA) == 0\n");
        status = STATUS_ACCESS_DENIED;
        goto out;
    }

    if (pVNetRootContext->read_only) {
        print_error("check_nfs41_setattr_args: Read-only mount\n");
        status = STATUS_MEDIA_WRITE_PROTECTED;
        goto out;
    }
out:
    return status;
}

NTSTATUS nfs41_SetEaInformation(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_EAS_NOT_SUPPORTED;
    nfs41_updowncall_entry *entry = NULL;
    __notnull PFILE_FULL_EA_INFORMATION eainfo =
        (PFILE_FULL_EA_INFORMATION)RxContext->Info.Buffer;
    ULONG buflen = RxContext->CurrentIrpSp->Parameters.SetEa.Length, error_offset;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);
#ifdef ENABLE_TIMINGS
    LARGE_INTEGER t1, t2;
    t1 = KeQueryPerformanceCounter(NULL);
#endif

#ifdef DEBUG_EA_SET
    DbgEn();
    print_debug_header(RxContext);
    print_ea_info(eainfo);
#endif
    FsRtlEnterFileSystem();

    status = check_nfs41_setea_args(RxContext);
    if (status) goto out;

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_EA_SET, &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session, nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version, SrvOpen->pAlreadyPrefixedName,
        &entry);
    if (status) goto out;

    status = IoCheckEaBufferValidity(eainfo, buflen, &error_offset);
    if (status != STATUS_SUCCESS) {
        DbgP("nfs41_SetEaInformation: invalid EA list: 0x%lx at %ld\n",
            (long)status, (long)error_offset);
        goto out;
    }

    entry->u.SetEa.mode = (UINT32)-1;

    /*
     * Walk the EA entries, check Nfs* entries and extract POSIX "mode" ...
     */
    {
        ULONG offset;
        PFILE_FULL_EA_INFORMATION ea;

        for (offset = 0 ;; offset += ea->NextEntryOffset) {
            ea = (PFILE_FULL_EA_INFORMATION)(((PUCHAR)eainfo) + offset);

            if (AnsiStrEq(&NfsV3Attributes, ea->EaName, ea->EaNameLength)) {
                nfs3_attrs nfs3attrs_value;

                if (ea->EaValueLength != sizeof(nfs3_attrs)) {
                    status = STATUS_INVALID_PARAMETER;
                    DbgP("nfs41_SetEaInformation: "
                        "invalid NfsV3Attributes size=%ld\n",
                        (long)ea->EaValueLength);
                    goto out;
                }

                /*
                 * Extract POSIX "mode"
                 * (we have to copy the |attrs_value| value to
                 * avoid unaligned accesses)
                 */
                (void)memcpy(&nfs3attrs_value,
                    (ea->EaName + ea->EaNameLength + 1),
                    sizeof(nfs3attrs_value));
                entry->u.SetEa.mode = nfs3attrs_value.mode;
            }
            else if (AnsiStrEq(&NfsActOnLink, ea->EaName, ea->EaNameLength)) {
                DbgP("nfs41_SetEaInformation: "
                    "NfsActOnLink only allowed on create\n");
                status = STATUS_INVALID_PARAMETER;
                goto out;
            }
            else if (AnsiStrEq(&NfsSymlinkTargetName, ea->EaName, ea->EaNameLength)) {
                DbgP("nfs41_SetEaInformation: "
                    "NfsSymlinkTargetName only allowed on create\n");
                status = STATUS_INVALID_PARAMETER;
                goto out;
            }

            if (ea->NextEntryOffset == 0)
                break;
        }
    }

    entry->u.SetEa.buf = eainfo;
    entry->u.SetEa.buf_len = ((entry->u.SetEa.mode != (UINT32)-1) &&
        (eainfo->NextEntryOffset == 0)) ? 0 : buflen;
    if (entry->u.SetEa.buf_len != 0) {
        /* RDBSS owns the locked input MDL and its lifetime */
        entry->u.SetEa.mdl = RxContext->CurrentIrp->MdlAddress;
        if (entry->u.SetEa.mdl == NULL) {
            DbgP("nfs41_SetEaInformation: missing locked input MDL\n");
            status = STATUS_INVALID_USER_BUFFER;
            goto out;
        }
    }

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }
#ifdef ENABLE_TIMINGS
    if (entry->fs_error == ERROR_SUCCESS) {
        InterlockedIncrement(&DevExt->timings.setexattr.sops);
        InterlockedAdd64(&DevExt->timings.setexattr.size,
            entry->u.SetEa.buf_len);
    }
#endif
    status = map_setea_error(entry->fs_error);
    if (!status) {
        nfs41_fcb->changeattr = entry->changeattr;
        if (entry->u.SetEa.mode != (UINT32)-1)
            nfs41_fcb->mode = entry->u.SetEa.mode;
    }
out:
    if (entry) {
        nfs41_UpcallDestroy(entry);
    }
#ifdef ENABLE_TIMINGS
    t2 = KeQueryPerformanceCounter(NULL);
    InterlockedIncrement(&DevExt->timings.setexattr.tops);
    InterlockedAdd64(&DevExt->timings.setexattr.ticks, t2.QuadPart - t1.QuadPart);
#ifdef ENABLE_INDV_TIMINGS
    DbgP("nfs41_SetEaInformation delta = %d op=%d sum=%d\n",
        t2.QuadPart - t1.QuadPart,
        DevExt->timings.setexattr.tops,
        DevExt->timings.setexattr.ticks);
#endif
#endif
#ifdef DEBUG_EA_SET
    DbgEx();
#endif

    FsRtlExitFileSystem();
    return status;
}

NTSTATUS check_nfs41_queryea_args(
    IN PRX_CONTEXT RxContext)
{
    NTSTATUS status;

    status = check_nfs41_dirquery_args(RxContext);
    if (status) goto out;

    if ((RxContext->pRelevantSrvOpen->DesiredAccess & FILE_READ_EA) == 0) {
        status = STATUS_ACCESS_DENIED;
        goto out;
    }
out:
    return status;
}

NTSTATUS QuerySingleCygwinEA(
    IN OUT PRX_CONTEXT RxContext,
    IN PFILE_GET_EA_INFORMATION query,
    OUT PFILE_FULL_EA_INFORMATION info)
{
    NTSTATUS status = STATUS_NONEXISTENT_EA_ENTRY;
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);

    if (query == NULL)
        goto out;

    if (AnsiStrEq(&NfsV3Attributes, query->EaName, query->EaNameLength)) {
        nfs3_attrs attrs;

        LONG LengthRequired = sizeof(FILE_FULL_EA_INFORMATION) +
            NfsV3Attributes.Length + sizeof(nfs3_attrs) - sizeof(CHAR);
        if (LengthRequired > RxContext->Info.LengthRemaining) {
            status = STATUS_BUFFER_TOO_SMALL;
            RxContext->InformationToReturn = LengthRequired;
            goto out;
        }

        create_nfs3_attrs(
            DevExt,
            &attrs,
            nfs41_fcb);
#ifdef DEBUG_EA_QUERY
        print_nfs3_attrs(&attrs);
#endif

        info->NextEntryOffset = 0;
        info->Flags = 0;
        info->EaNameLength = (UCHAR)NfsV3Attributes.Length;
        info->EaValueLength = sizeof(nfs3_attrs);
        UPDOWNCALL_MEMCPY(info->EaName, NfsV3Attributes.Buffer,
            NfsV3Attributes.Length);
        UPDOWNCALL_MEMCPY(info->EaName + info->EaNameLength + 1, &attrs,
            sizeof(nfs3_attrs));
        RxContext->Info.LengthRemaining = LengthRequired;
        status = STATUS_SUCCESS;
        goto out;
    }

    if (AnsiStrEq(&NfsActOnLink, query->EaName, query->EaNameLength)) {
        const LONG LengthRequired = sizeof(FILE_FULL_EA_INFORMATION) +
            query->EaNameLength - sizeof(CHAR);
        if (LengthRequired > RxContext->Info.LengthRemaining) {
            status = STATUS_BUFFER_TOO_SMALL;
            RxContext->InformationToReturn = LengthRequired;
            goto out;
        }

        info->NextEntryOffset = 0;
        info->Flags = 0;
        info->EaNameLength = query->EaNameLength;
        info->EaValueLength = 0;
        UPDOWNCALL_MEMCPY(info->EaName, query->EaName, query->EaNameLength);
        RxContext->Info.LengthRemaining = LengthRequired;
        status = STATUS_SUCCESS;
        goto out;
    }
out:
    return status;
}

NTSTATUS nfs41_QueryEaInformation(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_EAS_NOT_SUPPORTED;
    nfs41_updowncall_entry *entry = NULL;
    PFILE_GET_EA_INFORMATION query = (PFILE_GET_EA_INFORMATION)
            RxContext->CurrentIrpSp->Parameters.QueryEa.EaList;
    ULONG buflen = RxContext->CurrentIrpSp->Parameters.QueryEa.Length;
    __notnull PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
            NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
            NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
#ifdef ENABLE_TIMINGS
    LARGE_INTEGER t1, t2;
    t1 = KeQueryPerformanceCounter(NULL);
#endif

#ifdef DEBUG_EA_QUERY
    DbgEn();
    print_debug_header(RxContext);
    print_get_ea(1, query);
#endif
    FsRtlEnterFileSystem();

    status = check_nfs41_queryea_args(RxContext);
    if (status) goto out;

#if 1
    /*
     * Fast path for queries requesting a single Cygwin EA
     * (without doing a daemon upcall) ...
     */
    if ((query != NULL) && (query->NextEntryOffset == 0)) {
        status = QuerySingleCygwinEA(RxContext, query,
            (PFILE_FULL_EA_INFORMATION)RxContext->Info.Buffer);
        if (status != STATUS_NONEXISTENT_EA_ENTRY)
            goto out;
    }
#endif

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_EA_GET, &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session, nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version, SrvOpen->pAlreadyPrefixedName,
        &entry);
    if (status) goto out;

    entry->u.QueryEa.buf_len = buflen;
    entry->u.QueryEa.buf = RxContext->Info.Buffer;
    entry->u.QueryEa.capacity = buflen;
    entry->u.QueryEa.mdl = RxContext->CurrentIrp->MdlAddress;

    if ((buflen != 0) && (entry->u.QueryEa.mdl == NULL)) {
        DbgP("nfs41_QueryEaInformation: missing locked MDL\n");
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

    entry->u.QueryEa.EaList = query;
    entry->u.QueryEa.EaListLength = query == NULL ? 0 :
        RxContext->QueryEa.UserEaListLength;
    entry->u.QueryEa.EaIndex = RxContext->QueryEa.IndexSpecified ?
        RxContext->QueryEa.UserEaIndex : 0;
    entry->u.QueryEa.RestartScan = RxContext->QueryEa.RestartScan;
    entry->u.QueryEa.ReturnSingleEntry = RxContext->QueryEa.ReturnSingleEntry;

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if ((entry->fs_error == ERROR_SUCCESS) &&
        (entry->u.QueryEa.Overflow != ERROR_INSUFFICIENT_BUFFER)) {
        ULONG offset = 0;
        ULONG returned = entry->u.QueryEa.buf_len;
        if (returned > buflen) {
            DbgP("nfs41_QueryEaInformation: response exceeds buffer\n");
            status = STATUS_INVALID_NETWORK_RESPONSE;
            goto out;
        }

        /*
         * Walk EA array, check consistency and fill out Nfs3Attr data...
         */
        while (offset < returned) {
            PFILE_FULL_EA_INFORMATION ea = (PFILE_FULL_EA_INFORMATION)
                ((PUCHAR)RxContext->Info.Buffer + offset);
            ULONG header = FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName);
            ULONG used;
            if ((returned - offset) < header) {
                status = STATUS_EA_CORRUPT_ERROR;
                goto out;
            }
            used = header + ea->EaNameLength + 1 + ea->EaValueLength;
            if ((used > (returned - offset)) ||
                (ea->EaName[ea->EaNameLength] != '\0')) {
                status = STATUS_EA_CORRUPT_ERROR;
                goto out;
            }

            /*
             * Fill out the Nfs3Attr data - the userland daemon only added 0x00
             * placeholder data here...
             */
            if (AnsiStrEq(&NfsV3Attributes, ea->EaName, ea->EaNameLength)) {
                nfs3_attrs nfs3attrs_value;

                if (ea->EaValueLength != sizeof(nfs3_attrs)) {
                    status = STATUS_EA_CORRUPT_ERROR;
                    goto out;
                }

                create_nfs3_attrs(DevExt,
                    &nfs3attrs_value,
                    nfs41_fcb);
                /* Copy value because destination might be unaligned */
                (void)memcpy((ea->EaName + ea->EaNameLength + 1),
                    &nfs3attrs_value,
                    sizeof(nfs3attrs_value));
            }

            if (ea->NextEntryOffset == 0)
                break;
            if ((ea->NextEntryOffset < used) ||
                (ea->NextEntryOffset > (returned - offset)) ||
                ((ea->NextEntryOffset & 3) != 0)) {
                status = STATUS_EA_CORRUPT_ERROR;
                goto out;
            }

            offset += ea->NextEntryOffset;
        }
    }

    if (entry->fs_error == ERROR_SUCCESS) {
        switch (entry->u.QueryEa.Overflow) {
        case ERROR_INSUFFICIENT_BUFFER:
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        case ERROR_BUFFER_OVERFLOW:
            status = RxContext->IoStatusBlock.Status = STATUS_BUFFER_OVERFLOW;
            break;
        default:
            RxContext->IoStatusBlock.Status = STATUS_SUCCESS;
            break;
        }

        RxContext->InformationToReturn = entry->u.QueryEa.buf_len;
        if (entry->u.QueryEa.buf_len <= buflen)
            RxContext->Info.LengthRemaining = buflen - entry->u.QueryEa.buf_len;
#ifdef ENABLE_TIMINGS
        InterlockedIncrement(&DevExt->timings.getexattr.sops);
        InterlockedAdd64(&DevExt->timings.getexattr.size,
            entry->u.QueryEa.buf_len);
#endif
    } else {
        status = map_setea_error(entry->fs_error);
    }
out:
    if (entry) {
        nfs41_UpcallDestroy(entry);
    }
#ifdef ENABLE_TIMINGS
    t2 = KeQueryPerformanceCounter(NULL);
    InterlockedIncrement(&DevExt->timings.getexattr.tops);
    InterlockedAdd64(&DevExt->timings.getexattr.ticks,
        t2.QuadPart - t1.QuadPart);
#ifdef ENABLE_INDV_TIMINGS
    DbgP("nfs41_QueryEaInformation delta = %d op=%d sum=%d\n",
        t2.QuadPart - t1.QuadPart,
        DevExt->timings.getexattr.tops,
        DevExt->timings.getexattr.ticks);
#endif
#endif
#ifdef DEBUG_EA_QUERY
    DbgEx();
#endif

    FsRtlExitFileSystem();
    return status;
}
