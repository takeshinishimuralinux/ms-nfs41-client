/* NFSv4.1 client for Windows
 * Copyright (C) 2012 The Regents of the University of Michigan
 * Copyright (C) 2024-2026 Roland Mainz <roland.mainz@nrubsig.org>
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

#if ((__STDC_VERSION__-0) < 201710L)
#error Code requires ISO C17
#endif

#ifndef _CRT_STDIO_ISO_WIDE_SPECIFIERS
#error Code requires ISO wide-char behaviour
#endif /* !_CRT_STDIO_ISO_WIDE_SPECIFIERS */

#include <ntifs.h>
#include <strsafe.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <wchar.h>

#define EXIT_USAGE (2) /* Traditional UNIX exit code for usage */

NTSYSAPI
NTSTATUS
NTAPI
NtQueryEaFile(
    _In_ HANDLE FileHandle,
    _Out_ PIO_STATUS_BLOCK IoStatusBlock,
    _Out_writes_bytes_(Length) PVOID Buffer,
    _In_ ULONG Length,
    _In_ BOOLEAN ReturnSingleEntry,
    _In_reads_bytes_opt_(EaListLength) PVOID EaList,
    _In_ ULONG EaListLength,
    _In_opt_ PULONG EaIndex,
    _In_ BOOLEAN RestartScan);

NTSYSAPI
NTSTATUS
NTAPI
NtSetEaFile(
    _In_ HANDLE FileHandle,
    _Out_ PIO_STATUS_BLOCK IoStatusBlock,
    _In_reads_bytes_(Length) PVOID Buffer,
    _In_ ULONG Length);

#if 1
typedef unsigned long DWORD, *PDWORD, *LPDWORD;
#endif

#include "nfs_ea.h"

/* Win32 declarations without windows.h/ntifs.h header collisions */
#ifndef INVALID_HANDLE_VALUE
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#endif
#ifndef OPEN_EXISTING
#define OPEN_EXISTING 3U
#endif
#ifndef FILE_FLAG_BACKUP_SEMANTICS
#define FILE_FLAG_BACKUP_SEMANTICS 0x02000000U
#endif
#ifndef FILE_FLAG_OPEN_REPARSE_POINT
#define FILE_FLAG_OPEN_REPARSE_POINT 0x00200000U
#endif

__declspec(dllimport) HANDLE NTAPI CreateFileW(
    LPCWSTR filename, DWORD access, DWORD share, void *security,
    DWORD disposition, DWORD flags, HANDLE template_file);
__declspec(dllimport) BOOL NTAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD NTAPI GetLastError(void);


#define MAX_LIST_LEN 16384
#define MAX_EA_VALUE 8192

#define MAX_GETEA (sizeof(FILE_GET_EA_INFORMATION) + MAX_EA_VALUE)
#define MAX_FULLEA (sizeof(FILE_FULL_EA_INFORMATION) + 2 * MAX_EA_VALUE)

static
NTSTATUS ea_list(
    HANDLE FileHandle)
{
    IO_STATUS_BLOCK IoStatusBlock;
    _Alignas(8) CHAR Buffer[MAX_LIST_LEN];
    PFILE_FULL_EA_INFORMATION EaBuffer;
    NTSTATUS status;
    BOOLEAN RestartScan = TRUE;

    (void)memset(&IoStatusBlock, 0, sizeof(IoStatusBlock));

on_overflow:
    EaBuffer = (PFILE_FULL_EA_INFORMATION)Buffer;

    status = NtQueryEaFile(FileHandle, &IoStatusBlock,
        EaBuffer, MAX_LIST_LEN, FALSE, NULL, 0, NULL, RestartScan);
    switch (status) {
    case STATUS_SUCCESS:
    case STATUS_BUFFER_OVERFLOW:
        break;
    case STATUS_NO_EAS_ON_FILE:
        (void)wprintf(L"No EAs on file, status=0x%lx.\n", (long)status);
        goto out;
    default:
        (void)fwprintf(stderr, L"NtQueryEaFile() failed with 0x%lx\n", (long)status);
        goto out;
    }

    while (EaBuffer) {
        (void)wprintf(L"'%.*s' = '%.*s'\n",
            EaBuffer->EaNameLength,
            EaBuffer->EaName,
            EaBuffer->EaValueLength,
            EaBuffer->EaName + EaBuffer->EaNameLength + 1);

        if (EaBuffer->NextEntryOffset == 0)
            break;
        if ((EaBuffer->NextEntryOffset & 3U) != 0) {
            status = STATUS_INVALID_BUFFER_SIZE;
            goto out;
        }
        EaBuffer = (PFILE_FULL_EA_INFORMATION)
            ((PCHAR)EaBuffer + EaBuffer->NextEntryOffset);
    }

    if (status == STATUS_BUFFER_OVERFLOW) {
        (void)fwprintf(stderr,
            L"overflow, querying more, status=0x%lx\n", (long)status);
        RestartScan = FALSE;
        goto on_overflow;
    }
out:
    return status;
}

static NTSTATUS ea_get(
    HANDLE FileHandle,
    IN LPCWSTR EaNames[],
    IN DWORD Count)
{
    IO_STATUS_BLOCK IoStatusBlock;
    _Alignas(8) CHAR GetBuffer[MAX_LIST_LEN] = { 0 };
    _Alignas(8) CHAR FullBuffer[MAX_LIST_LEN] = { 0 };
    PFILE_GET_EA_INFORMATION EaList = (PFILE_GET_EA_INFORMATION)GetBuffer, EaQuery;
    PFILE_FULL_EA_INFORMATION EaBuffer = (PFILE_FULL_EA_INFORMATION)FullBuffer;
    ULONG ActualByteCount, EaListLength;
    DWORD i;
    NTSTATUS status;

    (void)memset(&IoStatusBlock, 0, sizeof(IoStatusBlock));

    EaQuery = EaList;
    EaListLength = 0;

    for (i = 0; i < Count; i++) {
        LPCWSTR EaName = EaNames[i];
        ULONG EaNameLength = (ULONG)((wcslen(EaName)+1) * sizeof(WCHAR));

        /* convert EaName */
        status = RtlUnicodeToUTF8N(EaQuery->EaName, MAX_EA_VALUE,
            &ActualByteCount, EaName, EaNameLength);
        if (status) {
            (void)fwprintf(stderr, L"RtlUnicodeToUTF8N('%ls') failed with 0x%lx\n", EaName, (long)status);
            goto out;
        }
        EaQuery->EaNameLength = (UCHAR)ActualByteCount - 1;
        EaQuery->NextEntryOffset = FIELD_OFFSET(FILE_GET_EA_INFORMATION, EaName) + EaQuery->EaNameLength + 1;

        if (i == Count - 1) {
            EaListLength += EaQuery->NextEntryOffset;
            EaQuery->NextEntryOffset = 0;
        } else {
            EaQuery->NextEntryOffset = 4 + ((EaQuery->NextEntryOffset - 1) & ~3);
            EaListLength += EaQuery->NextEntryOffset;
        }
        EaQuery = (PFILE_GET_EA_INFORMATION)((PCHAR)EaQuery + EaQuery->NextEntryOffset);
    }

    status = NtQueryEaFile(FileHandle, &IoStatusBlock,
        EaBuffer, sizeof(FullBuffer), FALSE, EaList, EaListLength, NULL, TRUE);
    switch (status) {
    case STATUS_SUCCESS:
        break;
    case STATUS_NO_EAS_ON_FILE:
        (void)wprintf(L"No EAs on file, status=0x%lx.\n", (long)status);
        goto out;
    default:
        (void)fwprintf(stderr, L"NtQueryEaFile('%s') failed with 0x%lx\n", EaList->EaName, (long)status);
        goto out;
    }

    while (EaBuffer) {
        (void)wprintf(L"'%.*s' = '%.*s'\n",
            EaBuffer->EaNameLength,
            EaBuffer->EaName,
            EaBuffer->EaValueLength,
            EaBuffer->EaName + EaBuffer->EaNameLength + 1);

        if (EaBuffer->NextEntryOffset == 0)
            break;
        if ((EaBuffer->NextEntryOffset & 3U) != 0) {
            status = STATUS_INVALID_BUFFER_SIZE;
            goto out;
        }
        EaBuffer = (PFILE_FULL_EA_INFORMATION)
            ((PCHAR)EaBuffer + EaBuffer->NextEntryOffset);
    }
out:
    return status;
}

static
void print_nfs3attr(
    FILE *stream,
    const nfs3_attrs *n3a)
{
    (void)fwprintf(stream, L"(\n"
        L"\ttype=%d\n"
        L"\tmode=0%o\n"
        L"\tnlink=%d\n"
        L"\tuid=%d\n\tgid=%d\n"
        L"\tsize=%lld\n\tused=%lld\n"
        L"\trdev=( specdata1=0x%x specdata2=0x%x )\n"
        L"\tfsid=%lld\n\tfileid=%lld\n"
        L"\tatime=(tv_sec=%ld,tv_nsec=%lu)\n"
        L"\tmtime=(tv_sec=%ld,tv_nsec=%lu)\n"
        L"\tctime=(tv_sec=%ld,tv_nsec=%lu)\n"
        L")\n",
        (int)n3a->type,
        (int)n3a->mode,
        (int)n3a->nlink,
        (int)n3a->uid,
        (int)n3a->gid,
        (long long)n3a->size,
        (long long)n3a->used,
        (int)n3a->rdev.specdata1,
        (int)n3a->rdev.specdata2,
        (long long)n3a->fsid,
        (long long)n3a->fileid,
        (long)n3a->atime.tv_sec, (unsigned long)n3a->atime.tv_nsec,
        (long)n3a->mtime.tv_sec, (unsigned long)n3a->mtime.tv_nsec,
        (long)n3a->ctime.tv_sec, (unsigned long)n3a->ctime.tv_nsec);
}

static NTSTATUS ea_get_nfs3attr(
    HANDLE FileHandle)
{
    IO_STATUS_BLOCK IoStatusBlock;
    _Alignas(8) CHAR GetBuffer[MAX_LIST_LEN] = { 0 };
    _Alignas(8) CHAR FullBuffer[MAX_LIST_LEN] = { 0 };
    PFILE_GET_EA_INFORMATION EaList = (PFILE_GET_EA_INFORMATION)GetBuffer, EaQuery;
    PFILE_FULL_EA_INFORMATION EaBuffer = (PFILE_FULL_EA_INFORMATION)FullBuffer;
    ULONG EaListLength;
    NTSTATUS status;

    (void)memset(&IoStatusBlock, 0, sizeof(IoStatusBlock));

    EaQuery = EaList;
    EaListLength = 0;

    (void)strcpy(EaQuery->EaName, "NfsV3Attributes");
    EaQuery->EaNameLength = EA_NFSV3ATTRIBUTES_LEN;
    EaQuery->NextEntryOffset = FIELD_OFFSET(FILE_GET_EA_INFORMATION, EaName) + EaQuery->EaNameLength + 1;

    EaListLength += EaQuery->NextEntryOffset;
    EaQuery->NextEntryOffset = 0;
    EaQuery = (PFILE_GET_EA_INFORMATION)((PCHAR)EaQuery + EaQuery->NextEntryOffset);

    status = NtQueryEaFile(FileHandle, &IoStatusBlock,
        EaBuffer, sizeof(FullBuffer), FALSE, EaList, EaListLength, NULL, TRUE);
    switch (status) {
    case STATUS_SUCCESS:
        break;
    case STATUS_NO_EAS_ON_FILE:
        (void)fwprintf(stderr, L"No EAs on file, status=0x%lx.\n", (long)status);
        goto out;
    default:
        (void)fwprintf(stderr, L"NtQueryEaFile('%s') failed with 0x%lx\n", EaList->EaName, (long)status);
        goto out;
    }

    (void)wprintf(L"%.*s:\n", EaBuffer->EaNameLength, EaBuffer->EaName);
    nfs3_attrs n3a;
    if (EaBuffer->EaValueLength < sizeof(nfs3_attrs)) {
        status = STATUS_INVALID_BUFFER_SIZE;
        goto out;
    }
    (void)memcpy(&n3a, EaBuffer->EaName + EaBuffer->EaNameLength + 1, sizeof(n3a));
    print_nfs3attr(stdout, &n3a);

out:
    return status;
}

static NTSTATUS full_ea_init(
    IN LPCWSTR EaName,
    IN LPCWSTR EaValue,
    OUT PFILE_FULL_EA_INFORMATION EaBuffer,
    OUT PULONG EaLength)
{
    ULONG ActualByteCount, EaNameLength;
    NTSTATUS status;

    EaBuffer->NextEntryOffset = 0;
    EaBuffer->Flags = 0;

    EaNameLength = (ULONG)((wcslen(EaName)+1) * sizeof(WCHAR));

    /* convert EaName */
    status = RtlUnicodeToUTF8N(EaBuffer->EaName, MAX_FULLEA -
        FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName),
        &ActualByteCount, EaName, EaNameLength);
    if (status) {
        (void)fwprintf(stderr, L"RtlUnicodeToUTF8N('%ls') failed with 0x%lx\n", EaName, (long)status);
        goto out;
    }
    EaBuffer->EaNameLength = (UCHAR)ActualByteCount - 1;

    if (EaValue == NULL) {
        EaBuffer->EaValueLength = 0;
    } else {
        ULONG EaValueLength = (ULONG)((wcslen(EaValue)+1) * sizeof(WCHAR));

        /* convert EaValue */
        status = RtlUnicodeToUTF8N(EaBuffer->EaName + EaBuffer->EaNameLength + 1,
            MAX_FULLEA - FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) - EaBuffer->EaNameLength - 1,
            &ActualByteCount, EaValue, EaValueLength);
        if (status) {
            (void)fwprintf(stderr, L"RtlUnicodeToUTF8N('%ls') failed with 0x%lx\n", EaName, (long)status);
            goto out;
        }
        EaBuffer->EaValueLength = (UCHAR)ActualByteCount - 1;
    }

    *EaLength = FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) +
        EaBuffer->EaNameLength + 1 + EaBuffer->EaValueLength;
out:
    return status;
}

static
NTSTATUS ea_set(
    HANDLE FileHandle,
    IN PFILE_FULL_EA_INFORMATION EaBuffer,
    IN ULONG EaLength)
{
    IO_STATUS_BLOCK IoStatusBlock;
    NTSTATUS status;

    (void)memset(&IoStatusBlock, 0, sizeof(IoStatusBlock));

    status = NtSetEaFile(FileHandle, &IoStatusBlock, EaBuffer, EaLength);
    switch (status) {
    case STATUS_SUCCESS:
        (void)wprintf(L"'%.*s' = '%.*s'\n",
            EaBuffer->EaNameLength,
            EaBuffer->EaName,
            EaBuffer->EaValueLength,
            EaBuffer->EaName + EaBuffer->EaNameLength + 1);
        break;
    default:
        (void)fwprintf(stderr, L"NtSetEaFile() failed with 0x%lx\n", (long)status);
        break;
    }
    return status;
}


/* EA names are UTF-8, limited to 255 bytes by FILE_*_EA_INFORMATION */
typedef struct ea_file_arg {
    char name[256];
    const wchar_t *filename;
    size_t name_length;
} ea_file_arg;

static
NTSTATUS parse_ea_file_args(int argc, const wchar_t *const restrict argv[],
    ea_file_arg *restrict args)
{
    for (int i = 0; i < argc; ++i) {
        const wchar_t *sep = wcschr(argv[i], L'=');
        ULONG length = 0;
        NTSTATUS status;
        if ((sep == NULL) || (sep == argv[i]) || (sep[1] == L'\0'))
            return STATUS_INVALID_PARAMETER;
        size_t chars = (size_t)(sep - argv[i]);
        if (chars > 255)
            return STATUS_INVALID_PARAMETER;
        status = RtlUnicodeToUTF8N(args[i].name, sizeof(args[i].name) - 1,
            &length, argv[i], (ULONG)(chars * sizeof(wchar_t)));
        if (status != STATUS_SUCCESS || length == 0 || length > 255 ||
            memchr(args[i].name, 0, length) != NULL)
            return STATUS_INVALID_PARAMETER;
        args[i].name[length] = 0;
        args[i].name_length = length;
        args[i].filename = sep + 1;
    }
    return STATUS_SUCCESS;
}

#define MULTI_EA_MAX (4U * 1024U * 1024U)
#define EA_ALIGN4(n) (((n) + 3U) & ~3U)


static
NTSTATUS read_payload(
    const wchar_t *restrict filename,
    unsigned char *restrict destination,
    ULONG capacity,
    ULONG *restrict size)
{
    FILE *file;
    long length;
    NTSTATUS status = STATUS_SUCCESS;

    file = _wfopen(filename, L"rb");
    if (file == NULL)
        return STATUS_UNSUCCESSFUL;
    if ((fseek(file, 0, SEEK_END) != 0) ||
        ((length = ftell(file)) < 0) ||
        (fseek(file, 0, SEEK_SET) != 0)) {
        status = STATUS_UNSUCCESSFUL;
    } else if ((unsigned long)length > capacity) {
        status = STATUS_BUFFER_TOO_SMALL;
    } else {
        *size = (ULONG)length;
        if (fread(destination, 1, *size, file) != *size)
            status = STATUS_UNSUCCESSFUL;
    }

    if ((fclose(file) != 0) && (status == STATUS_SUCCESS))
        status = STATUS_UNSUCCESSFUL;

    return status;
}

static
NTSTATUS write_payload(const wchar_t *restrict filename,
    const unsigned char *restrict data,
    ULONG length)
{
    FILE *file;
    NTSTATUS status = STATUS_SUCCESS;

    file = _wfopen(filename, L"wb");
    if (file == NULL)
        return STATUS_UNSUCCESSFUL;

    if (fwrite(data, 1, length, file) != length)
        status = STATUS_UNSUCCESSFUL;

    if ((fclose(file) != 0) && (status == STATUS_SUCCESS))
        status = STATUS_UNSUCCESSFUL;

    return status;
}

static
NTSTATUS ea_setmultiple(
    HANDLE handle,
    int count,
    const ea_file_arg *restrict args
)
{
    unsigned char *buffer = calloc(1, MULTI_EA_MAX);
    ULONG used = 0;
    NTSTATUS status = STATUS_SUCCESS;
    IO_STATUS_BLOCK iosb = { 0 };

    if (buffer == NULL)
        return STATUS_NO_MEMORY;

    for (int i = 0; i < count; ++i) {
        ULONG base = (ULONG)FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName);
        ULONG raw, aligned, size;
        PFILE_FULL_EA_INFORMATION entry;
        ULONG maximum = MULTI_EA_MAX - used;
        if (maximum <= base + args[i].name_length + 1U) {
            status = STATUS_BUFFER_TOO_SMALL;
            goto done;
        }
        entry = (PFILE_FULL_EA_INFORMATION)(buffer + used);
        status = read_payload(args[i].filename,
            (unsigned char *)entry->EaName + args[i].name_length + 1U,
            (maximum - base - (ULONG)args[i].name_length - 1U < 65535U) ?
                maximum - base - (ULONG)args[i].name_length - 1U : 65535U,
            &size);
        if (status != STATUS_SUCCESS) {
            (void)fwprintf(stderr, L"Cannot read '%ls': 0x%lx\n", args[i].filename, (long)status);
            goto done;
        }
        (void)fwprintf(stderr, L"setmultiple: read '%ls' (%lu bytes)\n",
            args[i].filename, (unsigned long)size);
        raw = base + (ULONG)args[i].name_length + 1U + size;
        aligned = EA_ALIGN4(raw);
        if ((i < count - 1) && aligned > maximum) {
            status = STATUS_BUFFER_TOO_SMALL;
            goto done;
        }
        entry->Flags = 0;
        entry->EaNameLength = (UCHAR)args[i].name_length;
        entry->EaValueLength = (USHORT)size;
        (void)memcpy(entry->EaName, args[i].name, args[i].name_length + 1);
        entry->NextEntryOffset = (i == count - 1) ? 0 : aligned;
        used += (i == count - 1) ? raw : aligned;
    }

    status = NtSetEaFile(handle, &iosb, buffer, used);
    if (status != STATUS_SUCCESS) {
        (void)fwprintf(stderr, L"NtSetEaFile(setmultiple) failed: 0x%lx\n", (long)status);
    }

done:
    (void)free(buffer);
    return status;
}

static
NTSTATUS ea_getmultiple(
    HANDLE handle,
    int count,
    const ea_file_arg *restrict args
)
{
    unsigned char *query = calloc(1, MULTI_EA_MAX);
    unsigned char *result = calloc(1, MULTI_EA_MAX);
    ULONG query_size = 0;
    NTSTATUS status = STATUS_SUCCESS;
    IO_STATUS_BLOCK iosb = { 0 };
    if (query == NULL || result == NULL) {
        status = STATUS_NO_MEMORY;
        goto done;
    }
    for (int i = 0; i < count; ++i) {
        ULONG raw = (ULONG)FIELD_OFFSET(FILE_GET_EA_INFORMATION, EaName) +
            (ULONG)args[i].name_length + 1U;
        ULONG step = (i == count - 1) ? raw : EA_ALIGN4(raw);
        PFILE_GET_EA_INFORMATION entry;
        if (step > MULTI_EA_MAX - query_size) {
            status = STATUS_BUFFER_TOO_SMALL;
            goto done;
        }
        entry = (PFILE_GET_EA_INFORMATION)(query + query_size);
        entry->NextEntryOffset = (i == count - 1) ? 0 : step;
        entry->EaNameLength = (UCHAR)args[i].name_length;
        (void)memcpy(entry->EaName, args[i].name, args[i].name_length + 1);
        query_size += step;
    }
    status = NtQueryEaFile(handle, &iosb, result, MULTI_EA_MAX,
        FALSE, query, query_size, NULL, TRUE);
    if (status == STATUS_NO_EAS_ON_FILE || status == STATUS_NONEXISTENT_EA_ENTRY) {
        for (int i = 0; i < count; ++i)
            (void)fwprintf(stderr,
                L"getmultiple: skipped '%ls' (EA missing)\n", args[i].filename);
        status = STATUS_SUCCESS;
        goto done;
    }
    if (status != STATUS_SUCCESS) {
        (void)fwprintf(stderr, L"NtQueryEaFile(getmultiple) failed: 0x%lx\n", (long)status);
        goto done;
    }
    /* Validate all offsets before writing any output file */
    ULONG offset = 0;
    for (;;) {
        PFILE_FULL_EA_INFORMATION entry;
        ULONG raw, next;
        if (offset > iosb.Information ||
            iosb.Information - offset < FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName)) {
            status = STATUS_INVALID_BUFFER_SIZE;
            goto done;
        }
        entry = (PFILE_FULL_EA_INFORMATION)(result + offset);
        raw = (ULONG)FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) +
            (ULONG)entry->EaNameLength + 1U + (ULONG)entry->EaValueLength;
        if (raw > iosb.Information - offset ||
            entry->EaName[entry->EaNameLength] != 0) {
            status = STATUS_INVALID_BUFFER_SIZE;
            goto done;
        }
        next = entry->NextEntryOffset;
        if (next == 0)
            break;
        if ((next & 3U) != 0 || next < raw || next > iosb.Information - offset) {
            status = STATUS_INVALID_BUFFER_SIZE;
            goto done;
        }
        offset += next;
    }
    for (int i = 0; i < count; ++i) {
        ULONG pos = 0;
        PFILE_FULL_EA_INFORMATION match = NULL;
        for (;;) {
            PFILE_FULL_EA_INFORMATION entry =
                (PFILE_FULL_EA_INFORMATION)(result + pos);
            if ((entry->EaNameLength == args[i].name_length) &&
                (memcmp(entry->EaName, args[i].name, args[i].name_length) == 0)) {
                match = entry;
                break;
            }
            if (entry->NextEntryOffset == 0)
                break;
            pos += entry->NextEntryOffset;
        }

        /* Windows can return an empty placeholder for a missing requested EA */
        if (match == NULL || match->EaValueLength == 0) {
            (void)fwprintf(stderr,
                L"getmultiple: skipped '%ls' (EA missing or empty)\n",
                args[i].filename);
            continue;
        }

        bool nfs3 = (strcmp(args[i].name, "NfsV3Attributes") == 0);
        if (nfs3 && (match->EaValueLength < sizeof(nfs3_attrs))) {
            status = STATUS_INVALID_BUFFER_SIZE;
            goto done;
        }
        const unsigned char *value = (const unsigned char *)match->EaName +
            match->EaNameLength + 1;
        if (nfs3) {
            nfs3_attrs attrs;

            FILE *file = _wfopen(args[i].filename, L"w");
            if (file == NULL) {
                status = STATUS_UNSUCCESSFUL;
                goto done;
            }

            /* Copy value to handle alignment */
            (void)memcpy(&attrs, value, sizeof(attrs));
            print_nfs3attr(file, &attrs);
            int write_error = ferror(file);

            if ((fclose(file) != 0) || write_error)
                status = STATUS_UNSUCCESSFUL;
        } else {
            status = write_payload(args[i].filename, value,
                match->EaValueLength);
        }
        if (status != STATUS_SUCCESS) {
            (void)fwprintf(stderr, L"getmultiple: cannot write '%ls': 0x%lx\n",
                args[i].filename, (long)status);
            goto done;
        }
        (void)fwprintf(stderr, L"getmultiple: wrote '%ls'\n", args[i].filename);
    }
done:
    (void)free(query);
    (void)free(result);
    return status;
}

static void usage(void)
{
    (void)fwprintf(stderr,
        L"Usage: nfs_ea [/?|-h]\n"
        L"       nfs_ea [/S] [/D] <path> <command> [arguments]\n"
        L"Commands:\n"
        L"  ntcreate <name> <value> | <attrname=filename>\n"
        L"  set <name> [value]\n"
        L"  get <name> [name...]\n"
        L"  getnfs3attr | list\n"
        L"  setmultiple <attrname=filename> [...]\n"
        L"  getmultiple <attrname=filename> [...]\n"
        L"Options: /S operate on symlink itself (not ntcreate); /D directory\n"
        L"         /? or -h show this help\n");
}

/* Validate the complete command line before performing any file I/O */
static int parse_arguments(int *restrict argc, const wchar_t ***restrict argv,
    bool *restrict open_symlink, bool *restrict open_directory)
{
    int n = *argc;
    const wchar_t **v = *argv;
    int index = 1;

    while (index < n) {
        if ((wcscmp(v[index], L"/?") == 0) ||
            (wcscmp(v[index], L"-h") == 0)) {
            usage();
            return EXIT_SUCCESS;
        }
        if (wcscmp(v[index], L"/S") == 0) {
            if (*open_symlink)
                goto invalid;
            *open_symlink = true;
        } else if (wcscmp(v[index], L"/D") == 0) {
            if (*open_directory)
                goto invalid;
            *open_directory = true;
        } else {
            break;
        }
        index++;
    }
    n -= index - 1;
    v += index - 1;
    if (n < 3)
        goto invalid;
    const wchar_t *command = v[2];
    if (wcscmp(command, L"ntcreate") == 0) {
        if (*open_symlink || ((n != 4) && (n != 5)))
            goto invalid;
    } else if (wcscmp(command, L"set") == 0) {
        if ((n < 4) || (n > 5))
            goto invalid;
    } else if ((wcscmp(command, L"get") == 0) ||
        (wcscmp(command, L"setmultiple") == 0) ||
        (wcscmp(command, L"getmultiple") == 0)) {
        if (n < 4)
            goto invalid;
    } else if ((wcscmp(command, L"list") == 0) ||
        (wcscmp(command, L"getnfs3attr") == 0)) {
        if (n != 3)
            goto invalid;
    } else {
        goto invalid;
    }
    if ((wcscmp(command, L"setmultiple") == 0) ||
        (wcscmp(command, L"getmultiple") == 0) ||
        ((wcscmp(command, L"ntcreate") == 0) && (n == 4))) {
        for (int i = 3; i < n; ++i) {
            const wchar_t *equal = wcschr(v[i], L'=');
            if ((equal == NULL) || (equal == v[i]) || (equal[1] == L'\0'))
                goto invalid;
        }
    }
    *argc = n;
    *argv = v;
    return -1; /* Valid command */
invalid:
    usage();
    return EXIT_USAGE;
}

int wmain(int argc, const wchar_t *argv[])
{
    OBJECT_ATTRIBUTES ObjectAttributes;
    ACCESS_MASK DesiredAccess = GENERIC_READ;
    ULONG FileAttributes = 0;
    ULONG ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    ULONG CreateDisposition = FILE_OPEN_IF;
    //ULONG CreateOptions = FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT;
    ULONG CreateOptions = 0;
    DWORD Win32OpenFlags = FILE_FLAG_BACKUP_SEMANTICS;
    HANDLE FileHandle;
    IO_STATUS_BLOCK IoStatusBlock;
    NTSTATUS status = STATUS_SUCCESS;

    _Alignas(8) CHAR Buffer[MAX_FULLEA] = { 0 };
    PFILE_FULL_EA_INFORMATION EaBuffer = NULL;
    ULONG EaLength = 0;

    /* Options precede the pathname and may appear in either order */
    bool OpenSymlink = false;
    bool OpenDirectory = false;

    int parse_result = parse_arguments(&argc, &argv, &OpenSymlink, &OpenDirectory);
    if (parse_result != -1)
        return (parse_result == EXIT_SUCCESS) ? EXIT_SUCCESS : EXIT_USAGE;

    if (OpenSymlink) {
        CreateOptions |= FILE_OPEN_REPARSE_POINT;
        Win32OpenFlags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    if (OpenDirectory) {
        CreateOptions |= FILE_DIRECTORY_FILE;
        FileAttributes |= FILE_ATTRIBUTE_DIRECTORY;
    }

    const wchar_t *FileName = argv[1];

    if (wcscmp(argv[2], L"ntcreate") == 0) {
        if ((argc != 4) && (argc != 5)) {
            (void)fwprintf(stderr, L"Usage: nfs_ea <ntobjectpath> ntcreate <name> <value> | <attrname=filename>\n");
            status = STATUS_INVALID_PARAMETER;
            goto out;
        }

        CreateDisposition = OpenDirectory ? FILE_OPEN_IF : FILE_OVERWRITE_IF;

        if (argc == 4) {
            ea_file_arg arg;
            unsigned char *payload = NULL;
            ULONG length = 0;
            ULONG base;

            base = (ULONG)FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName);
            status = parse_ea_file_args(1, argv + 3, &arg);
            if (status != STATUS_SUCCESS)
                goto out;
            payload = malloc(65535U);
            if (payload == NULL) {
                status = STATUS_NO_MEMORY;
                goto out;
            }
            status = read_payload(arg.filename, payload, 65535U, &length);
            if (status == STATUS_SUCCESS) {
                ULONG total = base + (ULONG)arg.name_length + 1U + length;
                EaBuffer = calloc(1, total);
                if (EaBuffer == NULL)
                    status = STATUS_NO_MEMORY;
                else {
                    EaBuffer->EaNameLength = (UCHAR)arg.name_length;
                    EaBuffer->EaValueLength = (USHORT)length;
                    (void)memcpy(EaBuffer->EaName, arg.name, arg.name_length + 1U);
                    (void)memcpy(EaBuffer->EaName + arg.name_length + 1U, payload, length);
                    EaLength = total;
                }
            }
            (void)free(payload);
            if (status != STATUS_SUCCESS)
                goto out;
        } else {
            EaBuffer = (PFILE_FULL_EA_INFORMATION)Buffer;
            status = full_ea_init(argv[3], argv[4], EaBuffer, &EaLength);
            if (status != STATUS_SUCCESS)
                goto out;
        }
        (void)wprintf(L"Creating %ls '%ls'.\n", OpenDirectory ? L"directory" : L"file", FileName);
    } else if (wcscmp(argv[2], L"set") == 0) {
        if (argc < 4) {
            (void)fwprintf(stderr, L"Usage: nfs_ea <ntobjectpath> set <name> [value]\n");
            status = STATUS_INVALID_PARAMETER;
            goto out;
        }
        DesiredAccess |= GENERIC_WRITE;
    } else if (wcscmp(argv[2], L"get") == 0) {
        if (argc < 4) {
            (void)fwprintf(stderr, L"Usage: nfs_ea <ntobjectpath> get <name> [name...]\n");
            status = STATUS_INVALID_PARAMETER;
            goto out;
        }
    } else if ((wcscmp(argv[2], L"setmultiple") == 0) ||
               (wcscmp(argv[2], L"getmultiple") == 0)) {
        if (argc < 4) {
            (void)fwprintf(stderr, L"Usage: nfs_ea <ntobjectpath> <setmultiple|getmultiple> <attrname=filename> [...]\n");
            status = STATUS_INVALID_PARAMETER;
            goto out;
        }
        if (wcscmp(argv[2], L"setmultiple") == 0)
            DesiredAccess |= GENERIC_WRITE;
    } else if (wcscmp(argv[2], L"getnfs3attr") == 0) {
        if (argc < 3) {
            (void)fwprintf(stderr, L"Usage: nfs_ea <ntobjectpath> getnfs3attr\n");
            status = STATUS_INVALID_PARAMETER;
            goto out;
        }
    } else if (wcscmp(argv[2], L"list") != 0) {
        (void)fwprintf(stderr, L"Usage: nfs_ea <ntobjectpath> <ntcreate|set|get|getnfs3attr|list|setmultiple|getmultiple> ...\n");
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    /*
     * HACK(?!): Avoid |FILE_READ_DATA| on symlinks:
     * EA operations need EA access only
     * FIXME: Why do we need this ?
     */
    if (((Win32OpenFlags & FILE_FLAG_OPEN_REPARSE_POINT) != 0) &&
        (wcscmp(argv[2], L"ntcreate") != 0)) {
        DesiredAccess = SYNCHRONIZE | FILE_READ_ATTRIBUTES;
        if ((wcscmp(argv[2], L"set") == 0) ||
            (wcscmp(argv[2], L"setmultiple") == 0))
            DesiredAccess |= FILE_WRITE_EA;
        else
            DesiredAccess |= FILE_READ_EA;
    }

    if (wcscmp(argv[2], L"ntcreate") == 0) {
        UNICODE_STRING USFileName;

        (void)RtlInitUnicodeString(&USFileName, FileName);
        InitializeObjectAttributes(&ObjectAttributes, &USFileName, 0, NULL, NULL);

        /*
         * |CreateFileW()| does not have an argument to pass EAs at file
         * creation time, so we have to use |NtCreateFile()|
         */
        status = NtCreateFile(&FileHandle, DesiredAccess, &ObjectAttributes,
            &IoStatusBlock, NULL, FileAttributes, ShareAccess,
            CreateDisposition, CreateOptions, EaBuffer, EaLength);
        if (status != STATUS_SUCCESS) {
            (void)fwprintf(stderr, L"NtCreateFile('%ls') failed with 0x%lx\n",
                FileName, (long)status);
            goto out;
        }
    } else {
        FileHandle = CreateFileW(FileName, DesiredAccess,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, Win32OpenFlags, NULL);
        if (FileHandle == INVALID_HANDLE_VALUE) {
            DWORD lasterr = GetLastError();
            status = STATUS_UNSUCCESSFUL;
            (void)fwprintf(stderr,
                L"CreateFileW('%ls') failed with Win32 lasterr=%d\n",
                FileName, (int)lasterr);
            goto out;
        }
    }

    if (wcscmp(argv[2], L"set") == 0) {
        EaBuffer = (PFILE_FULL_EA_INFORMATION)Buffer;
        status = full_ea_init(argv[3], argc > 4 ? argv[4] : NULL,
            EaBuffer, &EaLength);
        if (status)
            goto out_close;

        (void)wprintf(L"Setting extended attribute '%ls' on file '%ls':\n",
            argv[3], FileName);
        status = ea_set(FileHandle, EaBuffer, EaLength);
    }
    else if (wcscmp(argv[2], L"get") == 0) {
        (void)wprintf(L"Querying extended attribute on file '%ls':\n",
            FileName);
        status = ea_get(FileHandle, argv + 3, argc - 3);
    }
    else if ((wcscmp(argv[2], L"setmultiple") == 0) ||
               (wcscmp(argv[2], L"getmultiple") == 0)) {
        int count = argc - 3;
        ea_file_arg *args = calloc((size_t)count, sizeof(*args));
        if (args == NULL) {
            status = STATUS_NO_MEMORY;
            goto out_close;
        }
        status = parse_ea_file_args(count, argv + 3, args);
        if (status == STATUS_SUCCESS) {
            if (wcscmp(argv[2], L"setmultiple") == 0)
                status = ea_setmultiple(FileHandle, count, args);
            else
                status = ea_getmultiple(FileHandle, count, args);
        } else {
            (void)fwprintf(stderr, L"Invalid attrname=filename argument\n");
        }
        (void)free(args);
    }
    else if (wcscmp(argv[2], L"getnfs3attr") == 0) {
        (void)wprintf(L"Querying extended attribute 'NfsV3Attributes' on file '%ls':\n",
            FileName);
        status = ea_get_nfs3attr(FileHandle);
    }
    else if (wcscmp(argv[2], L"list") == 0) {
        (void)wprintf(L"Listing extended attributes for '%ls':\n",
            FileName);
        status = ea_list(FileHandle);
    }
    else if (wcscmp(argv[2], L"ntcreate") == 0) {
        (void)wprintf(L"%ls '%ls' was created\n",
            OpenDirectory ? L"Directory" : L"File", FileName);
        if (argc == 5)
            status = ea_get(FileHandle, argv + 3, 1);
    }

out_close:
    (void)NtClose(FileHandle);

out:
    if ((argc >= 4) && (wcscmp(argv[2], L"ntcreate") == 0) &&
        (EaBuffer != NULL) && (EaBuffer != (PFILE_FULL_EA_INFORMATION)Buffer))
        (void)free(EaBuffer);
    return (status == STATUS_SUCCESS) ? EXIT_SUCCESS : EXIT_FAILURE;
}
