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

#include <Windows.h>
#include <stdio.h>
#include <strsafe.h>

#include "nfs41_build_features.h"
#include "from_kernel.h"
#include "nfs41_ops.h"
#include "delegation.h"
#include "upcall.h"
#include "upcallutil.h"
#include "symlinkutil.h"
#include "util.h"
#include "daemon_debug.h"
#include "nfs_ea.h"
#ifdef NFS41_DRIVER_WINSTREAMS_SUPPORT
#include "winstreams.h"
#endif /* NFS41_DRIVER_WINSTREAMS_SUPPORT */

/*
 * |WIN_NFS4_EA_NAME_PREFIX| - Prefix for Windows EAs in NFSv4
 * named attribute namespace
 *
 * We need such a prefix to avoid colliding with other users
 * in the NFSv4 named attribute namespace - for example SUN Microsystrems
 * (Solaris, Illumos, ...) uses "SUNWattr_" as prefix, and setting
 * such attributes can cause data corruption (or in case of
 * "SUNWattr_ro" will fail, because the attribute file is
 * read-only).
 */
#define WIN_NFS4_EA_NAME_PREFIX "win32.ea."
#define WIN_NFS4_EA_NAME_PREFIX_LEN (9)
#define WIN_NFS4_EA_VALUE_MAX 0xFFFF

#define EALVL 2 /* dprintf level for extended attribute logging */


static int set_ea_value(
    IN nfs41_session *session,
    IN nfs41_path_fh *parent,
    IN state_owner4 *owner,
    IN PFILE_FULL_EA_INFORMATION ea)
{
    nfs41_path_fh file = { 0 };
    nfs41_file_info createattrs;
    open_claim4 claim;
    stateid_arg stateid;
    open_delegation4 delegation = { 0 };
    nfs41_write_verf verf;
    uint32_t bytes_written;
    int status;
    char prefixed_name[256];

    DPRINTF(EALVL,
        ("set_ea_value: "
            "ea->(EaName='%.*s' EaNameLength=%d)\n",
            (int)ea->EaNameLength,
            ea->EaName,
            (int)ea->EaNameLength));

    (void)snprintf(prefixed_name, sizeof(prefixed_name), "%s%.*s",
        WIN_NFS4_EA_NAME_PREFIX,
        (int)ea->EaNameLength,
        ea->EaName);

    /* remove the file on empty value */
    if (ea->EaValueLength == 0) {
        nfs41_component name;
        name.name = prefixed_name;
        name.len = (USHORT)strlen(prefixed_name);
        nfs41_remove(session, parent, &name, 0);
        status = NFS4_OK;
        goto out;
    }

    claim.claim = CLAIM_NULL;
    claim.u.null.filename = &file.name;
    file.name.name = prefixed_name;
    file.name.len = (USHORT)strlen(prefixed_name);

    createattrs.attrmask.count = 2;
    createattrs.attrmask.arr[0] = FATTR4_WORD0_SIZE;
    createattrs.attrmask.arr[1] = FATTR4_WORD1_MODE;
    createattrs.size = 0;
    createattrs.mode = 0664;

    status = nfs41_open(session, parent, &file, owner, &claim,
        OPEN4_SHARE_ACCESS_WRITE | OPEN4_SHARE_ACCESS_WANT_NO_DELEG,
        OPEN4_SHARE_DENY_BOTH, OPEN4_CREATE, UNCHECKED4,
        &createattrs, TRUE, &stateid.stateid, &delegation, NULL);
    if (status) {
        eprintf("set_ea_value: "
            "nfs41_open(ea_name='%s') failed with '%s'\n",
            prefixed_name,
            nfs_error_string(status));
        goto out;
    }

    status = nfs41_write(session, &file, &stateid,
        EA_VALUE(ea),
        ea->EaValueLength, 0, FILE_SYNC4, &bytes_written,
        &verf, NULL);
    if (status) {
        eprintf("set_ea_value: "
            "nfs41_write(ea_name='%s') failed with '%s'\n",
            prefixed_name,
            nfs_error_string(status));
        goto out_close;
    }

out_close:
    nfs41_close(session, &file, &stateid);
out:
    return status;
}

static
bool is_cygwin_nfsea_name(const char *restrict name, size_t len)
{
    return ((len == EA_NFSV3ATTRIBUTES_LEN) &&
        (memcmp(name, EA_NFSV3ATTRIBUTES, len) == 0)) ||
        ((len == EA_NFSACTONLINK_LEN) &&
        (memcmp(name, EA_NFSACTONLINK, len) == 0)) ||
        ((len == EA_NFSSYMLINKTARGETNAME_LEN) &&
        (memcmp(name, EA_NFSSYMLINKTARGETNAME, len) == 0));
}

int nfs41_ea_set(
    IN nfs41_open_state *state,
    IN PFILE_FULL_EA_INFORMATION ea)
{
    nfs41_path_fh attrdir = { 0 };
    int status;

    status = nfs41_rpc_openattr(state->session, &state->file, TRUE, &attrdir.fh);
    if (status) {
        eprintf("nfs41_ea_set(state->path.path='%s'): "
            "nfs41_rpc_openattr() failed with error '%s'\n",
            state->path.path, nfs_error_string(status));
        goto out;
    }

    while (status == NFS4_OK) {
        if (!is_cygwin_nfsea_name(ea->EaName, ea->EaNameLength))
            status = set_ea_value(state->session, &attrdir, &state->owner, ea);

        if (ea->NextEntryOffset == 0)
            break;
        ea = (PFILE_FULL_EA_INFORMATION)EA_NEXT_ENTRY(ea);
    }
out:
    return status;
}


/* NFS41_SYSOP_EA_SET */
static int parse_setexattr(
    const unsigned char *restrict buffer,
    uint32_t length,
    nfs41_upcall *upcall)
{
    int status;
    setexattr_upcall_args *args = &upcall->args.setexattr;

    status = safe_read(&buffer, &length, &args->mode, sizeof(args->mode));
    if (status) goto out;
    status = safe_read(&buffer, &length, &args->buf_len, sizeof(args->buf_len));
    if (status) goto out;
    status = safe_read(&buffer, &length, &args->buf, sizeof(args->buf));
    if (status) goto out;

    EASSERT(length == 0);

    DPRINTF(1,
        ("parsing NFS41_SYSOP_EA_SET: "
        "buf=0xp,buf_len=%ld,mode=0%lo\n",
        args->buf, (long)args->buf_len, (long)args->mode));
out:
    return status;
}

static int handle_setexattr(void *daemon_context, nfs41_upcall *upcall)
{
    int status = NFS4_OK;
    setexattr_upcall_args *args = &upcall->args.setexattr;
    nfs41_open_state *state = upcall->state_ref;
    PFILE_FULL_EA_INFORMATION ea =
        (PFILE_FULL_EA_INFORMATION)args->buf;

    if ((ea == NULL) && (args->mode == (uint32_t)-1)) {
        eprintf("handle_setexattr(state->path.path='%s'): no EA and no mode\n",
            state->path.path);
        status = ERROR_INVALID_PARAMETER;
        goto out;
    }

#ifdef NFS41_DRIVER_WINSTREAMS_SUPPORT
    /*
     * FIXME: Setting EA with stream name is not supported
     * (yet), the expectation is that doing this for stream "abc:str1" will
     * set the EA for "abc"
     *
     * FIXME: What about setting mode etc. with Cygwin/SFU EAs ?
     * This should effect the stream itself, right ?
     */
    if (is_stream_path_fh(&state->file)) {
        DPRINTF(0,
            ("handle_setexattr(state->path.path='%s'): "
            "Setting EA with stream name not implemented yet\n",
            state->path.path));
        return ERROR_NOT_SUPPORTED;
    }
#endif /* NFS41_DRIVER_WINSTREAMS_SUPPORT */

    /* break read delegations before SETATTR */
    nfs41_delegation_return(state->session, &state->file,
        OPEN_DELEGATE_READ, FALSE);

    if (args->mode != (uint32_t)-1) {
        nfs41_file_info info;
        stateid_arg stateid;

        nfs41_open_write_stateid_arg(state, &stateid);

        info.mode = args->mode;
        info.attrmask.arr[0] = 0;
        info.attrmask.arr[1] = FATTR4_WORD1_MODE;
        info.attrmask.count = 2;

        status = nfs41_setattr(state->session, &state->file, &stateid, &info);
        if (status) {
            DPRINTF(1,
                ("nfs41_setattr(state->path.path='%s') failed, nfserror='%s'\n",
                state->path.path,
                nfs_error_string(status)));
            goto out;
        }

        EASSERT(bitmap_isset(&info.attrmask, 0, FATTR4_WORD0_CHANGE));
        args->changeattr = info.change;
    }

    if (ea != NULL) {
        if (!state->file.fh.superblock->nfs_namedattr_support) {
            status = ERROR_EAS_NOT_SUPPORTED;
            goto out;
        }

        status = nfs41_ea_set(state, ea);

        /* FIXME: We should get |FATTR4_WORD0_CHANGE| here... */
    }
out:
    return nfs_to_windows_error(status, ERROR_NOT_SUPPORTED);
}

static int marshall_setexattr(
    unsigned char *restrict buffer,
    uint32_t *restrict length,
    nfs41_upcall *restrict upcall)
{
    const setexattr_upcall_args *args = &upcall->args.setexattr;
    return safe_write(&buffer, length,
        &args->changeattr, sizeof(args->changeattr));
}


/* NFS41_SYSOP_EA_GET */
static int parse_getexattr(
    const unsigned char *restrict buffer,
    uint32_t length,
    nfs41_upcall *upcall)
{
    int status;
    getexattr_upcall_args *args = &upcall->args.getexattr;

    status = safe_read(&buffer, &length, &args->eaindex, sizeof(args->eaindex));
    if (status) goto out;
    status = safe_read(&buffer, &length, &args->restart, sizeof(args->restart));
    if (status) goto out;
    status = safe_read(&buffer, &length, &args->single, sizeof(args->single));
    if (status) goto out;
    status = safe_read(&buffer, &length, &args->buf_len, sizeof(args->buf_len));
    if (status) goto out;
    status = safe_read(&buffer, &length, &args->ealist_len, sizeof(args->ealist_len));
    if (status) goto out;
    status = get_safe_read_bufferpos(&buffer, &length,
        args->ealist_len, (const void **)&args->ealist);
    if (status) goto out;
    status = safe_read(&buffer, &length, &args->buf, sizeof(args->buf));
    if (status) goto out;

    EASSERT(length == 0);

    DPRINTF(1, ("parsing NFS41_SYSOP_EA_GET: buf_len=%d Index %d Restart %d "
        "Single %d\n", args->buf_len,args->eaindex, args->restart, args->single));
out:
    return status;
}

#define ALIGNED_EASIZE(len) \
    (align4(sizeof(FILE_GET_EA_INFORMATION) + (len)))


static uint32_t calculate_ea_list_length(
    IN const unsigned char *restrict position,
    IN uint32_t remaining)
{
    const nfs41_readdir_entry *entry;
    uint32_t length = 0;

    while (remaining) {
        entry = (const nfs41_readdir_entry*)position;

        if ((entry->name_len > WIN_NFS4_EA_NAME_PREFIX_LEN) &&
            (memcmp(entry->name,
                WIN_NFS4_EA_NAME_PREFIX, WIN_NFS4_EA_NAME_PREFIX_LEN) == 0) &&
            !is_cygwin_nfsea_name(
                entry->name + WIN_NFS4_EA_NAME_PREFIX_LEN,
                entry->name_len - WIN_NFS4_EA_NAME_PREFIX_LEN)) {
            length +=
                ALIGNED_EASIZE(entry->name_len-WIN_NFS4_EA_NAME_PREFIX_LEN);
        }

        if (!entry->next_entry_offset)
            break;

        position += entry->next_entry_offset;
        remaining -= entry->next_entry_offset;
    }
    return length;
}

static void populate_ea_list(
    IN const unsigned char *restrict position,
    OUT PFILE_GET_EA_INFORMATION restrict ea_list)
{
    const nfs41_readdir_entry *entry;
    PFILE_GET_EA_INFORMATION ea = ea_list;
    PFILE_GET_EA_INFORMATION last_win_ea = NULL;
    bool is_win_ea;

    for (;;) {
        entry = (const nfs41_readdir_entry*)position;

        if ((entry->name_len > WIN_NFS4_EA_NAME_PREFIX_LEN) &&
            (memcmp(entry->name,
                WIN_NFS4_EA_NAME_PREFIX, WIN_NFS4_EA_NAME_PREFIX_LEN) == 0) &&
            !is_cygwin_nfsea_name(
                entry->name + WIN_NFS4_EA_NAME_PREFIX_LEN,
                entry->name_len - WIN_NFS4_EA_NAME_PREFIX_LEN)) {
            is_win_ea = true;
        }
        else {
            is_win_ea = false;
        }

        if (is_win_ea) {
            ea->EaNameLength =
                (UCHAR)(entry->name_len - WIN_NFS4_EA_NAME_PREFIX_LEN);
            (void)memcpy(ea->EaName,
                entry->name+WIN_NFS4_EA_NAME_PREFIX_LEN,
                ea->EaNameLength);

            DPRINTF(EALVL,
                ("populate_ea_list: adding ea "
                    "entry->(name='%.*s' name_len=%d) "
                    "ea->(EaName='%.*s' EaNameLength=%d)\n",
                    (int)entry->name_len,
                    entry->name,
                    (int)entry->name_len,
                    (int)ea->EaNameLength,
                    ea->EaName,
                    (int)ea->EaNameLength));
            last_win_ea = ea;
        }

        if (!entry->next_entry_offset) {
            (last_win_ea?last_win_ea:ea)->NextEntryOffset = 0;
            break;
        }

        if (is_win_ea) {
            ea->NextEntryOffset = ALIGNED_EASIZE(ea->EaNameLength);
            ea = (PFILE_GET_EA_INFORMATION)EA_NEXT_ENTRY(ea);
        }

        position += entry->next_entry_offset;
    }
}

static int get_ea_list(
    IN OUT nfs41_open_state *state,
    IN nfs41_path_fh *eadir,
    OUT PFILE_GET_EA_INFORMATION *ealist_out,
    OUT uint32_t *eaindex_out)
{
    unsigned char *entry_list;
    PFILE_GET_EA_INFORMATION ea_list;
    uint32_t entry_len, ea_size;
    int status = NO_ERROR;
    bitmap4 attr_request = {
        .count = 0 /* don't request attributes */
    };

    EnterCriticalSection(&state->ea.lock);

    if (state->ea.list != INVALID_HANDLE_VALUE) {
        /* use cached ea names */
        *ealist_out = state->ea.list;
        *eaindex_out = state->ea.index;
        goto out;
    }

    /* read the entire directory into a nfs41_readdir_entry buffer */
    status = read_entire_dir(state->session, eadir, &attr_request,
        &entry_list, &entry_len);
    if (status)
        goto out;

    ea_size = calculate_ea_list_length(entry_list, entry_len);
    if (ea_size == 0) {
        *ealist_out = state->ea.list = NULL;
        goto out_free;
    }
    ea_list = calloc(1, ea_size);
    if (ea_list == NULL) {
        status = ERROR_NOT_ENOUGH_MEMORY;
        goto out_free;
    }

    populate_ea_list(entry_list, ea_list);

    *ealist_out = state->ea.list = ea_list;
    *eaindex_out = state->ea.index;
out_free:
    free_entire_dir(entry_list); /* allocated by read_entire_dir() */
out:
    LeaveCriticalSection(&state->ea.lock);
    return status;
}

static int get_ea_value(
    IN nfs41_session *session,
    IN nfs41_path_fh *parent,
    IN state_owner4 *owner,
    OUT PFILE_FULL_EA_INFORMATION ea,
    IN uint32_t length,
    OUT uint32_t *needed)
{
    nfs41_path_fh file = { 0 };
    open_claim4 claim;
    stateid_arg stateid;
    open_delegation4 delegation = { 0 };
    nfs41_file_info info = { .owner = NULL, .owner_group = NULL };
    unsigned char *buffer;
    uint32_t diff, bytes_read;
    bool_t eof;
    int status;
    char prefixed_name[256];

    if (parent->fh.len == 0) /* no named attribute directory */
        goto out_empty;

    DPRINTF(EALVL,
        ("get_ea_value: "
            "ea->(EaName='%.*s' EaNameLength=%d)\n",
            (int)ea->EaNameLength,
            ea->EaName,
            (int)ea->EaNameLength));

    (void)snprintf(prefixed_name, sizeof(prefixed_name), "%s%.*s",
        WIN_NFS4_EA_NAME_PREFIX,
        (int)ea->EaNameLength,
        ea->EaName);

    claim.claim = CLAIM_NULL;
    claim.u.null.filename = &file.name;
    file.name.name = prefixed_name;
    file.name.len = (USHORT)strlen(prefixed_name);

    status = nfs41_open(session, parent, &file, owner, &claim,
        OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_NO_DELEG,
        OPEN4_SHARE_DENY_WRITE, OPEN4_NOCREATE, UNCHECKED4, NULL, TRUE,
        &stateid.stateid, &delegation, &info);
    if (status) {
        eprintf("get_ea_value: "
            "nfs41_open(ea_name='%s') failed with '%s'\n",
            prefixed_name,
            nfs_error_string(status));
        if (status == NFS4ERR_NOENT)
            goto out_empty;
        goto out;
    }

    if (info.size > WIN_NFS4_EA_VALUE_MAX) {
        eprintf("get_ea_value(ea_name='%s'): EA size %llu exceeds maximum %u\n",
            prefixed_name, (unsigned long long)info.size,
            (unsigned int)WIN_NFS4_EA_VALUE_MAX);
        status = NFS4ERR_FBIG;
        goto out_close;
    }

    buffer = (unsigned char*)ea->EaName + ea->EaNameLength + 1;
    diff = (uint32_t)(buffer - (unsigned char*)ea);

    /* make sure we have room for the value */
    if ((info.size > length) || (diff > (length - info.size))) {
        *needed = (uint32_t)(sizeof(FILE_FULL_EA_INFORMATION) +
            ea->EaNameLength + info.size);
        status = NFS4ERR_TOOSMALL;
        goto out_close;
    }

    /* read directly into the ea buffer */
    status = nfs41_read(session, &file, &stateid,
        0, length - diff, buffer, &bytes_read, &eof);
    if (status) {
        eprintf("get_ea_value: nfs41_read() failed with '%s'\n",
            nfs_error_string(status));
        goto out_close;
    }
    if (!eof) {
        *needed = (uint32_t)(sizeof(FILE_FULL_EA_INFORMATION) +
            ea->EaNameLength + info.size);
        status = NFS4ERR_TOOSMALL;
        goto out_close;
    }

    ea->EaValueLength = (USHORT)bytes_read;

out_close:
    nfs41_close(session, &file, &stateid);
out:
    return status;

out_empty: /* return an empty value */
    ea->EaValueLength = 0;
    status = NFS4_OK;
    goto out;
}

static int empty_ea_error(
    IN uint32_t index,
    IN BOOLEAN restart)
{
    /* choose an error value depending on the arguments */
    if (index)
        return ERROR_INVALID_EA_HANDLE;

    if (!restart)
        return ERROR_NO_MORE_FILES;  /* -> STATUS_NO_MORE_EAS */

    return ERROR_FILE_NOT_FOUND; /* -> STATUS_NO_EAS_ON_FILE */
}

static int overflow_error(
    IN OUT getexattr_upcall_args *args,
    IN PFILE_FULL_EA_INFORMATION prev,
    IN uint32_t needed)
{
    if (prev) {
        /* unlink the overflowing entry, but copy the entries that fit */
        prev->NextEntryOffset = 0;
        args->buf_len = (uint32_t)((unsigned char *)prev - args->buf) +
            FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) +
            prev->EaNameLength + 1 + prev->EaValueLength;
        args->overflow = ERROR_BUFFER_OVERFLOW;
    } else {
        /* no entries fit; return only the length needed */
        args->buf_len = needed;
        args->overflow = ERROR_INSUFFICIENT_BUFFER;
    }

    /* in either case, the upcall must return NO_ERROR so we
     * can copy this information down to the driver */
    return NO_ERROR;
}


static int get_cygwin_symlink_ea(
    IN nfs41_open_state *state,
    IN const FILE_GET_EA_INFORMATION *restrict query,
    OUT PFILE_FULL_EA_INFORMATION ea,
    IN uint32_t remaining,
    OUT uint32_t *restrict needed)
{
    char target[NFS41_MAX_PATH_LEN];
    uint32_t target_len;
    uint32_t header_len = FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) +
        query->EaNameLength + 1;
    int status = NO_ERROR;
    int wc_len;

    if (state->type != NF4LNK) {
        /*
         * SFU+Cygwin expects an empty "NfsSymlinkTargetName" EA for
         * non-links
         */
        target_len = 0;
    } else {
        status = nfs41_readlink(state->session, &state->file,
            NFS41_MAX_PATH_LEN, target, &target_len);
    }
    if (status) {
        eprintf("get_cygwin_symlink_ea(state->path.path='%s'): "
            "nfs41_readlink() failed with '%s'\n",
            state->path.path, nfs_error_string(status));
        return map_symlink_errors(status);
    }

    wc_len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        target, (int)target_len, NULL, 0);
    if ((target_len != 0) && (wc_len == 0)) {
        eprintf("get_cygwin_symlink_ea(state->path.path='%s'): "
            "MultiByteToWideChar() failed, lasterr=%d\n",
            state->path.path, (int)GetLastError());
        return ERROR_INVALID_DATA;
    }

    if (((uint32_t)wc_len * sizeof(wchar_t)) > WIN_NFS4_EA_VALUE_MAX) {
        eprintf("get_cygwin_symlink_ea(state->path.path='%s'): value exceeds EA maximum\n",
            state->path.path);
        return ERROR_FILE_TOO_LARGE;
    }
    *needed = header_len + (uint32_t)wc_len * sizeof(wchar_t);
    if (remaining < *needed)
        return NFS4ERR_TOOSMALL;

    ea->NextEntryOffset = 0;
    ea->Flags = 0;
    ea->EaNameLength = query->EaNameLength;
    ea->EaValueLength = (USHORT)(wc_len * sizeof(wchar_t));
    (void)memcpy(ea->EaName, query->EaName, query->EaNameLength);
    ea->EaName[query->EaNameLength] = '\0';

    if (wc_len != 0) {
        int converted = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            target, (int)target_len,
            (LPWSTR)(ea->EaName + query->EaNameLength + 1), wc_len);
        if (converted != wc_len)
            return ERROR_INVALID_DATA;
    }

    return NO_ERROR;
}

static int handle_getexattr(void *daemon_context, nfs41_upcall *upcall)
{
    getexattr_upcall_args *args = &upcall->args.getexattr;
    PFILE_GET_EA_INFORMATION query = (PFILE_GET_EA_INFORMATION)args->ealist;
    PFILE_FULL_EA_INFORMATION ea, prev = NULL;
    nfs41_open_state *state = upcall->state_ref;
    nfs41_path_fh parent = { 0 };
    uint32_t remaining, needed, index = 0;
    int status;

#ifdef NFS41_DRIVER_WINSTREAMS_SUPPORT
    /*
     * FIXME: Getting EA with stream name is not supported
     * (yet), the expectation is that doing this for stream "abc:str1" will
     * return EAs for "abc"
     *
     * FIXME: What about getting mode etc. with Cygwin/SFU EAs ?
     * This should effect the stream itself, right ?
     */
    if (is_stream_path_fh(&state->file)) {
        DPRINTF(0,
            ("handle_getexattr(state->path.path='%s'): "
            "Getting EA with stream name not implemented yet\n",
            state->path.path));
        return ERROR_NOT_SUPPORTED;
    }
#endif /* NFS41_DRIVER_WINSTREAMS_SUPPORT */

    if ((args->buf_len != 0) && (args->buf == NULL)) {
        eprintf("handle_getexattr(state->path.path='%s'): "
            "missing output mapping\n",
            state->path.path);
        return ERROR_INVALID_PARAMETER;
    }

    /*
     * "Synthetic" Cygwin/SFU Nfs* EAs never require NFS OPENATTR.
     * In a mixed query, OPENATTR is needed only if at least one ordinary
     * EA is requested
     */
    bool need_openattr;
    if (query != NULL) {
        PFILE_GET_EA_INFORMATION first;
        bool nfsv3attr;
        bool nfssymlinkattr;

        need_openattr = false;

        for (first = query ; ; query = (PFILE_GET_EA_INFORMATION)EA_NEXT_ENTRY(query)) {
            nfsv3attr =
                ((query->EaNameLength == EA_NFSV3ATTRIBUTES_LEN) &&
                (memcmp(query->EaName, EA_NFSV3ATTRIBUTES, query->EaNameLength) == 0));
            nfssymlinkattr =
                ((query->EaNameLength == EA_NFSSYMLINKTARGETNAME_LEN) &&
                (memcmp(query->EaName, EA_NFSSYMLINKTARGETNAME, query->EaNameLength) == 0));
            if ((nfsv3attr == false) && (nfssymlinkattr == false)) {
                need_openattr = true;
                break;
            }
            if (query->NextEntryOffset == 0)
                break;
        }

        query = (PFILE_GET_EA_INFORMATION)first;
    }
    else {
        need_openattr = true;
    }

    if (need_openattr) {
        if (!state->file.fh.superblock->nfs_namedattr_support) {
            status = ERROR_EAS_NOT_SUPPORTED;
            goto out;
        }

        status = nfs41_rpc_openattr(state->session,
            &state->file, FALSE, &parent.fh);
    }
    else {
        status = NFS4_OK;
    }

    if (status == NFS4ERR_NOENT) { /* no named attribute directory */
        DPRINTF(EALVL,
            ("no named attribute directory for '%s'\n",
            state->path.path));
        if (query == NULL) {
            status = empty_ea_error(args->eaindex, args->restart);
            goto out;
        }
    } else if (status) {
        eprintf("handle_getexattr(state->path.path='%s'): "
            "nfs41_rpc_openattr() failed with '%s'\n",
            state->path.path,
            nfs_error_string(status));
        status = nfs_to_windows_error(status, ERROR_EAS_NOT_SUPPORTED);
        goto out;
    }

    if (query == NULL) {
        /* if no names are queried, use READDIR to list them all */
        uint32_t i;
        status = get_ea_list(state, &parent, &query, &index);
        if (status)
            goto out;

        if (query == NULL) { /* the file has no EAs */
            DPRINTF(EALVL,
                ("empty named attribute directory for '%s'\n",
                state->path.path));
            status = empty_ea_error(args->eaindex, args->restart);
            goto out;
        }

        if (args->eaindex)
            index = args->eaindex - 1; /* convert to zero-based index */
        else if (args->restart)
            index = 0;

        /* advance the list to the specified index */
        for (i = 0; i < index; i++) {
            if (query->NextEntryOffset == 0) {
                if (args->eaindex)
                    status = ERROR_INVALID_EA_HANDLE;
                else
                    status = ERROR_NO_MORE_FILES; /* STATUS_NO_MORE_EAS */
                goto out;
            }
            query = (PFILE_GET_EA_INFORMATION)EA_NEXT_ENTRY(query);
        }
    }

    ea = (PFILE_FULL_EA_INFORMATION)args->buf;
    remaining = args->buf_len;

    for (;;) {
        bool synthetic_symlink = false;
        /* make sure we have room for at least the name */
        needed = FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) +
            query->EaNameLength + 1;
        if (needed > remaining) {
            status = overflow_error(args, prev, needed);
            goto out;
        }

        ea->EaNameLength = query->EaNameLength;
        (void)memcpy(ea->EaName, query->EaName, ea->EaNameLength);
        ea->EaName[ea->EaNameLength] = '\0';
        ea->Flags = 0;

        if ((args->ealist != NULL) &&
            ((query->EaNameLength == EA_NFSV3ATTRIBUTES_LEN) &&
            (memcmp(query->EaName, EA_NFSV3ATTRIBUTES, query->EaNameLength) == 0))) {
            needed = FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) +
                query->EaNameLength + 1 + sizeof(nfs3_attrs);
            if (needed > remaining) {
                status = overflow_error(args, prev, needed);
                goto out;
            }
            ea->EaName[query->EaNameLength] = '\0';
            ea->EaValueLength = sizeof(nfs3_attrs);
            memset(EA_VALUE(ea), 0, sizeof(nfs3_attrs));
            status = NFS4_OK;
        } else if ((args->ealist != NULL) &&
            ((query->EaNameLength == EA_NFSSYMLINKTARGETNAME_LEN) &&
            (memcmp(query->EaName, EA_NFSSYMLINKTARGETNAME, query->EaNameLength) == 0))) {
            synthetic_symlink = true;
            status = get_cygwin_symlink_ea(state, query, ea,
                remaining, &needed);
        } else {
            status = get_ea_value(state->session, &parent,
                &state->owner, ea, remaining, &needed);
        }
        if (status == NFS4ERR_TOOSMALL) {
            status = overflow_error(args, prev, needed);
            goto out;
        }
        if (status) {
            if (!synthetic_symlink)
                status = nfs_to_windows_error(status, ERROR_EA_FILE_CORRUPT);
            eprintf("handle_getexattr(state->path.path='%s'): "
                "EA query failed: %d\n",
                state->path.path, status);
            goto out_free;
        }

        needed = align4(FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) +
            ea->EaNameLength + 1 + ea->EaValueLength);

        if (remaining < needed) {
            /* align4 may push NextEntryOffset past our buffer, but we
             * were still able to fit the ea value.  set remaining = 0
             * so we'll fail on the next ea (if any) */
            remaining = 0;
        } else
            remaining -= needed;

        index++;
        if (query->NextEntryOffset == 0 || args->single)
            break;

        prev = ea;
        ea->NextEntryOffset = needed;
        ea = (PFILE_FULL_EA_INFORMATION)EA_NEXT_ENTRY(ea);
        query = (PFILE_GET_EA_INFORMATION)EA_NEXT_ENTRY(query);
    }

    ea->NextEntryOffset = 0;
    args->buf_len = (uint32_t)((unsigned char *)ea - args->buf) +
        FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) +
        ea->EaNameLength + 1 + ea->EaValueLength;
out:
    if (args->ealist == NULL) { /* update the ea index */
        EnterCriticalSection(&state->ea.lock);
        state->ea.index = index;
        if (status == NO_ERROR && !args->overflow && !args->single) {
            /* listing was completed, free the cache */
            free(state->ea.list);
            state->ea.list = INVALID_HANDLE_VALUE;
        }
        LeaveCriticalSection(&state->ea.lock);
    }
    return status;

out_free:
    goto out;
}

static int marshall_getexattr(
    unsigned char *restrict buffer,
    uint32_t *restrict length,
    nfs41_upcall *restrict upcall)
{
    int status;
    const getexattr_upcall_args *args = &upcall->args.getexattr;

    status = safe_write(&buffer, length, &args->overflow, sizeof(args->overflow));
    if (status) goto out;
    status = safe_write(&buffer, length, &args->buf_len, sizeof(args->buf_len));
    if (status) goto out;

    /*
     * Always return |overflow| and |buf_len|. A normal filesystem error
     * has no EA data payload, but the fixed fields remain available to
     * the driver
     *
     * FIXME: Explicitly init |args->overflow|
     */
    if ((upcall->fs_error != ERROR_SUCCESS) ||
        (args->overflow == ERROR_INSUFFICIENT_BUFFER)) {
        goto out;
    }

out:
    return status;
}


const nfs41_upcall_op nfs41_op_setexattr = {
    .parse = parse_setexattr,
    .handle = handle_setexattr,
    .marshall = marshall_setexattr,
    .arg_size = sizeof(setexattr_upcall_args)
};

const nfs41_upcall_op nfs41_op_getexattr = {
    .parse = parse_getexattr,
    .handle = handle_getexattr,
    .marshall = marshall_getexattr,
    .arg_size = sizeof(getexattr_upcall_args)
};
