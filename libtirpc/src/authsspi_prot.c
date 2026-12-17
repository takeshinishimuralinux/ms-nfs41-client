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

#include <wintirpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <limits.h>
#ifndef _WINTIRPC
#include <rpc/types.h>
#endif /* !_WINTIRPC */
#include <rpc/xdr.h>
#include <rpc/auth.h>
#include <rpc/auth_sspi.h>
#include <rpc/rpc.h>
#include <security.h>

bool_t
xdr_rpc_sspi_cred(XDR *xdrs, struct rpc_sspi_cred *p)
{
	bool_t xdr_stat;

	xdr_stat = (xdr_u_int(xdrs, &p->gc_v) &&
		        xdr_enum(xdrs, (enum_t *)&p->gc_proc) &&
		        xdr_u_int(xdrs, &p->gc_seq) &&
		        xdr_enum(xdrs, (enum_t *)&p->gc_svc) &&
		        xdr_bytes(xdrs, (char **)&p->gc_ctx.value,
                (u_int *)&p->gc_ctx.length, MAX_AUTH_BYTES));

	log_debug("xdr_rpc_gss_cred: %s %s "
                "(v %d, proc %d, seq %d, svc %d, ctx %p:%d)",
                (xdrs->x_op == XDR_ENCODE) ? "encode" : "decode",
                (xdr_stat == TRUE) ? "success" : "failure",
                p->gc_v, p->gc_proc, p->gc_seq, p->gc_svc,
                p->gc_ctx.value, p->gc_ctx.length);

	return (xdr_stat);
}

bool_t
xdr_rpc_sspi_init_args(XDR *xdrs, sspi_buffer_desc *p)
{
	bool_t xdr_stat;

	xdr_stat = xdr_bytes(xdrs, (char **)&p->value,
                        (u_int *)&p->length, (u_int)(-1));

	log_debug("xdr_rpc_gss_init_args: %s %s (token %p:%d)",
                (xdrs->x_op == XDR_ENCODE) ? "encode" : "decode",
                (xdr_stat == TRUE) ? "success" : "failure",
                p->value, p->length);

	return (xdr_stat);
}

bool_t
xdr_rpc_sspi_init_res(XDR *xdrs, struct rpc_sspi_init_res *p)
{
	bool_t xdr_stat;

	xdr_stat = (xdr_bytes(xdrs, (char **)&p->gr_ctx.value,
                (u_int *)&p->gr_ctx.length, MAX_NETOBJ_SZ) &&
                xdr_u_int(xdrs, &p->gr_major) &&
                xdr_u_int(xdrs, &p->gr_minor) &&
                xdr_u_int(xdrs, &p->gr_win) &&
                xdr_bytes(xdrs, (char **)&p->gr_token.value,
                (u_int *)&p->gr_token.length, (u_int)(-1)));

	log_debug("xdr_rpc_gss_init_res %s %s "
                "(ctx %p:%d, maj %d, min %d, win %d, token %p:%d)",
                (xdrs->x_op == XDR_ENCODE) ? "encode" : "decode",
                (xdr_stat == TRUE) ? "success" : "failure",
                p->gr_ctx.value, p->gr_ctx.length,
                p->gr_major, p->gr_minor, p->gr_win,
                p->gr_token.value, p->gr_token.length);

	return (xdr_stat);
}

/*
 * Minimum temporary buffer size for marshaling rpc_gss_data_t when
 * xdrrec_getsendsize() is small (e.g. minimum wsize=8192 mounts with large
 * metadata/ACL compounds) or unavailable (non-xdrrec streams).
 */
#define RPC_SSPI_WRAP_MIN_BUFSIZE (32768U)

bool_t
xdr_rpc_sspi_wrap_data(XDR *xdrs, xdrproc_t xdr_func, caddr_t xdr_ptr,
		      PCtxtHandle ctx, PCRITICAL_SECTION cs,
		      sspi_qop_t qop, rpc_sspi_svc_t svc, u_int seq)
{
	XDR tmpxdrs;
	sspi_buffer_desc databuf, wrapbuf;
	SECURITY_STATUS maj_stat;
	u_int max_bufsize;
	size_t used_len = 0;
	char *buf = NULL;
	u_int conf_state = 0;
	bool_t xdr_stat = FALSE;

	log_debug("in xdr_rpc_sspi_wrap_data()");

	(void)memset(&databuf, 0, sizeof(databuf));
	(void)memset(&wrapbuf, 0, sizeof(wrapbuf));

	/*
	 * Marshal rpc_gss_data_t (sequence number + arguments) into a
	 * standalone memory buffer so large payloads never flush plaintext
	 * fragments onto xdrrec or exceed its fixed send buffer.
	 *
	 * FIXME: Using the maximum possible transport send buffer size
	 * (clamped to at least RPC_SSPI_WRAP_MIN_BUFSIZE) over-allocates for
	 * small metadata RPCs. A better buffer size calculation method is
	 * needed (e.g., passing an upper bound/exact payload size from the
	 * caller or reusing a per-context scratch buffer).
	 */
	max_bufsize = xdrrec_getsendsize(xdrs);
	if (max_bufsize < RPC_SSPI_WRAP_MIN_BUFSIZE)
		max_bufsize = RPC_SSPI_WRAP_MIN_BUFSIZE;
	if (max_bufsize > (u_int)INT_MAX)
		return (FALSE);

	buf = malloc((size_t)max_bufsize);
	if (buf == NULL)
		return (FALSE);

	xdrmem_create(&tmpxdrs, buf, max_bufsize, XDR_ENCODE);
	if (!xdr_u_int(&tmpxdrs, &seq) || !(*xdr_func)(&tmpxdrs, xdr_ptr)) {
		used_len = (size_t)XDR_GETPOS(&tmpxdrs);
		XDR_DESTROY(&tmpxdrs);
		goto out_free;
	}
	used_len = (size_t)XDR_GETPOS(&tmpxdrs);
	databuf.value = buf;
	databuf.length = (int)used_len;
	XDR_DESTROY(&tmpxdrs);

	if (svc == RPCSEC_SSPI_SVC_INTEGRITY) {
		/* Checksum rpc_gss_data_t. */
		maj_stat = sspi_get_mic(ctx, cs, qop, seq, &databuf, &wrapbuf);
		if (maj_stat != SEC_E_OK) {
			log_debug("xdr_rpc_sspi_wrap_data: sspi_get_mic failed with 0x%lx",
			    (unsigned long)maj_stat);
			goto out_free;
		}
		/* Marshal databody_integ and checksum. */
		xdr_stat = (xdr_bytes(xdrs, (char **)&databuf.value,
		                (u_int *)&databuf.length, (u_int)-1) &&
		            xdr_bytes(xdrs, (char **)&wrapbuf.value,
		                (u_int *)&wrapbuf.length, (u_int)-1));
		sspi_release_buffer(&wrapbuf);
	}
	else if (svc == RPCSEC_SSPI_SVC_PRIVACY) {
		/* Encrypt rpc_gss_data_t. */
		maj_stat = sspi_wrap(ctx, cs, seq, &databuf, &wrapbuf, &conf_state);
		if (maj_stat != SEC_E_OK || !conf_state) {
			log_debug("xdr_rpc_sspi_wrap_data: sspi_wrap failed with 0x%lx "
			    "(conf_state=%u)", (unsigned long)maj_stat, conf_state);
			sspi_release_buffer(&wrapbuf);
			goto out_free;
		}
		/* Marshal databody_priv. */
		xdr_stat = xdr_bytes(xdrs, (char **)&wrapbuf.value,
		                (u_int *)&wrapbuf.length, (u_int)-1);
		sspi_release_buffer(&wrapbuf);
	}

out_free:
	if (buf != NULL) {
#ifdef WINTIRPC_USE_SECUREZEROMEMORY
		if (used_len > 0)
			(void)SecureZeroMemory(buf, used_len);
#endif /* WINTIRPC_USE_SECUREZEROMEMORY */
		free(buf);
	}
	return (xdr_stat);
}

bool_t
xdr_rpc_sspi_unwrap_data(XDR *xdrs, xdrproc_t xdr_func, caddr_t xdr_ptr,
			PCtxtHandle ctx, PCRITICAL_SECTION cs,
			sspi_qop_t qop, rpc_sspi_svc_t svc, u_int seq)
{
	XDR tmpxdrs;
	sspi_buffer_desc databuf, wrapbuf;
	SECURITY_STATUS maj_stat;
	u_int seq_num = 0;
	unsigned long qop_state = 0;
	u_int conf_state = 0;
	bool_t xdr_stat;

    log_debug("in xdr_rpc_sspi_unwrap_data()");

	(void)memset(&databuf, 0, sizeof(databuf));
	(void)memset(&wrapbuf, 0, sizeof(wrapbuf));

	if (svc == RPCSEC_SSPI_SVC_INTEGRITY) {
		/* Decode databody_integ. */
		if (!xdr_bytes(xdrs, (char **)&databuf.value, (u_int *)&databuf.length,
                        (u_int)-1)) {
			log_debug("xdr_rpc_sspi_unwrap_data: xdr decode databody_integ failed");
			return (FALSE);
		}
		/* Decode checksum. */
		if (!xdr_bytes(xdrs, (char **)&wrapbuf.value, (u_int *)&wrapbuf.length,
                        MAX_NETOBJ_SZ)) {
#if 0
			gss_release_buffer(&min_stat, &databuf);
#else
            sspi_release_buffer(&databuf);
#endif
			log_debug("xdr_rpc_sspi_unwrap_data: xdr decode checksum failed");
			return (FALSE);
		}
		/* Verify checksum and QOP. */
#if 0
		maj_stat = gss_verify_mic(&min_stat, ctx, &databuf,
					  &wrapbuf, &qop_state);
#else
        maj_stat = sspi_verify_mic(ctx, cs, seq, &databuf, &wrapbuf, &qop_state);
#endif
#if 0
		gss_release_buffer(&min_stat, &wrapbuf);
#else
        sspi_release_buffer(&wrapbuf);
#endif

		if (maj_stat != SEC_E_OK) {
#if 0
			gss_release_buffer(&min_stat, &databuf);
#else
            sspi_release_buffer(&databuf);
#endif
			log_debug("xdr_rpc_sspi_unwrap_data: sspi_verify_mic "
                        "failed with %x", maj_stat);
			return (FALSE);
		}
	}
	else if (svc == RPCSEC_SSPI_SVC_PRIVACY) {
		/* Decode databody_priv. */
		if (!xdr_bytes(xdrs, (char **)&wrapbuf.value, (u_int *)&wrapbuf.length,
                        (u_int)-1)) {
			log_debug("xdr_rpc_sspi_unwrap_data: xdr decode databody_priv failed");
			return (FALSE);
		}
		/* Decrypt databody. */
#if 0
		maj_stat = gss_unwrap(&min_stat, ctx, &wrapbuf, &databuf,
				      &conf_state, &qop_state);
#else
        maj_stat = sspi_unwrap(ctx, cs, seq, &wrapbuf, &databuf, &conf_state, &qop_state);
#endif
#if 0
		gss_release_buffer(&min_stat, &wrapbuf);
#else
        sspi_release_buffer(&wrapbuf);
#endif
		/* Verify encryption and QOP. */
		if (maj_stat != SEC_E_OK || !conf_state || qop_state != qop) {
#ifdef WINTIRPC_USE_SECUREZEROMEMORY
			if (databuf.value != NULL && databuf.length > 0)
				(void)SecureZeroMemory(databuf.value, (size_t)databuf.length);
#endif /* WINTIRPC_USE_SECUREZEROMEMORY */
			sspi_release_buffer(&databuf);
			log_debug("xdr_rpc_sspi_unwrap_data: sspi_unwrap failed "
			    "with 0x%lx (conf_state=%u, qop_state=%lu, qop=%u)",
			    (unsigned long)maj_stat, conf_state, qop_state, (u_int)qop);
			return (FALSE);
		}
	}
	else {
		log_debug("xdr_rpc_sspi_unwrap_data: unsupported svc %d", (int)svc);
		return (FALSE);
	}
	/* Decode rpc_gss_data_t (sequence number + arguments). */
	xdrmem_create(&tmpxdrs, databuf.value, databuf.length, XDR_DECODE);
	xdr_stat = xdr_u_int(&tmpxdrs, &seq_num);
	if (xdr_stat == TRUE && xdr_func != NULL)
		xdr_stat = (*xdr_func)(&tmpxdrs, xdr_ptr);
	XDR_DESTROY(&tmpxdrs);
#ifdef WINTIRPC_USE_SECUREZEROMEMORY
	if (databuf.value != NULL && databuf.length > 0)
		(void)SecureZeroMemory(databuf.value, (size_t)databuf.length);
#endif /* WINTIRPC_USE_SECUREZEROMEMORY */
#if 0
	gss_release_buffer(&min_stat, &databuf);
#else
    sspi_release_buffer(&databuf);
#endif
	/* Verify sequence number. */
	if (xdr_stat == TRUE && seq_num != seq) {
		log_debug("wrong sequence number in databody received %d expected %d",
            seq_num, seq);
		return (FALSE);
	}

	return (xdr_stat);
}

bool_t
xdr_rpc_sspi_data(XDR *xdrs, xdrproc_t xdr_func, caddr_t xdr_ptr,
		 PCtxtHandle ctx, PCRITICAL_SECTION cs, sspi_qop_t qop,
		 rpc_sspi_svc_t svc, u_int seq)
{
	switch (xdrs->x_op) {

	case XDR_ENCODE:
		return (xdr_rpc_sspi_wrap_data(xdrs, xdr_func, xdr_ptr,
                    ctx, cs, qop, svc, seq));
	case XDR_DECODE:
		return (xdr_rpc_sspi_unwrap_data(xdrs, xdr_func, xdr_ptr,
                    ctx, cs, qop, svc, seq));
	case XDR_FREE:
		return (TRUE);
	}
	return (FALSE);
}
