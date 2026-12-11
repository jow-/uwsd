/*
 * Copyright (C) 2022 Jo-Philipp Wich <jo@mein.io>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <stdio.h>

#include <libubox/uloop.h>

#include "state.h"
#include "http.h"
#include "ws.h"
#include "client.h"
#include "io.h"
#include "log.h"
#include "config.h"

static const uwsd_state_entry_t states[] = {
	[STATE_CONN_ACCEPT_SEND] = {
		.channels   = CHANNEL_DOWNSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_http_state_accept,
		.timeout    = TIMEOUT_DOWNSTREAM_REQUEST,
		.timeout_cb = uwsd_http_state_request_timeout
	},

	[STATE_CONN_ACCEPT_RECV] = {
		.channels   = CHANNEL_DOWNSTREAM,
		.events     = EVENT_READABLE,
		.io_cb      = uwsd_http_state_accept,
		.timeout    = TIMEOUT_DOWNSTREAM_REQUEST,
		.timeout_cb = uwsd_http_state_request_timeout
	},

	[STATE_CONN_IDLE] = {
		.channels   = CHANNEL_DOWNSTREAM,
		.events     = EVENT_READABLE,
		.io_cb      = uwsd_http_state_request_recv,
		.timeout    = TIMEOUT_DOWNSTREAM_IDLE,
		.timeout_cb = uwsd_http_state_idle_timeout
	},

	[STATE_CONN_REQUEST] = {
		.channels   = CHANNEL_DOWNSTREAM,
		.events     = EVENT_READABLE,
		.io_cb      = uwsd_http_state_request_recv,
		.timeout    = TIMEOUT_DOWNSTREAM_REQUEST,
		.timeout_cb = uwsd_http_state_request_timeout
	},

	[STATE_CONN_RESPONSE] = {
		.channels   = CHANNEL_DOWNSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_http_state_response_send,
		.timeout    = TIMEOUT_DOWNSTREAM_TRANSFER,
		.timeout_cb = uwsd_http_state_response_timeout
	},

	[STATE_CONN_UPSTREAM_HS_SEND] = {
		.channels   = CHANNEL_UPSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_http_state_upstream_handshake,
		.timeout    = TIMEOUT_UPSTREAM_CONNECT,
		.timeout_cb = uwsd_http_state_upstream_timeout
	},

	[STATE_CONN_UPSTREAM_HS_RECV] = {
		.channels   = CHANNEL_UPSTREAM,
		.events     = EVENT_READABLE,
		.io_cb      = uwsd_http_state_upstream_handshake,
		.timeout    = TIMEOUT_UPSTREAM_CONNECT,
		.timeout_cb = uwsd_http_state_upstream_timeout
	},

	[STATE_CONN_UPSTREAM_CONNECT] = {
		.channels   = CHANNEL_UPSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_http_state_upstream_connected,
		.timeout    = TIMEOUT_UPSTREAM_CONNECT,
		.timeout_cb = uwsd_http_state_upstream_timeout
	},

	[STATE_CONN_UPSTREAM_SEND] = {
		.channels   = CHANNEL_UPSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_http_state_upstream_send,
		.timeout    = TIMEOUT_UPSTREAM_TRANSFER,
		.timeout_cb = uwsd_http_state_upstream_timeout
	},
	[STATE_CONN_UPSTREAM_RECV] = {
		.channels   = CHANNEL_UPSTREAM,
		.events     = EVENT_READABLE,
		.io_cb      = uwsd_http_state_upstream_recv,
		.timeout    = TIMEOUT_UPSTREAM_TRANSFER,
		.timeout_cb = uwsd_http_state_upstream_timeout
	},

	[STATE_CONN_DOWNSTREAM_SEND] = {
		.channels   = CHANNEL_DOWNSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_http_state_downstream_send,
		.timeout    = TIMEOUT_DOWNSTREAM_TRANSFER,
		.timeout_cb = uwsd_http_state_downstream_timeout
	},
	[STATE_CONN_DOWNSTREAM_RECV] = {
		.channels   = CHANNEL_DOWNSTREAM,
		.events     = EVENT_READABLE,
		.io_cb      = uwsd_http_state_downstream_recv,
		.timeout    = TIMEOUT_DOWNSTREAM_TRANSFER,
		.timeout_cb = uwsd_http_state_downstream_timeout
	},

	[STATE_CONN_WS_IDLE] = {
		.channels   = CHANNEL_UPSTREAM|CHANNEL_DOWNSTREAM,
		.events     = EVENT_READABLE,
		.io_cb      = uwsd_ws_state_xstream_recv,
		.timeout    = TIMEOUT_XSTREAM_IDLE,
		.timeout_cb = uwsd_ws_state_xstream_timeout
	},

	[STATE_CONN_WS_UPSTREAM_CONNECT] = {
		.channels   = CHANNEL_UPSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_ws_state_upstream_connected,
		.timeout    = TIMEOUT_UPSTREAM_CONNECT,
		.timeout_cb = uwsd_ws_state_xstream_timeout
	},
	[STATE_CONN_WS_UPSTREAM_SEND] = {
		.channels   = CHANNEL_UPSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_ws_state_xstream_send,
		.timeout    = TIMEOUT_UPSTREAM_TRANSFER,
		.timeout_cb = uwsd_ws_state_xstream_timeout
	},
	/* A script worker may be unable to read more before its replies are taken,
	 * so wait for it to become readable as well as writable. */
	[STATE_CONN_WS_SCRIPT_SEND] = {
		.channels   = CHANNEL_UPSTREAM,
		.events     = EVENT_READABLE|EVENT_WRITABLE,
		.io_cb      = uwsd_ws_state_script_send,
		.timeout    = TIMEOUT_UPSTREAM_TRANSFER,
		.timeout_cb = uwsd_ws_state_xstream_timeout
	},
	[STATE_CONN_WS_DOWNSTREAM_SEND] = {
		.channels   = CHANNEL_DOWNSTREAM,
		.events     = EVENT_WRITABLE,
		.io_cb      = uwsd_ws_state_xstream_send,
		.timeout    = TIMEOUT_DOWNSTREAM_TRANSFER,
		.timeout_cb = uwsd_ws_state_xstream_timeout
	},
};

#ifndef NDEBUG
static const char *
state_name(uwsd_connection_state_t state)
{
# define STATE(name)	#name
	const char *statenames[] = {
		CONN_STATE_LIST
	};

	return statenames[state];
# undef STATE
}
#endif

static void
upstream_ufd_cb(struct uloop_fd *ufd, unsigned int events)
{
	uwsd_client_context_t *cl = container_of(ufd, uwsd_client_context_t, upstream.ufd);

	states[cl->state].io_cb(cl, cl->state, true);
}

static void
upstream_utm_cb(struct uloop_timeout *utm)
{
	uwsd_client_context_t *cl = container_of(utm, uwsd_client_context_t, upstream.utm);

	states[cl->state].timeout_cb(cl, cl->state, true);
}

static int
timeout_value(uwsd_client_context_t *cl, uwsd_timeout_kind_t tt);

/* Watch a channel for the events of the given state and arm its timeout. */
static void
channel_poll(uwsd_client_context_t *cl, uwsd_connection_t *conn,
             const uwsd_state_entry_t *se, uloop_timeout_handler timeout_cb)
{
	unsigned int events =
		((se->events & EVENT_WRITABLE) ? ULOOP_WRITE : 0) |
		((se->events & EVENT_READABLE) ? ULOOP_READ : 0);

	int timeout = timeout_value(cl, se->timeout);

	uloop_fd_add(&conn->ufd, events);

	conn->utm.cb = timeout_cb;

	if (timeout > -1)
		uloop_timeout_set(&conn->utm, timeout);
	else
		uloop_timeout_cancel(&conn->utm);
}

static void
upstream_pending_cb(struct uloop_timeout *utm)
{
	uwsd_client_context_t *cl = container_of(utm, uwsd_client_context_t, upstream.utm);

	/* The callback may remain in the current state, so resume polling first.
	 * It may also free the context, so nothing must follow it. */
	channel_poll(cl, &cl->upstream, &states[cl->state], upstream_utm_cb);
	states[cl->state].io_cb(cl, cl->state, true);
}

static void
downstream_ufd_cb(struct uloop_fd *ufd, unsigned int events)
{
	uwsd_client_context_t *cl = container_of(ufd, uwsd_client_context_t, downstream.ufd);

	states[cl->state].io_cb(cl, cl->state, false);
}

static void
downstream_utm_cb(struct uloop_timeout *utm)
{
	uwsd_client_context_t *cl = container_of(utm, uwsd_client_context_t, downstream.utm);

	states[cl->state].timeout_cb(cl, cl->state, false);
}

static void
downstream_pending_cb(struct uloop_timeout *utm)
{
	uwsd_client_context_t *cl = container_of(utm, uwsd_client_context_t, downstream.utm);

	channel_poll(cl, &cl->downstream, &states[cl->state], downstream_utm_cb);
	states[cl->state].io_cb(cl, cl->state, false);
}

static int
timeout_value(uwsd_client_context_t *cl, uwsd_timeout_kind_t tt)
{
	bool proxy = (cl->action && cl->action->type >= UWSD_ACTION_TCP_PROXY);

	switch (tt) {
	case TIMEOUT_DOWNSTREAM_REQUEST:  return cl->listener->request_timeout;
	case TIMEOUT_DOWNSTREAM_TRANSFER: return cl->listener->transfer_timeout;
	case TIMEOUT_DOWNSTREAM_IDLE:     return cl->listener->idle_timeout;

	case TIMEOUT_UPSTREAM_CONNECT:    return proxy ? cl->action->data.proxy.connect_timeout  : -1;

	case TIMEOUT_UPSTREAM_TRANSFER:
		if (proxy && cl->action->data.proxy.transfer_timeout < cl->listener->transfer_timeout)
			return cl->action->data.proxy.transfer_timeout;

		return cl->listener->transfer_timeout;

	case TIMEOUT_XSTREAM_IDLE:
		if (proxy && cl->action->data.proxy.idle_timeout < cl->listener->idle_timeout)
			return cl->action->data.proxy.idle_timeout;

		return cl->listener->idle_timeout;

	default:
		break;
	}

	return -1;
}


__hidden void
uwsd_state_init(uwsd_client_context_t *cl, uwsd_connection_state_t state)
{
	cl->upstream.ufd.cb = upstream_ufd_cb;
	cl->upstream.utm.cb = upstream_utm_cb;
	cl->downstream.ufd.cb = downstream_ufd_cb;
	cl->downstream.utm.cb = downstream_utm_cb;

	uwsd_state_transition(cl, state);
}

__hidden void
uwsd_state_transition(uwsd_client_context_t *cl, uwsd_connection_state_t state)
{
	const uwsd_state_entry_t *se = &states[state];
#ifndef NDEBUG
	int timeout = timeout_value(cl, se->timeout);
#endif

	uwsd_log_debug(cl, "IO state %s -> %s [Td: %lldms -> %dms] [Tu: %lldms -> %dms]",
		state_name(cl->state), state_name(state),
		uloop_timeout_remaining64(&cl->downstream.utm), (se->channels & CHANNEL_DOWNSTREAM) ? timeout : -1,
		uloop_timeout_remaining64(&cl->upstream.utm), (se->channels & CHANNEL_UPSTREAM) ? timeout : -1
	);

	cl->state = state;

	/* Input which is already buffered raises no further poll event, so read
	 * states invoke their callback right away. Write states must not do that:
	 * the shortcut leaves the descriptor unpolled and the timeout unarmed, and
	 * unread input says nothing about whether the peer takes data again.
	 * Both data already queued in the socket and data already sitting in the
	 * connection buffer (e.g. a pipelined request restored after the previous
	 * response) count as pending input. */

	if (se->channels & CHANNEL_UPSTREAM) {
		if (!(se->events & EVENT_WRITABLE) &&
		    (client_pending(&cl->upstream) || uwsd_io_pending(&cl->upstream))) {
			cl->upstream.utm.cb = upstream_pending_cb;
			uloop_timeout_set(&cl->upstream.utm, 0);
			uloop_fd_delete(&cl->upstream.ufd);
		}
		else {
			channel_poll(cl, &cl->upstream, se, upstream_utm_cb);
		}
	}
	else {
		uloop_fd_delete(&cl->upstream.ufd);
		uloop_timeout_cancel(&cl->upstream.utm);
	}

	if (se->channels & CHANNEL_DOWNSTREAM) {
		if (!(se->events & EVENT_WRITABLE) &&
		    (client_pending(&cl->downstream) || uwsd_io_pending(&cl->downstream))) {
			cl->downstream.utm.cb = downstream_pending_cb;
			uloop_timeout_set(&cl->downstream.utm, 0);
			uloop_fd_delete(&cl->downstream.ufd);
		}
		else {
			channel_poll(cl, &cl->downstream, se, downstream_utm_cb);
		}
	}
	else {
		uloop_fd_delete(&cl->downstream.ufd);
		uloop_timeout_cancel(&cl->downstream.utm);
	}
}
