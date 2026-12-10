// Issue #16 regression: CGI emits duplicate headers (hop-by-hop and custom)
// plus a chunked body. Exercises the duplicate-append branch in
// http_header_parse() and chunked pass-through termination.
'use strict';

export function onRequest(request, method, uri)
{
};

export function onBody(request, data)
{
	if (data != '')
		return;

	let resp = 'Status: 200 OK\r\n'
		+ 'Connection: Keep-Alive\r\n'
		+ 'Keep-Alive: timeout=20\r\n'
		+ 'Connection: Keep-Alive\r\n'
		+ 'Keep-Alive: timeout=20\r\n'
		+ 'X-Test: alpha\r\n'
		+ 'X-Test: beta\r\n'
		+ 'X-Test: gamma\r\n'
		+ 'Content-Type: application/octet-stream\r\n'
		+ 'Transfer-Encoding: chunked\r\n'
		+ '\r\n'
		+ '18\r\nhello from docker daemon\r\n'
		+ '4\r\nmore\r\n'
		+ '0\r\n\r\n';

	request.send(resp);
};