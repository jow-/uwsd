// Stress helper: echoes the request body back as the response body so
// that request and response paths can be verified end to end under load.
'use strict';

export function onRequest(request, method, uri) {
	request.data({ body: '' });
}

export function onBody(request, data) {
	if (data != '') {
		request.data().body += data;
		return;
	}

	let body = request.data().body;

	request.send(
		'HTTP/1.1 200 OK\r\n' +
		'Content-Type: application/octet-stream\r\n' +
		'Content-Length: ' + length(body) + '\r\n\r\n' +
		body
	);
}