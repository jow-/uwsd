// Fuzz helper: sends the contents of the file referenced by the
// UWSD_FUZZ_PAYLOAD environment variable verbatim as the CGI response.
// Used by tests/fuzz/fuzz_uwsd.py to feed arbitrary bytes into the
// CGI response parser (the "upstream" path of issue #16).
'use strict';

import { readfile } from 'fs';

export function onRequest(request, method, uri) {
	let path = getenv('UWSD_FUZZ_PAYLOAD');
	let data = path != null ? readfile(path) : null;

	if (data == null)
		return request.reply({ 'Status': '500 Internal Server Error' }, 'no payload');

	request.send(data);
}