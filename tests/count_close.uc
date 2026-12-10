// Blocks on the first data of a connection, so that further messages and the
// hangup pile up, and reports the number of closed connections on request.
let closed = 0;

export function onConnect(connection) {
	return connection.accept();
};

export function onData(connection, data, final) {
	if (!final)
		return;

	if (data == 'closed')
		return connection.send(sprintf('%d', closed));

	if (!connection.data()) {
		connection.data(true);
		system('sleep 0.5');
	}
};

export function onClose(connection) {
	if (connection.data())
		closed++;
};
