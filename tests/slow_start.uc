// Blocks on the first data of a connection, so that further messages back up,
// then answers every complete message with "ok".
export function onConnect(connection) {
	return connection.accept();
};

export function onData(connection, data, final) {
	if (!connection.data()) {
		connection.data(true);
		system('sleep 0.3');
	}

	if (final)
		connection.send('ok');
};
