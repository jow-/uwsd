// Answers "ping" with "pong" and any other message with a 64 KiB message.
let large = 'x';

for (let i = 0; i < 16; i++)
	large += large;

export function onConnect(connection) {
	return connection.accept();
};

export function onData(connection, data, final) {
	if (final)
		connection.send(data == 'ping' ? 'pong' : large);
};
