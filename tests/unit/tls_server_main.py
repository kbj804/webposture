"""TLS server for tests: ``python tls_server_main.py CERT KEY``.

Prints the port it listens on, then serves until it is killed. The key exchange groups
come from the OpenSSL configuration file named by ``OPENSSL_CONF`` (see ``tls_servers``).
"""

from __future__ import annotations

import socket
import ssl
import sys


def main() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[1], sys.argv[2])
    listener = socket.create_server(("127.0.0.1", 0))
    print(listener.getsockname()[1], flush=True)
    while True:
        connection, _ = listener.accept()
        try:
            with context.wrap_socket(connection, server_side=True) as tls:
                tls.recv(1)
        except (ssl.SSLError, OSError):
            pass


if __name__ == "__main__":
    main()
