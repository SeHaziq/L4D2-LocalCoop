"""Send console commands to L4D2 via the engine's own -netconport TCP console and print the reply.

Usage: python netcon.py <port> <password> "<command>" [wait_seconds]
"""
import os, socket, sys, time
HOST = os.environ.get('NETCON_HOST', '127.0.0.1')


def send(port, password, cmd, wait=2.0):
    s = socket.create_connection((HOST, port), timeout=5)
    s.settimeout(0.3)
    out = b''

    def drain(t):
        nonlocal out
        end = time.time() + t
        while time.time() < end:
            try:
                d = s.recv(65536)
                if not d:
                    break
                out += d
            except socket.timeout:
                pass

    drain(0.5)
    if password:
        s.sendall(f'PASS {password}\n'.encode())
        drain(0.5)
    s.sendall((cmd + '\n').encode())
    drain(wait)
    s.close()
    return out.decode('utf-8', 'replace')


if __name__ == '__main__':
    print(send(int(sys.argv[1]), sys.argv[2], sys.argv[3], float(sys.argv[4]) if len(sys.argv) > 4 else 2.0))
