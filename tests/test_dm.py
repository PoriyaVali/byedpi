#!/usr/bin/env python3
"""Loopback tests for the Doctor Mobile fork. Linux, Python 3.9+, no packages.

    make && python3 tests/test_dm.py            # all
    CIADPI=/path/to/other/build python3 tests/test_dm.py Learning

Every test here failed with the build it was written against (17.3-dm4), except
the ones marked "guard", which keep a fix from going too far, and the one on
timers, which fails with the Windows build only (it runs under wine).
"""
import contextlib
import os
import random
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get('CIADPI', os.path.join(HERE, '..', 'ciadpi'))

# The preset of the apps, which --dm stands for.
APP = ('-A torst,ssl_err -K t --split 1+s --disorder 3+s -u 3600 '
       '-A torst,ssl_err -K t --tlsrec 1+s -u 3600 '
       '-A torst,ssl_err -K t --oob 1+s --disorder 1+s -u 3600 '
       '-A torst,ssl_err -K t --fake 1+s --ttl 6 --tlsrec 1+s -u 3600 '
       '-T 3:0:0:1').split()
NAME = 'blocked.example'


# --------------------------------------------------------------- TLS messages

def u16(n):
    return struct.pack('>H', n)


def u24(n):
    return struct.pack('>I', n)[1:]


def extension(kind, data):
    return u16(kind) + u16(len(data)) + data


def client_hello(name=NAME, rnd=None):
    rnd = rnd or os.urandom(32)
    sni = name.encode()
    share = u16(0x1d) + u16(32) + os.urandom(32)
    exts = (extension(0x000a, u16(2) + u16(0x1d))
            + extension(0x0000, u16(len(sni) + 3) + b'\0' + u16(len(sni)) + sni)
            + extension(0x002b, b'\x04\x03\x04\x03\x03')
            + extension(0x0033, u16(len(share)) + share))
    body = (b'\x03\x03' + rnd + b'\x20' + os.urandom(32)
            + u16(2) + b'\x13\x01' + b'\x01\x00' + u16(len(exts)) + exts)
    hs = b'\x01' + u24(len(body)) + body
    return b'\x16\x03\x01' + u16(len(hs)) + hs


def server_hello(sid, versions_first=True):
    a = extension(0x002b, b'\x03\x04')
    b = extension(0x0033, u16(0x1d) + u16(32) + os.urandom(32))
    exts = a + b if versions_first else b + a
    body = b'\x03\x03' + os.urandom(32) + bytes([len(sid)]) + sid + b'\x13\x01\x00' + u16(len(exts)) + exts
    hs = b'\x02' + u24(len(body)) + body
    return (b'\x16\x03\x03' + u16(len(hs)) + hs + b'\x14\x03\x03\x00\x01\x01'
            + b'\x17\x03\x03' + u16(200) + os.urandom(200))


def app_data(n=80):
    return b'\x17\x03\x03' + u16(n) + os.urandom(n)


def mirage(hello, offset=5, count=2):
    """The hello as `count` records, the first of `offset` bytes."""
    hs, cuts = hello[5:], [0, offset]
    for i in range(1, count - 1):
        cuts.append(offset + i * 7)
    cuts.append(len(hs))
    return [hello[:3] + u16(b - a) + hs[a:b] for a, b in zip(cuts, cuts[1:])]


def handshake(data):
    """The whole handshake message in `data`, its records joined, or None."""
    hs = b''
    while len(data) >= 5 and data[0] == 0x16:
        n = struct.unpack('>H', data[3:5])[0]
        if len(data) < 5 + n:
            break
        hs, data = hs + data[5:5 + n], data[5 + n:]
    if len(hs) < 4 or len(hs) < 4 + int.from_bytes(hs[1:4], 'big'):
        return None
    return hs[:4 + int.from_bytes(hs[1:4], 'big')]


def session_id(hs):
    return hs[39:39 + hs[38]]


# ----------------------------------------------------------- the two ends

class Helper:
    """One byedpi process."""

    def __init__(self, *args, env=None, limit=None):
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            self.port = s.getsockname()[1]
        self.lines = []

        def setup():
            if limit:
                import resource
                resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
        self.proc = subprocess.Popen(
            [BIN, '-i', '127.0.0.1', '-p', str(self.port), '-x', '1', *args],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={**os.environ, **(env or {})}, preexec_fn=setup)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        end = time.time() + 5
        while True:
            try:
                socket.create_connection(('127.0.0.1', self.port), 1).close()
                break
            except OSError:
                if time.time() > end or self.proc.poll() is not None:
                    raise RuntimeError('byedpi did not start: ' + '\n'.join(self.lines))
                time.sleep(.01)

    def _read(self):
        for line in self.proc.stdout:
            self.lines.append(line.decode(errors='replace').rstrip())

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.alive():
            self.signal(signal.SIGCONT)
            self.proc.terminate()
            try:
                self.proc.wait(2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.reader.join(1)
        self.proc.stdout.close()

    def signal(self, sig):
        os.kill(self.proc.pid, sig)

    @contextlib.contextmanager
    def frozen(self):
        """Lets several events pile up, to be seen in one turn of the loop."""
        self.signal(signal.SIGSTOP)
        yield
        self.signal(signal.SIGCONT)

    def alive(self):
        return self.proc.poll() is None

    def cpu(self):
        with open(f'/proc/{self.proc.pid}/stat') as f:
            stat = f.read().rsplit(')', 1)[1].split()
        return (int(stat[11]) + int(stat[12])) / os.sysconf('SC_CLK_TCK')

    def files(self):
        return len(os.listdir(f'/proc/{self.proc.pid}/fd'))

    def groups(self):
        """The group of the first request of every connection to a server."""
        time.sleep(.05)
        found, seen = [], set()
        for line in self.lines:
            if line.startswith('new conn: fd='):
                seen.discard(line.split('fd=')[1].split(',')[0])
            elif line.startswith('desync TCP: group='):
                fd = line.split('fd=')[1]
                if fd not in seen:
                    found.append(int(line.split('group=')[1].split(',')[0]))
                seen.add(fd)
        return found

    def connect(self, server, address=None, timeout=5):
        """A SOCKS5 connection to `server` through the helper."""
        s = socket.create_connection(('127.0.0.1', self.port), timeout)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(b'\x05\x01\x00')
            if read(s, 2) != b'\x05\x00':
                raise OSError('no SOCKS5')
            s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(address or server.host) + u16(server.port))
            code = read(s, 10)[1]
            if code:
                raise ConnectionRefusedError(f'SOCKS5 error {code}')
        except BaseException:
            s.close()
            raise
        return s


class Server:
    """Runs handler(connection, number) for every connection."""

    def __init__(self, handler, port=0, host='127.0.0.1'):
        self.host, self.count, self.handler = '127.0.0.1', 0, handler
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(1024)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c = self.sock.accept()[0]
            except OSError:
                return
            self.count += 1
            threading.Thread(target=self._one, args=(c, self.count), daemon=True).start()

    def _one(self, c, n):
        with contextlib.suppress(OSError, EOFError), c:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.handler(c, n)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()


def read(s, n):
    data = b''
    while len(data) < n:
        part = s.recv(n - len(data))
        if not part:
            raise EOFError(f'closed after {len(data)} of {n} bytes')
        data += part
    return data


def reset(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    c.close()


def read_hello(c):
    """(everything that came, the handshake message in it)"""
    data = b''
    while handshake(data) is None:
        part = c.recv(65536)
        if not part:
            raise EOFError
        data += part
    return data, handshake(data)


def answer(c, rounds=0):
    """A TLS server: answers a hello, then `rounds` more requests."""
    data, hs = read_hello(c)
    c.sendall(server_hello(session_id(hs)))
    for _ in range(rounds):
        if not c.recv(65536):
            return data
        c.sendall(app_data())
    return data


def outcome(s):
    """How a connection ended for the client."""
    try:
        while s.recv(65536):
            pass
        return 'closed'
    except ConnectionResetError:
        return 'reset'


def wait_for(condition, seconds=3):
    end = time.time() + seconds
    while not condition():
        if time.time() > end:
            return False
        time.sleep(.01)
    return True


# --------------------------------------------------------------------- tests

class Tunnel(unittest.TestCase):

    def test_reset_while_the_client_is_sending(self):
        """It started again and then polled the closed socket: assert, exit."""
        ready, go = threading.Event(), threading.Event()

        def handler(c, n):
            if n == 1:
                c.recv(100)
                ready.set()
                go.wait(5)
                return reset(c)
            answer(c)
            c.recv(100)

        hello = client_hello()
        with Server(handler) as server, Helper(*APP) as helper:
            with helper.connect(server) as s:
                s.sendall(hello[:60])
                self.assertTrue(ready.wait(3))
                with helper.frozen():
                    go.set()
                    time.sleep(.1)
                    s.sendall(hello[60:])
                    time.sleep(.1)
                self.assertEqual(s.recv(65536)[:1], b'\x16')
            self.assertTrue(helper.alive())

    def test_a_long_request_arrives_whole(self):
        """What did not fit the send buffer was dropped without a word."""
        size = 6 << 20
        sent, got = random.Random(1).randbytes(size), []

        def handler(c, n):
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            total = 0
            while total < size:
                part = c.recv(65536)
                if not part:
                    break
                got.append(part)
                total += len(part)
                if len(got) % 8 == 0:
                    time.sleep(.002)
            c.sendall(b'done')

        for args in APP, []:
            with self.subTest(args=len(args)), Server(handler) as server, Helper(*args) as helper:
                got.clear()
                with helper.connect(server, timeout=4) as s:
                    s.sendall(sent)
                    try:
                        reply = s.recv(10)
                    except TimeoutError:
                        reply = None
                    self.assertEqual((sum(map(len, got)), reply), (size, b'done'))
                self.assertTrue(b''.join(got) == sent)

    def test_a_paused_client_costs_nothing(self):
        """A reset server and a client that does not read kept a core busy."""
        gone = threading.Event()

        def handler(c, n):
            c.recv(100)
            c.settimeout(.3)
            with contextlib.suppress(TimeoutError):
                while True:
                    c.sendall(bytes(1 << 18))
            reset(c)
            gone.set()

        with Server(handler) as server, Helper(*APP) as helper:
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 16)
            s.settimeout(5)
            with s:
                s.connect(('127.0.0.1', helper.port))
                s.sendall(b'\x05\x01\x00')
                read(s, 2)
                s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(server.host) + u16(server.port))
                read(s, 10)
                s.sendall(b'GET / HTTP/1.0\r\n\r\n    ')
                end = time.time() + .5
                while time.time() < end:
                    s.recv(1 << 16)
                self.assertTrue(gone.wait(5))
                time.sleep(.2)
                before = helper.cpu()
                time.sleep(1)
                self.assertLess(helper.cpu() - before, .3)
                # guard: what the server had sent is still delivered
                self.assertGreater(len(s.recv(1 << 16)), 0)
                self.assertEqual(outcome(s), 'reset')

    def test_a_burst_of_connections(self):
        """The queue held 10: the others waited a second for the next SYN."""
        with Server(lambda c, n: c.recv(10)) as server, Helper(*APP) as helper:
            poll, socks, at = select.epoll(), [], {}
            with poll, helper.frozen():
                start = time.time()
                for _ in range(150):
                    s = socket.socket()
                    s.setblocking(False)
                    s.connect_ex(('127.0.0.1', helper.port))
                    socks.append(s)
                    poll.register(s, select.EPOLLOUT | select.EPOLLONESHOT)
                while len(at) < len(socks) and time.time() < start + 3:
                    for fd, _ in poll.poll(.2):
                        at[fd] = time.time() - start
            for s in socks:
                s.close()
            self.assertEqual(len(at), len(socks))
            self.assertLess(max(at.values()), .8)

    def test_end_of_data_in_both_directions(self):
        """guard: a normal close is a close, not a reset."""
        def handler(c, n):
            c.recv(100)
            c.sendall(bytes(300000))

        with Server(handler) as server, Helper(*APP) as helper:
            before = helper.files()
            for _ in range(5):
                with helper.connect(server) as s:
                    s.sendall(b'request')
                    self.assertEqual(len(read(s, 300000)), 300000)
                    self.assertEqual(outcome(s), 'closed')
            self.assertTrue(wait_for(lambda: helper.files() <= before))

    def test_a_timer_under_traffic(self):
        """On Windows the clock stood still: only silence ended a timer."""
        def handler(c, n):
            if c.recv(1) == b'd':
                while True:
                    c.sendall(bytes(4096))
                    time.sleep(.0002)
            c.recv(100)
            c.sendall(b'both parts')

        def download(s):
            with contextlib.suppress(OSError):
                while s.recv(65536):
                    pass

        # -Z sends the part behind the split after -z ms
        with Server(handler) as server, Helper('--split', '1', '-Z', '-z', '50') as helper:
            with helper.connect(server) as busy, helper.connect(server) as s:
                busy.sendall(b'download')
                threading.Thread(target=download, args=(busy,), daemon=True).start()
                time.sleep(.2)
                s.settimeout(3)
                start = time.time()
                s.sendall(b'0123456789')
                self.assertEqual(s.recv(100), b'both parts')
                self.assertLess(time.time() - start, .5)
                busy.shutdown(socket.SHUT_RDWR)


class Learning(unittest.TestCase):
    """What the helper remembers for an address."""

    def talk(self, helper, server, rounds=3, hello=None):
        """A TLS connection that works; how it ended."""
        with helper.connect(server) as s:
            s.sendall(hello or client_hello())
            self.assertEqual(s.recv(65536)[:1], b'\x16')
            for _ in range(rounds):
                s.sendall(app_data())
                self.assertEqual(s.recv(65536)[:1], b'\x17')
            return outcome(s)

    def test_late_resets_do_not_move_the_address(self):
        """Each closed connection moved a good address one group further."""
        def handler(c, n):
            answer(c, 3)
            time.sleep(.02)
            reset(c)

        with Server(handler) as server, Helper(*APP) as helper:
            for _ in range(6):
                self.assertEqual(self.talk(helper, server), 'reset')
            self.assertEqual(helper.groups(), [0] * 6)

    def test_an_early_reset_still_does(self):
        """guard: a reset in answer to the hello is what -A torst is for."""
        def handler(c, n):
            data, hs = read_hello(c)
            if NAME.encode() in data:
                return reset(c)
            c.sendall(server_hello(session_id(hs)))
            c.recv(10)

        with Server(handler) as server, Helper(*APP) as helper:
            for _ in range(2):
                with helper.connect(server) as s:
                    s.sendall(client_hello())
                    self.assertEqual(s.recv(65536)[:1], b'\x16')
            # split+disorder leaves the records alone: tlsrec is what hides it
            self.assertEqual(helper.groups(), [0, 1, 2, 2])

    def test_a_refused_connect_forgets_nothing(self):
        def handler(c, n):
            data, hs = read_hello(c)
            if NAME.encode() in data:
                return reset(c)
            c.sendall(server_hello(session_id(hs)))

        with Helper(*APP) as helper:
            with Server(handler) as server:
                self.talk(helper, server, 0)
            with self.assertRaises(ConnectionRefusedError):
                helper.connect(server)
            with Server(handler, port=server.port) as server:
                self.talk(helper, server, 0)
            self.assertEqual(helper.groups(), [0, 1, 2, 2])

    def test_a_node_that_is_not_tls_survives_a_reset(self):
        """The TLS-only groups took over, so nothing was left for it."""
        first = {'late reset': 3, 'reset at once': 0}
        requests = {'shadowsocks': os.urandom(300),
                    'websocket': b'GET /ws HTTP/1.1\r\nHost: node.example\r\nUpgrade: websocket\r\n\r\n'}
        for (when, answers), (what, request) in ((a, b) for a in first.items() for b in requests.items()):
            def handler(c, n):
                for _ in range(answers if n == 1 else 3):
                    if not c.recv(4096):
                        return
                    c.sendall(b'answer')
                if n == 1:
                    c.recv(4096)
                    reset(c)

            with self.subTest(when=when, what=what), Server(handler) as server, Helper(*APP) as helper:
                with helper.connect(server) as s:
                    s.sendall(request)
                    for _ in range(answers):
                        self.assertEqual(s.recv(100), b'answer')
                        s.sendall(b'more')
                    self.assertEqual(outcome(s), 'reset')
                for _ in range(3):
                    with helper.connect(server) as s:
                        s.sendall(request)
                        self.assertEqual(s.recv(100), b'answer')

    def test_a_port_with_two_protocols(self):
        """What was learned from TLS must not drop the rest."""
        def handler(c, n):
            if c.recv(1, socket.MSG_PEEK) != b'\x16':
                return c.sendall(b'plain')
            data, hs = read_hello(c)
            if NAME.encode() in data:
                return reset(c)
            c.sendall(server_hello(session_id(hs)))

        with Server(handler) as server, Helper(*APP) as helper:
            self.talk(helper, server, 0)
            with helper.connect(server) as s:
                s.sendall(b'something else')
                self.assertEqual(s.recv(100), b'plain')

    def test_a_server_that_hangs_up_on_the_hello(self):
        """README: ssl_err is also "no ServerHello came"."""
        def handler(c, n):
            data, hs = read_hello(c)
            if NAME.encode() not in data:
                c.sendall(server_hello(session_id(hs)))

        with Server(handler) as server, Helper(*APP) as helper:
            self.talk(helper, server, 0)
            self.assertEqual(helper.groups(), [0, 1, 2])

    def test_a_client_that_hangs_up(self):
        """guard: the client giving up is not the fault of the group."""
        def handler(c, n):
            read_hello(c)
            c.recv(10)

        with Server(handler) as server, Helper(*APP) as helper:
            for _ in range(3):
                with helper.connect(server) as s:
                    s.sendall(client_hello())
                    time.sleep(.05)
            self.assertEqual(helper.groups(), [0] * 3)


class Mirage(unittest.TestCase):
    """A ClientHello the client has cut into TLS records already."""

    def sent(self, args, writes, gap=0.0):
        """What the server gets, for a hello sent in these writes."""
        got = []

        def handler(c, n):
            c.settimeout(1)
            data = b''
            with contextlib.suppress(TimeoutError):
                while handshake(data) is None:
                    part = c.recv(65536)
                    if not part:
                        break
                    got.append((time.time(), part))
                    data += part
            c.sendall(b'ok')

        with Server(handler) as server, Helper(*args) as helper, helper.connect(server) as s:
            start = time.time()
            for part in writes:
                s.sendall(part)
                time.sleep(gap)
            s.recv(10)
        self.lines = helper.lines
        return [(at - start, part) for at, part in got]

    def test_every_shape_reaches_the_group(self):
        """With 1 or 2 bytes in the first record the group did nothing."""
        for offset in 1, 2, 3, 4, 5, 10:
            for count in 2, 3, 6:
                with self.subTest(offset=offset, records=count):
                    hello = client_hello()
                    data = b''.join(p for _, p in self.sent(['--tlsrec', '1+s'], [b''.join(mirage(hello, offset, count))]))
                    self.assertNotIn(NAME.encode(), data)
                    self.assertEqual(handshake(data), hello[5:])

    def test_records_in_separate_writes(self):
        """The group was applied to the first record alone."""
        for offset, count in (5, 2), (1, 2), (5, 3):
            with self.subTest(offset=offset, records=count):
                hello = client_hello()
                data = b''.join(p for _, p in self.sent(['--tlsrec', '1+s'], mirage(hello, offset, count), .02))
                self.assertNotIn(NAME.encode(), data)
                self.assertEqual(handshake(data), hello[5:])

    def test_a_plain_group_keeps_the_records(self):
        """guard: they pass as they are, only the framing is theirs."""
        hello = client_hello()
        for gap in 0, .02:
            data = b''.join(p for _, p in self.sent([], mirage(hello), gap))
            self.assertEqual(data, b''.join(mirage(hello)))
            # each in its own write, as Mirage sends them
            self.assertTrue([x for x in self.lines if x.startswith('split: pos=0-10 (10)')])
            self.assertTrue([x for x in self.lines if x.startswith(f'send: pos=10-{len(data)}')])

    def test_a_hello_that_never_ends(self):
        """guard: what there is goes out after a moment."""
        first = mirage(client_hello())[0]
        got = self.sent([], [first])
        self.assertEqual(b''.join(p for _, p in got), first)
        self.assertLess(got[0][0], .5)

    def test_a_cut_inside_a_record_is_not_held(self):
        """guard: a client that times its own segments is left alone."""
        hello = client_hello()
        got = self.sent([], [hello[:40], hello[40:]], .3)
        self.assertEqual(got[0][1], hello[:40])
        self.assertLess(got[0][0], .08)

    def test_a_good_answer_is_good(self):
        """The session id was compared with the wrong bytes of the hello."""
        def handler(c, n):
            _, hs = read_hello(c)
            c.sendall(server_hello(session_id(hs), n % 2 == 0))
            c.recv(10)

        with Server(handler, host='0.0.0.0') as server, Helper('-A', 'ssl_err', '--split', '1+s') as helper:
            for i in range(256):
                rnd = bytearray(os.urandom(32))
                rnd[27] = i     # where a hello in one record has the length
                with helper.connect(server, f'127.1.{1 + i // 250}.{1 + i % 250}') as s:
                    s.sendall(b''.join(mirage(client_hello(rnd=bytes(rnd)))))
                    self.assertEqual(s.recv(65536)[:1], b'\x16')
            self.assertEqual(helper.groups(), [0] * 256)

    def test_a_wrong_answer_is_wrong(self):
        """A TLS 1.3 answer with another session id comes from a middlebox."""
        def handler(c, n):
            _, hs = read_hello(c)
            c.sendall(server_hello(session_id(hs) if n > 1 else os.urandom(32)))
            c.recv(10)

        for split in False, True:
            with self.subTest(mirage=split), Server(handler) as server, Helper('-A', 'ssl_err', '--split', '1+s') as helper:
                hello = client_hello()
                with helper.connect(server) as s:
                    s.sendall(b''.join(mirage(hello)) if split else hello)
                    self.assertEqual(s.recv(65536)[44:76], session_id(hello[5:]))
                self.assertEqual(helper.groups(), [0, 1])


class Process(unittest.TestCase):

    def test_the_preset(self):
        """--dm is the chain of the apps, every group with its lifetime."""
        def handler(c, n):
            data, hs = read_hello(c)
            if NAME.encode() in data:
                return reset(c)
            c.sendall(server_hello(session_id(hs)))

        logs = []
        for args in ['--dm'], APP:
            with Server(handler) as server, Helper(*args) as helper:
                with helper.connect(server) as s:
                    s.sendall(client_hello())
                    self.assertEqual(s.recv(65536)[:1], b'\x16')
                helper.proc.terminate()
                self.assertEqual(helper.proc.wait(3), 0)
                helper.reader.join(1)
                logs.append([x for x in helper.lines if x.startswith(('group:', 'split:', 'tlsrec:'))])
        self.assertEqual(logs[0], logs[1])
        self.assertEqual(sum(x.startswith('group:') for x in logs[0]), 5)

    def test_a_socket_that_cannot_be_bound(self):
        """Every failed connection kept a file descriptor."""
        with Server(lambda c, n: c.recv(10)) as server, Helper('-I', '192.0.2.1') as helper:
            before = helper.files()
            for _ in range(20):
                with contextlib.suppress(OSError, EOFError):
                    helper.connect(server).close()
            self.assertTrue(wait_for(lambda: helper.files() <= before), helper.files())

    @unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
    def test_accept_errors(self):
        """Any error of accept() but EMFILE ended the program."""
        with tempfile.TemporaryDirectory() as tmp:
            code, lib = os.path.join(tmp, 'x.c'), os.path.join(tmp, 'x.so')
            with open(code, 'w') as f:
                f.write('''
                    #define _GNU_SOURCE
                    #include <dlfcn.h>
                    #include <errno.h>
                    #include <sys/socket.h>
                    int accept4(int fd, struct sockaddr *a, socklen_t *l, int f) {
                        static int n, e[] = { ECONNABORTED, EPROTO, ENETDOWN, ENFILE, ENOBUFS, ENOMEM, EPERM };
                        int (*next)(int, struct sockaddr *, socklen_t *, int) = dlsym(RTLD_NEXT, "accept4");
                        if (n < 2 * (int)(sizeof(e) / sizeof(*e)) && n++ % 2 == 0) { errno = e[n / 2]; return -1; }
                        return next(fd, a, l, f);
                    }''')
            subprocess.run(['cc', '-shared', '-fPIC', '-o', lib, code, '-ldl'], check=True)
            with Server(lambda c, n: c.sendall(b'hi')) as server, Helper(env={'LD_PRELOAD': lib}) as helper:
                for _ in range(12):
                    with helper.connect(server) as s:
                        self.assertEqual(s.recv(10), b'hi')
                self.assertTrue(helper.alive())

    def test_out_of_descriptors(self):
        """guard: what does not fit is turned away, the rest goes on."""
        with Server(lambda c, n: c.sendall(c.recv(10))) as server, Helper(limit=24) as helper:
            socks = []
            for _ in range(20):
                with contextlib.suppress(OSError, EOFError):
                    socks.append(helper.connect(server, timeout=1))
            self.assertGreater(len(socks), 3)
            self.assertLess(len(socks), 20)
            for s in socks:
                s.sendall(b'x')
                self.assertEqual(s.recv(10), b'x')
                s.close()
            self.assertTrue(helper.alive())
            with helper.connect(server) as s:
                s.sendall(b'x')
                self.assertEqual(s.recv(10), b'x')

    def test_terminate(self):
        """guard: a signal still ends it."""
        with Helper(*APP) as helper:
            helper.proc.terminate()
            self.assertEqual(helper.proc.wait(3), 0)


class Protect(unittest.TestCase):
    """BYEDPI_PROTECT_PATH: the app keeps our sockets out of its own VPN."""

    def setUp(self):
        self.name = f'dm_test_{os.getpid()}_{random.randrange(1 << 30)}'
        self.seen = []

    @contextlib.contextmanager
    def app(self, reply=b'\0', address=None):
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(address or '\0' + self.name)
        sock.listen(8)

        def run():
            while True:
                try:
                    c = sock.accept()[0]
                except OSError:
                    return
                data, fds, _, _ = socket.recv_fds(c, 1, 1)
                with socket.socket(fileno=fds[0]) as s:
                    self.seen.append((data, s.family, s.type))
                if reply is None:
                    time.sleep(3)
                else:
                    c.sendall(reply)
                c.close()
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            yield
        finally:
            sock.shutdown(socket.SHUT_RDWR)
            thread.join(5)      # it holds the name for as long as it accepts
            sock.close()

    def fetch(self, helper, server):
        start = time.time()
        with helper.connect(server) as s:
            self.assertEqual(s.recv(10), b'hi')
        return time.time() - start

    def test_asks_the_app(self):
        """The variable was set by the apps and read by nobody."""
        for reply in b'\0', b'\1':
            with self.subTest(reply=reply), self.app(reply), Server(lambda c, n: c.sendall(b'hi')) as server, \
                    Helper(env={'BYEDPI_PROTECT_PATH': '@' + self.name}) as helper:
                self.seen.clear()
                self.fetch(helper, server)
                self.assertEqual(len(self.seen), 1)
                self.assertEqual(self.seen[0][2], socket.SOCK_STREAM)

    def test_works_without_the_app(self):
        """guard: nobody listens, or nobody answers."""
        with Server(lambda c, n: c.sendall(b'hi')) as server:
            env = {'BYEDPI_PROTECT_PATH': '@' + self.name}
            with Helper(env=env) as helper:
                self.assertLess(self.fetch(helper, server), .5)
            with self.app(None), Helper(env=env) as helper:
                self.assertLess(self.fetch(helper, server), 2)
                for _ in range(5):
                    self.assertLess(self.fetch(helper, server), .5)

    def test_a_path_given_by_option(self):
        """guard: -P keeps its meaning, a file of that name."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'sock')
            with self.app(address=path), Server(lambda c, n: c.sendall(b'hi')) as server, Helper('-P', path) as helper:
                self.fetch(helper, server)
                self.assertEqual(len(self.seen), 1)
            with Server(lambda c, n: c.sendall(b'hi')) as server, Helper('-P', path + '.none') as helper:
                with self.assertRaises(OSError):
                    self.fetch(helper, server)


if __name__ == '__main__':
    if sys.platform != 'linux':
        sys.exit('these tests need Linux')
    unittest.main()
