# ssh — SSH client and server for Acton

A callback-driven SSH client and server library for [Acton](https://www.acton-lang.org),
built on [libssh](https://www.libssh.org) and integrated with Acton's libuv
event loop. All I/O is non-blocking and exposed through the actor model: you
create actors and receive results via action callbacks.

It implements both sides of the protocol — an Acton client can talk to an
Acton server, to OpenSSH `sshd`, or be driven by the OpenSSH `ssh` client.

## Features

- **Client**: password and public-key authentication, host-key verification
  (in-memory known_hosts data and/or an `on_hostkey` callback), multiple
  in-memory private keys, connect/auth timeouts, and keepalive.
- **Channels**: `exec`, `shell` (with optional PTY), and `subsystem` requests;
  stdout/stderr streaming; EOF, exit status, and close with a defined callback
  ordering. `RunCommand` is a convenience wrapper that buffers output.
- **SFTP**: `Sftp` runs libssh's SFTP client in non-blocking mode on a
  Client's connection: put/get (pipelined), stat/lstat, listdir, mkdir,
  rmdir, remove, rename and realpath, with any number of sessions per
  connection working at the same time.
- **Server**: password and public-key auth callbacks, `exec`/`subsystem`/`shell`
  dispatch (a shell gets the client's terminal type and size), per-channel
  data streaming, ephemeral-port binding, multiple
  in-memory host keys, and admission limits (max sessions / channels).
- **Transport configuration**: exhaustive typed catalogs for ciphers, MACs, key
  exchange, host-key and public-key algorithms, plus zlib compression, rekey
  limits, and minimum RSA key size. The same `TransportConfig` works for
  clients and servers.
- **Compression**: `zlib@openssh.com` and `zlib` are compiled in and offered
  during key exchange. libssh proposes `none` first, so compression is only
  used when a peer or `TransportConfig` prefers it.
- **Hardened**: bounded teardown (a stalled peer can't wedge a close),
  per-channel write-buffer limits, an accept loop that survives
  per-connection failures, and no use-after-free under load (validated with
  `acton test stress`, an OpenSSH interop suite, and a leak-checked soak).

## Requirements

This package builds libssh with the Zig wrapper in [`deps/libssh`](deps/libssh).
The source is the
[`non_blocking_sftp_0.12.2`](https://github.com/actonlang/libssh/tree/non_blocking_sftp_0.12.2)
branch of our actonlang/libssh fork. It is the
[`acton-0.12.2`](https://github.com/actonlang/libssh/tree/acton-0.12.2) branch,
which is based on the libssh 0.12.2 release with our patches for default
identities, etc added, plus a non-blocking mode for libssh's SFTP client
(`sftp_set_blocking()`), which `Sftp` uses.
libuv supplies readiness notifications and the binding advances libssh
through its public nonblocking `ssh_event` API. The dependency is declared in
[`Build.act`](Build.act).

libssh's compression methods use zlib from the
[acton-zlib](https://github.com/actonlang/acton-zlib) package: the wrapper
compiles against the headers of the exact zlib source acton-zlib pins, and the
zlib objects reach the final executable link through the package dependency —
the same headers-here/objects-there split used for mbedtls. The zlib version is
pinned in one place (acton-zlib), and an executable that also uses the Acton
`zlib` package links a single copy.

libssh and its crypto backend (mbedtls) use the C library heap with their own
ownership; only libuv and Acton objects live on the GC heap. See the header
comment in [`src/lib.ext.c`](src/lib.ext.c) for the full memory model.

## Building

```sh
acton build
```

## Quick start

### Client

```python
import net
import ssh

actor main(env):
    var client: ?ssh.Client = None

    def hostkey_received(c: ssh.Client, state: str, info: ssh.HostKeyInfo):
        # Verify info.fingerprint against a known value in production.
        c.accept_hostkey()

    def connected(c: ssh.Client, err: ?Exception):
        if err is not None:
            print("connect failed:", err)
            env.exit(1)
            return
        ssh.RunCommand(c, "uname -a", exited, timeout=30.0)

    def closed(c: ssh.Client, reason: str):
        pass

    def exited(ch: ssh.Channel, code: int, sig: ?str, out: bytes, err: bytes, error: ?str):
        if error is None:
            print(out.decode(), end="")
        if client is not None:
            client.close()
        env.exit(code)

    client = ssh.Client(
        net.TCPConnectCap(net.TCPCap(net.NetCap(env.cap))),
        "example.com", "alice",
        connected, closed, hostkey_received,
        password="secret", port=u16(22))
```

### Server

```python
import net
import ssh

actor main(env):
    def listened(s: ssh.Server, err: ?str):
        if err is None:
            print("listening")

    def auth_requested(sess: ssh.ServerSession, req: ssh.AuthRequest):
        # req.method is "password" or "publickey". For publickey, libssh has
        # already verified the signature; just decide if req.pubkey is allowed.
        if req.method == "password" and req.password == "secret":
            sess.accept_auth()
        else:
            sess.reject_auth("denied")

    def channel_requested(sess: ssh.ServerSession):
        sess.accept_channel(ssh.ServerChannel(sess, data_received, stderr_received, channel_closed))

    def exec_requested(sess: ssh.ServerSession, ch: ssh.ServerChannel, cmd: str):
        ch.accept_request()
        ch.write(("you ran: " + cmd + "\n").encode())
        ch.send_exit_status(0)
        ch.close()

    def data_received(ch, data): pass
    def stderr_received(ch, data): pass
    def channel_closed(ch, reason): pass
    def server_closed(s, reason): pass
    def session_started(sess): pass

    ssh.Server(
        net.TCPListenCap(net.TCPCap(net.NetCap(env.cap))),
        "0.0.0.0", u16(2222),
        listened, server_closed, session_started,
        auth_requested, channel_requested, exec_requested)
```

Runnable versions of both are in [`src/example_client.act`](src/example_client.act)
and [`src/example_server.act`](src/example_server.act):

```sh
./out/bin/example_server 2222 demo demo &
./out/bin/example_client 127.0.0.1 demo "hello" 2222 demo
```

[`src/example_scp_client.act`](src/example_scp_client.act) copies one file
with `ScpPut` or `ScpGet`, against any server that has `scp`.
`--remote-md5` then runs `md5sum` on the server and compares the digest with
the bytes sent or received:

```sh
./out/bin/example_scp_client put example.com alice ./notes.txt /tmp/notes.txt
./out/bin/example_scp_client --remote-md5 get example.com alice /tmp/notes.txt ./copy.txt
```

## Transport configuration

`TransportConfig` contains only settings shared by clients and servers.
Connection details and credentials remain direct arguments to `Client` and
`Server`.

```python
transport = ssh.TransportConfig(
    ciphers=[ssh.cipher.chacha20_poly1305, ssh.cipher.aes256_gcm],
    macs=[ssh.mac.hmac_sha2_256_etm, ssh.mac.hmac_sha2_512_etm],
    key_exchanges=[ssh.kex.curve25519_sha256],
    host_key_algorithms=[ssh.hostkey.ssh_ed25519,
                         ssh.hostkey.rsa_sha2_512],
    public_key_algorithms=[ssh.pubkey.ssh_ed25519,
                           ssh.pubkey.rsa_sha2_512],
    compression_algorithms=[ssh.compression.zlib_openssh,
                            ssh.compression.none],
    compression_level=6,
    rekey_after_bytes=1073741824,
    rekey_after_seconds=3600,
    minimum_rsa_bits=3072,
)

client = ssh.Client(connect_cap, host, user, connected, closed,
                    password=password, port=u16(22), transport=transport)

server = ssh.Server(listen_cap, host, u16(22), listened, server_closed,
                    session_started, auth_requested, channel_requested,
                    transport=transport)
```

Each algorithm list is the exact ordered preference list used in both
directions. A category that is not supplied defaults to the library default
(`ssh.cipher.default` and friends); an empty list is rejected. `rekey_after_bytes`
left unset rekeys at the negotiated cipher's RFC 4344 volume limit, and a set
value can only lower that limit; `rekey_after_seconds` left unset disables
time-based rekeying. The catalog's `default` and `supported` members are
ordinary typed lists, so a default-derived configuration uses normal Acton
list operations:

```python
ciphers = list(ssh.cipher.default)
ciphers.pop()  # drop the least-preferred default
transport = ssh.TransportConfig(ciphers=ciphers)
```

The configuration snapshots supplied lists when it is created. The catalogs
exhaust the pinned libssh build, and `TransportConfig` rejects constructed
algorithm names outside it. Tests verify the catalog contents against
libssh's compiled method tables.

## In-memory keys and known hosts

The library does not accept key or known_hosts paths. Use Acton's normal file,
secret-store, or network APIs to obtain bytes first, then construct the SSH
values:

```python
private_key = ssh.PrivateKey(private_key_bytes,
                             passphrase=passphrase,
                             certificate=certificate_bytes)

client = ssh.Client(connect_cap, host, user, connected, closed,
                    password=password,
                    private_keys=[private_key],
                    known_hosts=known_hosts_bytes,
                    port=u16(22), transport=transport)

server = ssh.Server(listen_cap, host, u16(22), listened, server_closed,
                    session_started, auth_requested, channel_requested,
                    host_keys=[private_key], transport=transport)
```

Private key material may be PEM or OpenSSH format. `certificate`, when used,
is an OpenSSH public certificate line. `known_hosts` is the byte content in
OpenSSH known_hosts format. Multiple client keys are tried in order; multiple
server host keys allow negotiation across key types. If `host_keys` is `None`,
the server generates an ephemeral in-memory key using `host_key_type` and
`host_key_bits`.

## API overview

- **`Client(cap, host, username, on_connect, on_close, on_hostkey?, ...)`** —
  `accept_hostkey()`, `reject_hostkey(reason)`, `close()`. Auth via `password`
  and/or `private_keys: list[PrivateKey]`. Tunables: `port`, in-memory
  `known_hosts`, `transport`, `connect_timeout`, `auth_timeout`,
  `keepalive_interval`, `keepalive_enabled`, `close_timeout`,
  `max_write_buffer`. A failed connect reports `on_connect(client, err)` with
  an `OSError` when it failed before the server's SSH banner, like a refused
  TCP connect, and otherwise an `SshError`: `KeyExchangeError` when client
  and server share no algorithm, `HostKeyError` when the host key is not
  trusted, `AuthenticationError` when the server refuses the credentials.
  `SshPipe` reports the same errors.
- **`Channel(client, on_open, on_stdout, on_stderr, on_exit, on_close, on_write_progress?)`** —
  `request_exec(cmd)`, `request_shell(...)`, `request_subsystem(name)`,
  `change_pty_size(cols, rows)`, `write(data)`, `send_eof()`, `close()`.
  `?bytes` callbacks deliver `None` for EOF. Teardown order: `on_exit`, then
  stream EOFs, then `on_close`, but after a restore from the database
  `on_close(channel, "resume")` comes alone. `on_write_progress(channel, n)`
  reports the bytes of all writes sent so far each time that number grows.
- **`RunCommand(client, cmd, on_exit, timeout?)`** — buffers stdout/stderr and
  reports once: `on_exit(channel, code, signal?, stdout, stderr, error?)`.
- **`ScpPut(client, remote_path, data, on_done, mode="0644", name?, timeout?, on_progress?)`**
  and **`ScpGet(client, remote_path, on_data, on_done, timeout?)`** — copy one
  file over SCP. Each runs the server's `scp` program (`scp -t` / `scp -f`) on
  an exec channel of `client`, the way libssh's SCP API also works, and
  reports once through `on_done(op, err?)`. They speak the SCP protocol
  themselves in Acton, so they stay nonblocking and share the client's
  connection. The server needs `scp`. `ScpPut` queues `data` in one piece, so
  it must fit in the client's `max_write_buffer` (0 for no limit).
  `on_progress(op, n)` reports the bytes of `data` sent so far each time
  that number grows, before `on_done`.
- **`Sftp(client, on_open, on_close, max_inflight=16, chunk_size=65536)`** —
  an SFTP session on a channel of `client`: `put(remote, data, on_done,
  mode=0o644)`, `get(remote, on_data, on_done)`, `stat`/`lstat(remote,
  on_done)` (an `SftpAttributes`), `listdir(remote, on_done)` (a
  `list[SftpAttributes]` without `.` and `..`), `mkdir(remote, on_done,
  mode=0o755)`, `rmdir`, `remove`, `rename(remote, new_remote, on_done)`,
  `realpath`, `close()`. It runs libssh's SFTP client in non-blocking mode on
  the Client's event loop, so no call waits for the network. Operations may
  be called before `on_open`, run one at a time in call order and report
  once through `on_done(sftp, ..., err?)`; for more at the same time, open
  more sessions. `put` and `get` keep up to `max_inflight` requests of
  `chunk_size` bytes in flight. A status the server reports (no such file,
  permission denied, ...) fails only its operation, with the SFTP status in
  the message; a broken session fails its pending operations and reports
  `on_close`. `sftp_stats()` returns counters of the SFTP driver, among them
  the longest time a session held its Client's worker thread.
- **`Server(cap, host, port, on_listen, on_close, on_session, on_auth,
  on_channel_open, on_exec?, on_subsystem?, on_session_close?, on_shell?, ...)`** —
  `close()`, `bound_port()` (use `port=0` for an ephemeral port). Tunables
  include in-memory `host_keys`, generated-key fallback via
  `host_key_type`/`host_key_bits`, `transport`, the timeouts above, and
  `max_sessions` / `max_channels_per_session` / `max_write_buffer`.
- **`TransportConfig`** — shared exact algorithm preferences, compression,
  rekey thresholds, and minimum RSA size. Typed catalogs are exposed as
  `cipher`, `mac`, `kex`, `hostkey`, `pubkey`, and `compression`.
- **`PrivateKey`** — in-memory private-key bytes, optional passphrase, and an
  optional in-memory OpenSSH certificate.
- **`ServerSession`** — `accept_auth()`, `reject_auth(reason)`,
  `accept_channel(ServerChannel)`, `reject_channel(reason)`, `close()`.
  `user()` is the user of the request that `accept_auth()` accepted, and
  `endpoints()` the local and remote address and port.
- **`ServerChannel(session, on_data, on_stderr, on_close, on_window_change?)`** —
  `accept_request()`, `reject_request(reason)`, `write(data)`,
  `write_stderr(data)`, `send_eof()`, `send_exit_status(status)`, `close()`.
  `on_window_change(channel, cols, rows)` gets a new terminal size of a shell.
- **`PtyRequest`** — the terminal that `on_shell(session, channel, pty)` gets:
  `term`, `cols`, `rows`, `width_px`, `height_px`. `pty` is None when the
  client asked for no terminal. Without `on_shell` the server refuses
  terminal and shell requests.
- **`AuthRequest`** — `method` ("password"/"publickey"), `user`, `password?`,
  `pubkey?` (an authorized_keys `"<type> <base64>"` line), and the client's
  `remote_address` and `remote_port`.
- **`HostKeyInfo`** — `key_type`, `fingerprint`. Host-key states:
  `HOSTKEY_OK`, `HOSTKEY_UNKNOWN`, `HOSTKEY_NOT_FOUND`, `HOSTKEY_CHANGED`,
  `HOSTKEY_OTHER`, `HOSTKEY_ERROR`.

## Testing

```sh
acton test                       # loopback client<->server suite
acton test stress                # concurrent churn (race/lifetime fuzzing)
acton test --tag openssh         # also run interop with the OpenSSH ssh client and sshd
acton test --gc-check            # generational GC mode with the write-barrier checker
```

The interop tests (`src/test_interop.act`) spawn the host's OpenSSH tools
(`ssh` >= 8.4, `sshd`, `ssh-keygen`), so they are gated on the `openssh` tag
and skipped by default. So are the SCP tests (`src/test_scp.act`), which also
need `scp`. The progress tests of `ScpPut` (`src/test_scp_progress.act`) run
by default, against an in-process server that plays the remote `scp`. The
SFTP tests (`src/test_sftp_nonblocking.act`) run against a spawned `sshd`
with `internal-sftp` under the same tag; the two that need no `sshd` (a
refused connect, a refused subsystem) run by default.

`src/sftp_concurrency.act` is a load test of concurrent `Sftp` sessions,
against an `sshd` of its own (`local`) or a real server (`remote HOST USER
DIR`): `--connections` Clients with `--sessions` sessions each, every
session putting, checking, getting and removing `--files` files of
`--size` bytes. It prints the time and latency of each kind of operation,
`sftp_stats()` and how late a 10 ms timer fired at worst; with
`--rts-wthreads 1` the timer shares the thread of the Clients:

```sh
./out/bin/sftp_concurrency --rts-wthreads 1 --connections 4 --sessions 8 local
```

Plain `acton build` is a debug build, in which mbedtls's ChaCha20 (the
default cipher) moves about 20 MB/s; measure throughput after
`acton build --fast`.

`src/bench_echo.act` measures echo throughput; `src/soak.act` runs many
connect→exec→close cycles for leak checking. `src/fanout.act` runs such
cycles on many concurrent connections; under the write-barrier checker
(`ACTON_GC_CHECK=1 ./out/bin/fanout`) it also covers the uv handles, which
the test suite alone does not.

`src/db_resume.act` is an app that holds SSH connections, listeners,
sessions and channels, and `src/db_resume_check.act` restores it from a
database twice: after `acton build --db`,
`./out/bin/db_resume_check "$(command -v actondb)" ./out/bin/db_resume` runs
three `actondb` nodes, kills the app and starts it again, twice. It checks
that the first restore gives each expected report once, with "resume", and
the second none.

## Debugging

Set `ACTON_SSH_DEBUG=1` for gated lifecycle tracing (optionally
`ACTON_SSH_DEBUG_FILE=/path` to write per-pid logs), and
`ACTON_SSH_LIBSSH_LOG=<level>` to surface libssh's own logging.
