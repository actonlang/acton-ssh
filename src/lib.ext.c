/*
 * Acton <-> libssh integration overview
 *
 * This file is the external-C glue that drives libssh from Acton's libuv loop
 * and exposes it to Acton actors. The core goals are:
 *   - Nonblocking SSH I/O integrated with libuv (no blocking syscalls).
 *   - Actor-safe, async callback-driven API in Acton.
 *   - GC-safe memory: libssh allocations use Acton's allocator.
 *
 * Event loop integration
 *   - Each libssh session is created nonblocking.
 *   - We attach a uv_poll watcher to the libssh socket fd.
 *   - On poll events we run a nonblocking libssh event poll, then drive a
 *     small state machine
 *     (connect/auth/ready for client, keyex/auth/ready for server).
 *   - ssh_get_poll_flags()/ssh_get_status() decide which poll events to arm.
 *
 * Buffered data + SSH_AGAIN (why we keep driving without fd readability)
 *   - libssh maintains its own internal buffers. After a poll callback, libssh
 *     may have already read bytes into those buffers even though the socket is
 *     no longer readable at the OS level.
 *   - When a nonblocking API returns SSH_AGAIN and ssh_get_status() includes
 *     SSH_READ_PENDING, it means "call again, there is buffered data to
 *     process" even if the fd will not trigger another readable event.
 *   - If we only wait for uv_poll readability, we can deadlock:
 *       1) uv_poll READABLE fires; ssh_event_dopoll() drains the fd.
 *       2) ssh_connect()/ssh_handle_key_exchange()/ssh_userauth_password()
 *          returns SSH_AGAIN.
 *       3) No more kernel readability events happen, but libssh still has
 *          buffered protocol bytes (SSH_READ_PENDING).
 *       4) We wait for an event that never comes and eventually time out.
 *   - The fix is to keep driving the state machine in a bounded loop while
 *     SSH_READ_PENDING is set, even without fd readability.
 *     We cap iterations with SSH_IO_PUMP_LIMIT to avoid CPU spin.
 *
 * Channel I/O
 *   - SSH channels carry two streams: "data" and "extended data". We expose
 *     these as stdout/stderr callbacks (client on_stdout/on_stderr, server
 *     on_data/on_stderr). This is protocol-level stdout/stderr, not host OS
 *     process stdio.
 *   - Channels install libssh callbacks for data/extended-data/EOF/close.
 *   - Inbound data always flows through these callbacks. As we drive libssh
 *     (via ssh_event_dopoll), libssh invokes the registered C callback
 *     functions, and those callbacks call the corresponding Acton action
 *     methods (foo->$class->on_stdout/on_stderr/on_close, etc.). We do not run
 *     manual read loops; libssh owns buffering and read state.
 *   - Channel writes are queued and flushed when libssh reports write
 *     readiness; multiple chunks are flushed per drive cycle. The per-channel
 *     queue is bounded by max_write_buffer (0 = unbounded); exceeding the
 *     bound fails the channel instead of buffering without limit.
 *   - On channel teardown the callback order is: on_exit, stream EOFs
 *     (on_stdout(None)/on_stderr(None)), then on_close. Consumers such as
 *     RunCommand depend on this ordering.
 *
 * SFTP client (Sftp)
 *   - An Sftp session is libssh's SFTP client on a channel of a Client, in
 *     the non-blocking mode (sftp_set_blocking(sftp, 0)) that branch
 *     non_blocking_sftp_0.12.2 of the actonlang/libssh fork adds (see
 *     deps/libssh/build.zig.zon): every libssh SFTP call either finishes
 *     or returns SSH_AGAIN (NULL with sftp_is_pending() for those that
 *     return a pointer), and is called again with the same arguments later.
 *     One such call can be pending per sftp_session; sftp_aio requests are
 *     not limited and share the same transport.
 *   - The SFTP channel has no channel callbacks: its data stays in libssh's
 *     channel buffer, where the SFTP transport reads it.
 *   - The Client keeps its sessions (ssh_sftp_ctx) on c->sftps and runs
 *     each one in client_drive_sftps, from the READY branch of client_drive,
 *     after the channels. A session runs its operations (ssh_sftp_op) one at
 *     a time, in call order; put and get keep up to max_inflight sftp_aio
 *     requests in flight. New requests wait while libssh has unsent data
 *     (session_has_pending_write), so the sessions on a connection take
 *     turns at the socket; the list is rotated after every pass.
 *   - A run is bounded by SFTP_STEP_BUDGET per turn of the event loop: a
 *     fast server keeps a transfer busy without end, and that would hold the
 *     thread of every actor on it. A session that used up its budget sets
 *     yield, which client_needs_write reports, so UV_WRITABLE brings it back
 *     on the next turn (client_poll_cb clears it with sftp_new_turn).
 *   - The first session on a Client sets TCP_NODELAY on its socket: with
 *     Nagle's algorithm, the end of each request waits for the delayed ACK
 *     of the one before.
 *   - Errors: a status the server sends (libssh's SSH_REQUEST_DENIED) fails
 *     only its operation. Anything else (the channel or connection ended, a
 *     reply that breaks the protocol) ends the session: sftp_finalize fails
 *     its operations with the reason and reports on_open or on_close.
 *     A transfer that fails waits for the replies of its requests in flight
 *     before it closes the file, so no reply comes for a request libssh has
 *     forgotten.
 *   - sftp_finalize frees the file and directory handles of the operations
 *     without a CLOSE to the server (the server closes them with the
 *     channel), then sftp_free(), which sends EOF and closes the channel
 *     without waiting. Client close and finalize end the sessions first.
 *   - ssh_sftp_ctx and ssh_sftp_op are GC memory, reached from the Client
 *     context and the Sftp actor (_sftp); the libssh objects they point to
 *     are libc memory and hold no GC pointers.
 *
 * Actor/GC/threading model
 *   - Client and ServerSession actors own libssh state and are pinned to a
 *     worker thread. Channel actors invoke action methods on their owning
 *     Client/ServerSession actor for all operations; there is no hidden
 *     cross-actor C magic.
 *   - Callbacks into Acton (data, EOF, open, close, auth, ...) are sent with
 *     no current actor (SSH_DELIVER), also when libssh raises them inside an
 *     actor method, so each is appended to its receiver's mailbox when libssh
 *     raises it, in libssh's order.
 *   - on_connect, on_listen, on_open and the on_close callbacks go first to
 *     an action of the actor that reports them (_report_connect and the
 *     others in lib.act), which records the report in the actor's state and
 *     sends it on in the same message, so that a restore from the database
 *     finds what was reported (__resume__ at the end of this file). lib.act
 *     passes these actions to _init, _attach, channel_create and
 *     accept_channel_open, and only the context holds them: an actor that
 *     kept one of its own actions in an attribute would always reach itself
 *     (see the ?cptr notes below).
 *   - Memory model: two heaps with strict boundary rules.
 *       GC heap   - actors, ctx structs, B_bytes/B_str, uv handles/timers
 *                   (the handles in the rescanned kind, see Rule C).
 *       libc heap - everything allocated inside libssh and mbedtls (their
 *                   default allocators; we do NOT call
 *                   libssh_replace_allocator, and the Acton RTS keeps mbedtls
 *                   on libc calloc/free).
 *     Rule A: GC memory may point at libc memory, but then we own the free:
 *       every libssh object (ssh_session, ssh_channel, ssh_bind, ssh_key,
 *       ssh_message, hash/fingerprint strings) is explicitly released in the
 *       finalize/teardown paths. The GC is not a backstop for these.
 *     Rule B: libc memory must never hold the ONLY reference to GC memory.
 *       Every GC pointer handed to libssh (channel callbacks struct, callback
 *       userdata pointing at a ctx) is duplicated in our rooted ctx graph
 *       (ch->callbacks, session/client channel lists). Data buffers cross the
 *       boundary by copy in both directions (ssh_channel_write copies into
 *       libssh packet buffers; inbound data is copied into B_bytes before
 *       delivery).
 *     Rule C: GC pointer stores follow the write barrier rules of
 *       rts/wbar.h, which generational GC mode needs. libuv writes pointers
 *       into the uv handles without a barrier, inside its calls and inside
 *       uv_run, so every uv handle comes from acton_malloc_rescanned(): every
 *       collection rescans that memory. Our own code stores a GC pointer into
 *       GC memory (a ctx struct, a write chunk, or a field of an actor, such
 *       as the ?cptr field that holds a ctx or ServerSession._user) with
 *       ACTON_STORE. These stores need no barrier: a
 *       store into an object that the same function allocated and still
 *       holds in a local variable, a store of NULL, an integer or a libssh
 *       pointer (libc memory), and a store into a uv handle. libssh does not
 *       write into the channel callbacks struct; it only keeps a pointer to
 *       it (see Rule B). No thread outside the actor's worker thread touches
 *       these objects.
 *   - Native contexts hold a strong (GC-visible) reference to their owning
 *     actor. Each context is reachable from its live uv_poll handle
 *     (handle->data -> ctx -> actor), so the actor stays alive while it has an
 *     open session even if the application drops its own reference, matching
 *     net.TCPConnection. finalize() nulls the actor pointer and frees the
 *     handles. A channel context also holds the callbacks it delivers to,
 *     which refer to the actor that uses the channel. Channel finalize nulls
 *     them too, because the context stays on its client's or session's
 *     retired_channels list until that client or session finalizes.
 *   - Each actor keeps its context in a ?cptr attribute (_client, _server,
 *     _session_id, _channel_id), which keeps the context alive as an object
 *     reference does. It is None, NULL in C, while the actor has no context:
 *     until the context is made, after finalize, and after a --db restore,
 *     which gives back a ?cptr as None. A restored actor never gets a
 *     context again, and reports the restore once (__resume__ at the end of
 *     this file). While the actor holds its context, it reaches itself
 *     through the context's actor pointer, and the collector neither runs
 *     the finalizer of an object that reaches itself nor frees that object.
 *     So the finalizer of the actor, which sends __cleanup__, runs only
 *     while the attribute is None, and __cleanup__ then finds no context to
 *     close.
 *
 * Config & filesystem
 *   - libssh config processing is disabled. Private keys, host keys, and
 *     known_hosts entries are supplied as in-memory values by the Acton API;
 *     this library never opens those files itself. libssh's own known_hosts
 *     paths are pinned to /dev/null at session init: left unset, ssh_connect
 *     would default them to ~/.ssh/known_hosts and /etc/ssh/ssh_known_hosts
 *     and read both during key exchange to order host key algorithms.
 *   - The client's SSH directory is pinned to /dev/null as well, so that
 *     ssh_connect needs no home directory (see commit "Resolve the default
 *     identities in the SSH directory" in the actonlang/libssh fork). The
 *     client reads no files in that directory: it authenticates only with
 *     in-memory keys and passwords.
 *   - Server host keys are generated in-memory unless key material is provided.
 */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <libssh/libssh.h>
#include <libssh/callbacks.h>
#include <libssh/server.h>
#include <libssh/sftp.h>
#include <poll.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <uv.h>

#include "rts/log.h"

uv_loop_t *get_uv_loop(void);

#define SSH_IO_PUMP_LIMIT 128
/* Maximum number of bytes passed to one ssh_channel_write() call, whose
 * length is a uint32_t. One call encrypts as much as the peer's window allows
 * (OpenSSH: 2 MB), and what the kernel's socket buffer does not take right
 * away waits in libssh's send buffer. We write again only once that buffer is
 * empty, so the cap bounds it per connection, along with how long one call
 * keeps the worker thread busy. 256 KiB was chosen empirically with 10,000
 * connections as the best balance between throughput and memory use. */
#define SSH_WRITE_CALL_MAX ((size_t)256 * 1024)
#define SSH_ATTACH_TIMEOUT_SEC 5.0
#define SSH_KEYEX_TIMEOUT_SEC 2.0
#define SSH_SERVER_ACCEPT_LIMIT 64
/* Longest address string: an IPv6 address with a zone (fe80::1%eth0) */
#define SSH_ADDRSTRLEN (INET6_ADDRSTRLEN + UV_IF_NAMESIZE)
static int ssh_debug_enabled = 0;
static int ssh_libssh_log_level = SSH_LOG_NOLOG;

typedef enum {
    CLIENT_STATE_INIT = 0,
    CLIENT_STATE_CONNECTING,
    CLIENT_STATE_HOSTKEY,
    CLIENT_STATE_HOSTKEY_WAIT,
    CLIENT_STATE_AUTH,
    CLIENT_STATE_READY,
    CLIENT_STATE_ERROR,
    CLIENT_STATE_CLOSING,
    CLIENT_STATE_CLOSED,
} client_state_t;

// The exception on_connect reports for a client failure.
typedef enum {
    CLIENT_ERR_OS = 0,  // OSError: before the server's SSH banner
    CLIENT_ERR_SSH,     // SshError
    CLIENT_ERR_KEX,     // KeyExchangeError
    CLIENT_ERR_HOSTKEY, // HostKeyError
    CLIENT_ERR_AUTH,    // AuthenticationError
} client_err_t;

typedef enum {
    CHAN_STATE_INIT = 0,
    CHAN_STATE_OPENING,
    CHAN_STATE_OPEN,
    CHAN_STATE_RUNNING,
    CHAN_STATE_CLOSING,
    CHAN_STATE_CLOSED,
    CHAN_STATE_ERROR,
} channel_state_t;

typedef enum {
    CHAN_REQ_NONE = 0,
    CHAN_REQ_SHELL,
    CHAN_REQ_EXEC,
    CHAN_REQ_SUBSYSTEM,
} channel_request_t;

typedef struct write_chunk {
    B_bytes data;
    size_t offset;
    struct write_chunk *next;
} write_chunk_t;

typedef struct ssh_channel_ctx {
    struct ssh_channel_ctx *next;
    ssh_channel channel;
    struct ssh_client_ctx *client;
    struct ssh_channel_callbacks_struct *callbacks;
    sshQ_libQ_Channel actor;
    channel_state_t state;
    channel_request_t pending_req;
    int req_submitted;
    int pty_pending;
    int pty_done;
    /* change_pty_size was called; send window-change once the shell runs. */
    int resize_pending;
    B_str exec_cmd;
    B_str subsystem;
    B_str term;
    int cols;
    int rows;
    int width_px;
    int height_px;
    int send_eof;
    int eof_sent;
    int close_requested;
    int close_sent;
    int remote_close_seen;
    int write_wontblock;
    int stdout_eof;
    int stderr_eof;
    int exit_sent;
    int open_notified;
    int open_succeeded;
    int close_notified;
    size_t write_buffered;
    /* Bytes of all writes that ssh_channel_write has accepted so far. */
    size_t write_sent;
    $action2 on_open;
    $action2 on_close;
    $action2 on_stdout;
    $action2 on_stderr;
    $action3 on_exit;
    $action2 on_write_progress;
    write_chunk_t *write_head;
    write_chunk_t *write_tail;
} ssh_channel_ctx;

typedef struct ssh_client_ctx {
    sshQ_libQ_Client actor;
    ssh_session session;
    ssh_event event;
    uv_poll_t *poll;
    int poll_events;
    uv_timer_t *connect_timer;
    uv_timer_t *auth_timer;
    uv_timer_t *keepalive_timer;
    uv_timer_t *close_timer;
    double connect_timeout;
    double auth_timeout;
    double keepalive_interval;
    double close_timeout;
    int keepalive_enabled;
    int64_t max_write_buffer;
    client_state_t state;
    int fd;
    int connect_notified;
    int connected_ok;
    int close_notified;
    int close_finalized;
    int close_force;
    int write_ready;
    ssh_key auth_key;
    size_t auth_key_index;
    int auth_pubkey_done;
    char *close_reason;
    enum ssh_known_hosts_e hostkey_state;
    ssh_channel_ctx *channels;
    ssh_channel_ctx *retired_channels;
    /* Sftp sessions on this connection, see "SFTP" below */
    struct ssh_sftp_ctx *sftps;
    struct ssh_sftp_ctx *retired_sftps;
    int sftp_nodelay;          /* TCP_NODELAY set for the Sftp sessions */
    $action2 on_connect;
    $action2 on_close;
    $action3 on_hostkey;
} ssh_client_ctx;

typedef enum {
    SERVER_STATE_INIT = 0,
    SERVER_STATE_LISTENING,
    SERVER_STATE_ERROR,
    SERVER_STATE_CLOSING,
    SERVER_STATE_CLOSED,
} server_state_t;

typedef enum {
    SESSION_STATE_PENDING = 0,
    SESSION_STATE_KEYEX,
    SESSION_STATE_AUTH,
    SESSION_STATE_READY,
    SESSION_STATE_ERROR,
    SESSION_STATE_CLOSING,
    SESSION_STATE_CLOSED,
} session_state_t;

typedef enum {
    SCHAN_STATE_OPEN = 0,
    SCHAN_STATE_CLOSING,
    SCHAN_STATE_CLOSED,
    SCHAN_STATE_ERROR,
} schan_state_t;

typedef enum {
    SCHAN_REQ_NONE = 0,
    SCHAN_REQ_EXEC,
    SCHAN_REQ_SUBSYSTEM,
    SCHAN_REQ_SHELL,
} schan_req_t;

typedef struct server_write_chunk {
    B_bytes data;
    size_t offset;
    int is_stderr;
    struct server_write_chunk *next;
} server_write_chunk_t;

typedef struct ssh_server_channel_ctx {
    struct ssh_server_channel_ctx *next;
    ssh_channel channel;
    struct ssh_channel_callbacks_struct *callbacks;
    struct ssh_server_session_ctx *session;
    sshQ_libQ_ServerChannel actor;
    schan_state_t state;
    int send_eof;
    int close_requested;
    int close_sent;
    int remote_close_seen;
    int write_wontblock;
    int eof_sent;
    int stdout_eof;
    int stderr_eof;
    int close_notified;
    int exit_status_pending;
    int exit_status_sent;
    int exit_status_value;
    size_t write_buffered;
    ssh_message pending_req;
    schan_req_t pending_req_type;
    /* The accepted pty-req, NULL until the client asks for a terminal. */
    sshQ_libQ_PtyRequest pty;
    $action2 on_data;
    $action2 on_stderr;
    $action2 on_close;
    $action3 on_window_change;
    server_write_chunk_t *write_head;
    server_write_chunk_t *write_tail;
} ssh_server_channel_ctx;

typedef struct ssh_server_session_ctx {
    struct ssh_server_session_ctx *next;
    sshQ_libQ_ServerSession actor;
    struct ssh_server_ctx *server;
    ssh_session session;
    ssh_event event;
    uv_poll_t *poll;
    int poll_events;
    uv_timer_t *attach_timer;
    uv_timer_t *auth_timer;
    uv_timer_t *keepalive_timer;
    uv_timer_t *close_timer;
    double auth_timeout;
    double keepalive_interval;
    double close_timeout;
    int keepalive_enabled;
    session_state_t state;
    int attached;
    int fd;
    int write_ready;
    int close_notified;
    int close_finalized;
    int close_force;
    uint64_t pending_id;
    char *close_reason;
    ssh_message pending_auth;
    ssh_message pending_channel_open;
    ssh_server_channel_ctx *channels;
    ssh_server_channel_ctx *retired_channels;
    $action2 on_auth;
    $action on_channel_open;
    $action3 on_exec;
    $action3 on_subsystem;
    $action3 on_shell;
    $action2 on_close;
} ssh_server_session_ctx;

typedef struct ssh_server_ctx {
    sshQ_libQ_Server actor;
    ssh_bind bind;
    ssh_key hostkey;
    uv_poll_t *poll;
    int fd;
    server_state_t state;
    int64_t max_sessions;
    int64_t max_channels_per_session;
    int64_t max_write_buffer;
    int listen_notified;
    int listen_ok;
    int close_notified;
    int close_finalized;
    char *close_reason;
    ssh_server_session_ctx *sessions;
    $action2 on_listen;
    $action2 on_close;
} ssh_server_ctx;

/* Deliver an event from the native layer to Acton.
 *
 * libssh dispatches inbound packets whenever one of its calls polls the
 * socket, and calls we make inside Client and ServerSession methods do: on
 * the server, session_drive's ssh_message_get polls on every call; on both
 * sides, ssh_channel_write's flush polls when a send left bytes buffered. So
 * channel events are raised both from libuv callbacks, with no current actor,
 * and from inside those methods, with the session actor current.
 *
 * $ASYNC handles the two differently. With no current actor it appends the
 * message to the receiver's mailbox before it returns. With a current actor
 * it holds the message in that actor's outbox until the actor's message
 * completes, one or more scheduler steps later, and a libuv callback that
 * runs in between can append newer events first.
 *
 * SSH_DELIVER clears the current actor for the send, so every event takes
 * the first path. All libssh calls for a session run on the thread that owns
 * it, so each receiver's mailbox gets the events in the order libssh raised
 * them. The receiver still runs whenever it is scheduled. */
#define SSH_DELIVER(f, ...)                              \
    do {                                                 \
        __typeof__(GET_SELF()) ssh_deliver_self_ = GET_SELF();           \
        SET_SELF(NULL);                                  \
        (f)->$class->__asyn__((f), __VA_ARGS__);         \
        SET_SELF(ssh_deliver_self_);                     \
    } while (0)

static void client_drive(ssh_client_ctx *c);
static void client_update_poll(ssh_client_ctx *c);
static void client_close_internal(ssh_client_ctx *c, const char *reason, int force_close);
static void client_finalize(ssh_client_ctx *c);
static void client_finish_close(ssh_client_ctx *c);
static void client_maybe_release(ssh_client_ctx *c);
static void channel_drive(ssh_client_ctx *c, ssh_channel_ctx *ch);
static void channel_fail(ssh_client_ctx *c, ssh_channel_ctx *ch, const char *msg);
static int client_needs_write(ssh_client_ctx *c);
static void client_pump_io(ssh_client_ctx *c);
static void client_drive_sftps(ssh_client_ctx *c);
static void client_abort_sftps(ssh_client_ctx *c, const char *reason);
static void client_free_retired_sftps(ssh_client_ctx *c);
static int sftp_wants_run(ssh_client_ctx *c);
static void sftp_new_turn(ssh_client_ctx *c);

static void server_accept(ssh_server_ctx *s);
static void server_close_internal(ssh_server_ctx *s, const char *reason);
static void server_finalize(ssh_server_ctx *s);
static void server_remove_session(ssh_server_ctx *s, ssh_server_session_ctx *sess);
static void server_maybe_release(ssh_server_ctx *s);
static void session_drive(ssh_server_session_ctx *s);
static void session_update_poll(ssh_server_session_ctx *s);
static void session_pump_io(ssh_server_session_ctx *s);
static void session_close_internal(ssh_server_session_ctx *s, const char *reason, int force_close);
static void session_finalize(ssh_server_session_ctx *s);
static void session_finish_close(ssh_server_session_ctx *s);
static void session_maybe_release(ssh_server_session_ctx *s);
static void session_fail(ssh_server_session_ctx *s, const char *msg);
static void session_start_attach_timer(ssh_server_session_ctx *s);
static void session_start_keyex_timer(ssh_server_session_ctx *s);
static int session_step_keyex(ssh_server_session_ctx *s, char *errmsg, size_t errmsg_len);
static int session_start_poll(ssh_server_session_ctx *s, char *errmsg, size_t errmsg_len);
static void server_channel_drive(ssh_server_session_ctx *s, ssh_server_channel_ctx *ch);
static int session_needs_write(ssh_server_session_ctx *s);
static void session_poll_cb(uv_poll_t *handle, int status, int events);
static void server_poll_cb(uv_poll_t *handle, int status, int events);
static void session_auth_timeout_cb(uv_timer_t *timer);
static void session_keepalive_cb(uv_timer_t *timer);
static void client_poll_close_cb(uv_handle_t *handle);
static void client_timer_close_cb(uv_handle_t *handle);
static void server_poll_close_cb(uv_handle_t *handle);
static void session_poll_close_cb(uv_handle_t *handle);
static void session_timer_close_cb(uv_handle_t *handle);

static sshQ_libQ_Client client_actor_ref(const ssh_client_ctx *c) {
    return c ? c->actor : NULL;
}

static sshQ_libQ_Channel channel_actor_ref(const ssh_channel_ctx *ch) {
    return ch ? ch->actor : NULL;
}

static sshQ_libQ_Server server_actor_ref(const ssh_server_ctx *s) {
    return s ? s->actor : NULL;
}

static sshQ_libQ_ServerSession session_actor_ref(const ssh_server_session_ctx *s) {
    return s ? s->actor : NULL;
}

static sshQ_libQ_ServerChannel server_channel_actor_ref(const ssh_server_channel_ctx *ch) {
    return ch ? ch->actor : NULL;
}

static FILE *ssh_debug_stream(void) {
    static FILE *f = NULL;
    if (f == NULL) {
        const char *path = getenv("ACTON_SSH_DEBUG_FILE");
        if (path != NULL && path[0] != '\0') {
            char buf[512];
            snprintf(buf, sizeof(buf), "%s.%d", path, (int)getpid());
            f = fopen(buf, "a");
        }
        if (f == NULL)
            f = stderr;
    }
    return f;
}

static void ssh_debug_log(const char *fmt, ...) {
    if (!ssh_debug_enabled)
        return;
    FILE *out = ssh_debug_stream();
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(out, "[%6lld.%03ld] ", (long long)ts.tv_sec, ts.tv_nsec / 1000000);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fprintf(out, "\n");
    fflush(out);
}

/* A NUL-terminated malloc copy of s, for libssh, which takes C strings. A C
 * string ends at its first NUL, so if s contains one, or if there is no
 * memory, this writes why to errmsg, naming s by what, and returns NULL. */
static char *str_to_cstring(B_str s, const char *what, char *errmsg, size_t errlen) {
    act_chunks it;
    actStrChunks(&it, s);
    const unsigned char *p;
    int64_t n;
    while (actChunkNext(&it, &p, &n)) {
        if (memchr(p, 0, (size_t)n) != NULL) {
            snprintf(errmsg, errlen, "NUL byte in SSH %s", what);
            return NULL;
        }
    }
    char *copy = malloc((size_t)s->nbytes + 1);
    if (copy == NULL) {
        snprintf(errmsg, errlen, "Unable to copy SSH %s", what);
        return NULL;
    }
    actStrCopyTo((unsigned char *)copy, s);
    copy[s->nbytes] = '\0';
    return copy;
}

static int parse_libssh_log_level(const char *value) {
    if (value == NULL || value[0] == '\0')
        return SSH_LOG_NOLOG;
    char *endptr = NULL;
    long lvl = strtol(value, &endptr, 10);
    if (endptr != value && endptr && *endptr == '\0') {
        if (lvl < 0)
            return SSH_LOG_NOLOG;
        if (lvl > SSH_LOG_TRACE)
            lvl = SSH_LOG_TRACE;
        return (int)lvl;
    }
    if (strcasecmp(value, "warn") == 0 || strcasecmp(value, "warning") == 0)
        return SSH_LOG_WARN;
    if (strcasecmp(value, "info") == 0 || strcasecmp(value, "protocol") == 0)
        return SSH_LOG_INFO;
    if (strcasecmp(value, "debug") == 0 || strcasecmp(value, "packet") == 0)
        return SSH_LOG_DEBUG;
    if (strcasecmp(value, "trace") == 0 || strcasecmp(value, "functions") == 0)
        return SSH_LOG_TRACE;
    return SSH_LOG_NOLOG;
}

static void ssh_log_cb(int priority, const char *function, const char *buffer, void *userdata) {
    (void)userdata;
    if (buffer == NULL)
        return;
    fprintf(stderr, "libssh[%d] %s: %s\n", priority, function ? function : "", buffer);
    fflush(stderr);
}

static void ssh_configure_libssh_logging(void) {
    if (ssh_libssh_log_level <= SSH_LOG_NOLOG)
        return;
    ssh_set_log_callback(ssh_log_cb);
    ssh_set_log_level(ssh_libssh_log_level);
}

/* libuv is the outer-loop wakeup. The public libssh event API owns the
 * session's internal poll handles, so run a second, nonblocking poll to let
 * libssh dispatch them. The readiness libuv reported is not passed through:
 * this poll reads its own revents from libssh's event mask, so callers only
 * use it to decide whether a poll is worth making at all. SSH_AGAIN means
 * readiness changed between the two polls, which is not an error. */
static int session_event_poll(ssh_event event) {
    if (event == NULL)
        return -1;
    if (ssh_event_dopoll(event, 0) == SSH_ERROR)
        return -1;
    return 0;
}

/* Adopt a session's poll handles into an event of our own.
 * ssh_event_add_session() moves whatever is in the session's default poll
 * context at this moment, so libssh must already have created that context
 * AND put the socket handle in it - which it does from ssh_handle_packets(),
 * reached via ssh_connect() on the client and ssh_handle_key_exchange() on
 * the server. Called any earlier it still reports success, having adopted
 * nothing, and every later poll then fails on an empty context. */
static int session_event_attach(ssh_session session, ssh_event *event) {
    if (session == NULL || event == NULL)
        return -1;
    ssh_event e = ssh_event_new();
    if (e == NULL)
        return -1;
    if (ssh_event_add_session(e, session) != SSH_OK) {
        ssh_event_free(e);
        return -1;
    }
    *event = e;
    return 0;
}

static void session_event_detach(ssh_session session, ssh_event *event) {
    if (event == NULL || *event == NULL)
        return;
    if (session != NULL)
        ssh_event_remove_session(*event, session);
    ssh_event_free(*event);
    *event = NULL;
}

static const char *hostkey_state_str(enum ssh_known_hosts_e state) {
    switch (state) {
        case SSH_KNOWN_HOSTS_OK:
            return "ok";
        case SSH_KNOWN_HOSTS_UNKNOWN:
            return "unknown";
        case SSH_KNOWN_HOSTS_NOT_FOUND:
            return "not_found";
        case SSH_KNOWN_HOSTS_CHANGED:
            return "changed";
        case SSH_KNOWN_HOSTS_OTHER:
            return "other";
        case SSH_KNOWN_HOSTS_ERROR:
        default:
            return "error";
    }
}

static ssh_client_ctx *client_from_actor(sshQ_libQ_Client self) {
    if (self == NULL)
        return NULL;
    return self->_client;
}

static ssh_channel_ctx *channel_from_actor(sshQ_libQ_Channel channel) {
    if (channel == NULL)
        return NULL;
    return channel->_channel_id;
}

static ssh_server_ctx *server_from_actor(sshQ_libQ_Server self) {
    if (self == NULL)
        return NULL;
    return self->_server;
}

static ssh_server_session_ctx *session_from_pending_token(ssh_server_ctx *server, uint64_t token) {
    if (server == NULL)
        return NULL;
    if (token == 0)
        return NULL;
    ssh_server_session_ctx *cur = server->sessions;
    while (cur != NULL) {
        if (cur->pending_id == token)
            return cur;
        cur = cur->next;
    }
    return NULL;
}

static ssh_server_session_ctx *session_from_actor(sshQ_libQ_ServerSession self) {
    if (self == NULL)
        return NULL;
    return self->_session_id;
}

static ssh_server_channel_ctx *server_channel_from_actor(sshQ_libQ_ServerChannel channel) {
    if (channel == NULL)
        return NULL;
    return channel->_channel_id;
}

static ssh_server_channel_ctx *server_channel_from_ssh(ssh_server_session_ctx *s, ssh_channel chan) {
    if (s == NULL || chan == NULL)
        return NULL;
    ssh_server_channel_ctx *cur = s->channels;
    while (cur != NULL) {
        if (cur->channel == chan)
            return cur;
        cur = cur->next;
    }
    return NULL;
}

static void close_poll(uv_poll_t **poll, uv_close_cb close_cb) {
    if (*poll != NULL) {
        if (uv_is_closing((uv_handle_t *)*poll))
            return;
        uv_poll_stop(*poll);
        uv_close((uv_handle_t *)*poll, close_cb);
    }
}

static void stop_timer(uv_timer_t **timer, uv_close_cb close_cb) {
    if (*timer != NULL) {
        if (uv_is_closing((uv_handle_t *)*timer))
            return;
        uv_timer_stop(*timer);
        uv_close((uv_handle_t *)*timer, close_cb);
    }
}

/* The text for a negative uv_poll status. libuv passes UV_EBADF for any
 * POLLERR (src/unix/poll.c), whatever the socket's real error is: a failed
 * nonblocking connect (no route to host, connection refused, timed out) or
 * a reset on an open connection. The real error is in SO_ERROR, so use
 * that when it is set. */
static void poll_status_text(int fd, int status, char *buf, size_t len) {
    if (status == UV_EBADF && fd >= 0) {
        int err = 0;
        socklen_t errlen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) == 0 && err != 0)
            status = uv_translate_sys_error(err);
    }
    uv_strerror_r(status, buf, len);
}

static int fd_has_data(int fd) {
    if (fd < 0)
        return 0;
    char byte;
    ssize_t rc;
    do {
        rc = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    } while (rc < 0 && errno == EINTR);
    if (rc > 0)
        return 1;
    if (rc == 0)
        return 1;
    if (errno == EAGAIN || errno == EWOULDBLOCK)
        return 0;
    if (errno == ECONNRESET || errno == ECONNABORTED || errno == ENOTCONN)
        return 1;
    if (errno == EBADF || errno == ENOTSOCK || errno == EINVAL)
        return 0;
    return 1;
}

static int fd_can_write(int fd) {
    if (fd < 0)
        return 0;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int rc;
    do {
        rc = poll(&pfd, 1, 0);
    } while (rc < 0 && errno == EINTR);
    if (rc <= 0)
        return 0;
    if (pfd.revents & POLLOUT)
        return 1;
    if (pfd.revents & POLLNVAL)
        return 0;
    return 0;
}

static int fd_set_nonblocking(int fd) {
    if (fd < 0)
        return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;
    return 0;
}

static void format_session_error(ssh_session session, const char *prefix,
                                 char *buf, size_t buflen) {
    const char *err = NULL;
    if (session != NULL)
        err = ssh_get_error(session);
    if (err != NULL && err[0] != '\0')
        snprintf(buf, buflen, "%s: %s", prefix, err);
    else
        snprintf(buf, buflen, "%s", prefix);
}

/* Produce the reason string for a session whose event poll reported a failure.
 * A peer that ends the connection with SSH_MSG_DISCONNECT
 * (the normal way a client or server hangs up) lands here too, because libssh
 * moves the session to its error state on DISCONNECT. We recognise it from the
 * libssh error text and report a clean "disconnected by peer" rather than a
 * scary "SSH poll callback error: ...", so on_close/on_session_close reasons
 * read sensibly for ordinary logouts. */
static void session_failure_reason(ssh_session session, char *buf, size_t buflen) {
    if (session != NULL) {
        const char *err = ssh_get_error(session);
        if (err != NULL && strstr(err, "SSH_MSG_DISCONNECT") != NULL) {
            snprintf(buf, buflen, "disconnected by peer");
            return;
        }
    }
    format_session_error(session, "SSH poll callback error", buf, buflen);
}

static int session_has_pending_write(ssh_session session) {
    if (session == NULL)
        return 0;
    int pending = ssh_get_status(session) | ssh_get_poll_flags(session);
    return (pending & SSH_WRITE_PENDING) != 0;
}

static uint64_t next_pending_session_id = 1;

static uint64_t alloc_pending_session_id(void) {
    return __atomic_fetch_add(&next_pending_session_id, 1, __ATOMIC_RELAXED);
}

static void client_retire_channel(ssh_client_ctx *c, ssh_channel_ctx *ch) {
    if (c == NULL || ch == NULL)
        return;
    ACTON_STORE(ch, ch->next, c->retired_channels);
    ACTON_STORE(c, c->retired_channels, ch);
}

static void client_free_retired_channels(ssh_client_ctx *c) {
    if (c == NULL)
        return;
    ssh_channel_ctx *ch = c->retired_channels;
    c->retired_channels = NULL;
    while (ch != NULL) {
        ssh_channel_ctx *next = ch->next;
        ch->next = NULL;
        acton_free(ch);
        ch = next;
    }
}

static void session_retire_channel(ssh_server_session_ctx *s, ssh_server_channel_ctx *ch) {
    if (s == NULL || ch == NULL)
        return;
    ACTON_STORE(ch, ch->next, s->retired_channels);
    ACTON_STORE(s, s->retired_channels, ch);
}

static void session_free_retired_channels(ssh_server_session_ctx *s) {
    if (s == NULL)
        return;
    ssh_server_channel_ctx *ch = s->retired_channels;
    s->retired_channels = NULL;
    while (ch != NULL) {
        ssh_server_channel_ctx *next = ch->next;
        ch->next = NULL;
        acton_free(ch);
        ch = next;
    }
}

static void client_poll_close_cb(uv_handle_t *handle) {
    ssh_client_ctx *c = (ssh_client_ctx *)handle->data;
    if (c == NULL) {
        acton_free(handle);
        return;
    }
    if (c->poll == (uv_poll_t *)handle) {
        c->poll = NULL;
        c->poll_events = 0;
    }
    if (c->state == CLIENT_STATE_CLOSING) {
        client_finalize(c);
    }
    acton_free(handle);
}

static void client_timer_close_cb(uv_handle_t *handle) {
    ssh_client_ctx *c = (ssh_client_ctx *)handle->data;
    if (c == NULL) {
        acton_free(handle);
        return;
    }
    if ((uv_timer_t *)handle == c->connect_timer)
        c->connect_timer = NULL;
    if ((uv_timer_t *)handle == c->auth_timer)
        c->auth_timer = NULL;
    if ((uv_timer_t *)handle == c->keepalive_timer)
        c->keepalive_timer = NULL;
    if ((uv_timer_t *)handle == c->close_timer)
        c->close_timer = NULL;
    client_maybe_release(c);
    acton_free(handle);
}

static void server_poll_close_cb(uv_handle_t *handle) {
    ssh_server_ctx *s = (ssh_server_ctx *)handle->data;
    if (s == NULL) {
        acton_free(handle);
        return;
    }
    if (s->poll == (uv_poll_t *)handle)
        s->poll = NULL;
    if (s->state == SERVER_STATE_CLOSING) {
        server_finalize(s);
    }
    acton_free(handle);
}

static void session_poll_close_cb(uv_handle_t *handle) {
    ssh_server_session_ctx *s = (ssh_server_session_ctx *)handle->data;
    if (s == NULL) {
        acton_free(handle);
        return;
    }
    if (s->poll == (uv_poll_t *)handle) {
        s->poll = NULL;
        s->poll_events = 0;
    }
    if (s->state == SESSION_STATE_CLOSING) {
        session_finalize(s);
    }
    acton_free(handle);
}

static void session_timer_close_cb(uv_handle_t *handle) {
    ssh_server_session_ctx *s = (ssh_server_session_ctx *)handle->data;
    if (s == NULL) {
        acton_free(handle);
        return;
    }
    if ((uv_timer_t *)handle == s->attach_timer)
        s->attach_timer = NULL;
    if ((uv_timer_t *)handle == s->auth_timer)
        s->auth_timer = NULL;
    if ((uv_timer_t *)handle == s->keepalive_timer)
        s->keepalive_timer = NULL;
    if ((uv_timer_t *)handle == s->close_timer)
        s->close_timer = NULL;
    session_maybe_release(s);
    acton_free(handle);
}

static void client_maybe_release(ssh_client_ctx *c) {
    if (c == NULL || !c->close_finalized)
        return;
    if (c->poll != NULL || c->connect_timer != NULL ||
        c->auth_timer != NULL || c->keepalive_timer != NULL ||
        c->close_timer != NULL)
        return;
    if (c->close_reason != NULL) {
        acton_free(c->close_reason);
        c->close_reason = NULL;
    }
    acton_free(c);
}

static void server_maybe_release(ssh_server_ctx *s) {
    if (s == NULL || !s->close_finalized)
        return;
    if (s->poll != NULL || s->sessions != NULL)
        return;
    if (s->close_reason != NULL) {
        acton_free(s->close_reason);
        s->close_reason = NULL;
    }
    acton_free(s);
}

static void session_maybe_release(ssh_server_session_ctx *s) {
    if (s == NULL || !s->close_finalized)
        return;
    if (s->poll != NULL || s->attach_timer != NULL ||
        s->auth_timer != NULL || s->keepalive_timer != NULL ||
        s->close_timer != NULL)
        return;
    if (s->close_reason != NULL) {
        acton_free(s->close_reason);
        s->close_reason = NULL;
    }
    acton_free(s);
}

static int server_session_count(ssh_server_ctx *s) {
    int count = 0;
    if (s == NULL)
        return 0;
    ssh_server_session_ctx *sess = s->sessions;
    while (sess != NULL) {
        count++;
        sess = sess->next;
    }
    return count;
}

static int session_channel_count(ssh_server_session_ctx *s) {
    int count = 0;
    if (s == NULL)
        return 0;
    ssh_server_channel_ctx *ch = s->channels;
    while (ch != NULL) {
        count++;
        ch = ch->next;
    }
    return count;
}

static int server_session_limit_reached(ssh_server_ctx *s) {
    if (s == NULL || s->max_sessions <= 0)
        return 0;
    return server_session_count(s) >= s->max_sessions;
}

static int session_channel_limit_reached(ssh_server_session_ctx *s) {
    if (s == NULL || s->server == NULL || s->server->max_channels_per_session <= 0)
        return 0;
    return session_channel_count(s) >= s->server->max_channels_per_session;
}

// --- Client implementation

static B_BaseException client_error(client_err_t kind, const char *msg) {
    B_str s = actStrFromCStringCopy(msg);
    switch (kind) {
    case CLIENT_ERR_SSH:
        return (B_BaseException)sshQ_libQ_SshErrorG_new(s);
    case CLIENT_ERR_KEX:
        return (B_BaseException)sshQ_libQ_KeyExchangeErrorG_new(s);
    case CLIENT_ERR_HOSTKEY:
        return (B_BaseException)sshQ_libQ_HostKeyErrorG_new(s);
    case CLIENT_ERR_AUTH:
        return (B_BaseException)sshQ_libQ_AuthenticationErrorG_new(s);
    case CLIENT_ERR_OS:
    default:
        return (B_BaseException)B_OSErrorG_new(s);
    }
}

/* The kind of a failure that libssh reports for the session. Until the
 * server's SSH banner arrives the TCP connection is what failed; after it,
 * until the host key check, the key exchange. */
static client_err_t client_session_error(ssh_client_ctx *c) {
    if (c->state == CLIENT_STATE_INIT || c->state == CLIENT_STATE_CONNECTING) {
        if (c->session == NULL || ssh_get_serverbanner(c->session) == NULL)
            return CLIENT_ERR_OS;
        return CLIENT_ERR_KEX;
    }
    return CLIENT_ERR_SSH;
}

static void client_notify_connect(ssh_client_ctx *c, client_err_t kind, const char *err) {
    if (c == NULL)
        return;
    if (c->connect_notified)
        return;
    sshQ_libQ_Client actor = client_actor_ref(c);
    if (c->on_connect) {
        $action2 f = ($action2)c->on_connect;
        SSH_DELIVER(f, actor, err ? (B_value)client_error(kind, err) : B_None);
    }
    c->connect_notified = 1;
    if (err == NULL)
        c->connected_ok = 1;
}

static void client_notify_close(ssh_client_ctx *c, const char *reason) {
    if (c->close_notified)
        return;
    if (!c->connected_ok)
        return;
    sshQ_libQ_Client actor = client_actor_ref(c);
    if (c->on_close) {
        $action2 f = ($action2)c->on_close;
        SSH_DELIVER(f, actor, actStrFromCStringCopy(reason));
    }
    c->close_notified = 1;
}

/* Fail the client. Before it has connected, on_connect gets the exception of
 * kind with msg. */
static void client_fail(ssh_client_ctx *c, client_err_t kind, const char *msg) {
    if (c == NULL || c->state == CLIENT_STATE_CLOSED || c->state == CLIENT_STATE_ERROR)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("client fail: session=%p state=%d kind=%d msg=%s", (void *)c->session, (int)c->state, (int)kind, msg);
    c->state = CLIENT_STATE_ERROR;
    if (!c->connected_ok)
        client_notify_connect(c, kind, msg);
    client_close_internal(c, msg, 1);
}

static void channel_notify_open(ssh_channel_ctx *ch, const char *err) {
    if (ch->open_notified)
        return;
    sshQ_libQ_Channel actor = channel_actor_ref(ch);
    if (ch->on_open) {
        $action2 f = ($action2)ch->on_open;
        SSH_DELIVER(f, actor, err ? actStrFromCStringCopy(err) : B_None);
    }
    ch->open_notified = 1;
    if (err == NULL)
        ch->open_succeeded = 1;
}

static void channel_notify_close(ssh_channel_ctx *ch, const char *reason) {
    if (ch->close_notified)
        return;
    if (!ch->open_succeeded) {
        ch->close_notified = 1;
        return;
    }
    sshQ_libQ_Channel actor = channel_actor_ref(ch);
    if (ch->on_close) {
        $action2 f = ($action2)ch->on_close;
        SSH_DELIVER(f, actor, actStrFromCStringCopy(reason));
    }
    ch->close_notified = 1;
}

static void channel_notify_error(ssh_channel_ctx *ch, const char *msg) {
    if (ch->open_succeeded)
        channel_notify_close(ch, msg);
    else
        channel_notify_open(ch, msg);
}

static void channel_notify_write_progress(ssh_channel_ctx *ch) {
    if (ch->on_write_progress == NULL)
        return;
    sshQ_libQ_Channel actor = channel_actor_ref(ch);
    $action2 f = ($action2)ch->on_write_progress;
    SSH_DELIVER(f, actor, toB_int((long)ch->write_sent));
}

static void channel_notify_exit(ssh_channel_ctx *ch, int exit_status, B_str signal) {
    if (ch->exit_sent)
        return;
    sshQ_libQ_Channel actor = channel_actor_ref(ch);
    if (ch->on_exit) {
        $action3 f = ($action3)ch->on_exit;
        SSH_DELIVER(f, actor, toB_int(exit_status), signal);
    }
    ch->exit_sent = 1;
}

static int client_channel_data_cb(ssh_session session, ssh_channel channel, void *data,
                                  uint32_t len, int is_stderr, void *userdata) {
    ssh_channel_ctx *ch = (ssh_channel_ctx *)userdata;
    (void)session;
    (void)channel;
    if (ch == NULL || ch->state == CHAN_STATE_CLOSED || ch->state == CHAN_STATE_ERROR)
        return 0;
    if (len == 0)
        return 0;
    B_bytes out = actBytesFromCStringLengthCopy((const char *)data, len);
    sshQ_libQ_Channel actor = channel_actor_ref(ch);
    if (is_stderr) {
        if (ch->on_stderr) {
            $action2 f = ($action2)ch->on_stderr;
            SSH_DELIVER(f, actor, out);
        }
    } else {
        if (ch->on_stdout) {
            $action2 f = ($action2)ch->on_stdout;
            SSH_DELIVER(f, actor, out);
        }
    }
    return (int)len;
}

static void client_channel_eof_cb(ssh_session session, ssh_channel channel, void *userdata) {
    ssh_channel_ctx *ch = (ssh_channel_ctx *)userdata;
    (void)session;
    (void)channel;
    if (ch == NULL)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("client channel eof_cb: session=%p ch=%p", (void *)session, (void *)ch);
    sshQ_libQ_Channel actor = channel_actor_ref(ch);
    if (!ch->stdout_eof && ch->on_stdout) {
        $action2 f = ($action2)ch->on_stdout;
        SSH_DELIVER(f, actor, B_None);
        ch->stdout_eof = 1;
    }
    if (!ch->stderr_eof && ch->on_stderr) {
        $action2 f = ($action2)ch->on_stderr;
        SSH_DELIVER(f, actor, B_None);
        ch->stderr_eof = 1;
    }
}

static void client_channel_close_cb(ssh_session session, ssh_channel channel, void *userdata) {
    ssh_channel_ctx *ch = (ssh_channel_ctx *)userdata;
    (void)session;
    (void)channel;
    if (ch == NULL)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("client channel close_cb: session=%p ch=%p is_closed=%d", (void *)session, (void *)ch,
                      ch->channel ? ssh_channel_is_closed(ch->channel) : -1);
    ch->remote_close_seen = 1;
}

static int client_channel_write_wontblock_cb(ssh_session session, ssh_channel channel,
                                             uint32_t bytes, void *userdata) {
    ssh_channel_ctx *ch = (ssh_channel_ctx *)userdata;
    (void)session;
    (void)channel;
    if (ch == NULL || ch->state == CHAN_STATE_CLOSED || ch->state == CHAN_STATE_ERROR)
        return 0;
    ch->write_wontblock = bytes > 0 ? 1 : 0;
    if (ssh_debug_enabled) {
        ssh_debug_log("client channel write_wontblock: bytes=%u ch=%p", bytes, (void *)ch);
    }
    return 0;
}

static int client_channel_setup_callbacks(ssh_channel_ctx *ch) {
    if (ch == NULL || ch->channel == NULL)
        return SSH_ERROR;
    if (ch->callbacks != NULL)
        return SSH_OK;
    struct ssh_channel_callbacks_struct *cb = acton_calloc(1, sizeof(*cb));
    ssh_callbacks_init(cb);
    cb->userdata = ch;
    cb->channel_data_function = client_channel_data_cb;
    cb->channel_eof_function = client_channel_eof_cb;
    cb->channel_close_function = client_channel_close_cb;
    cb->channel_write_wontblock_function = client_channel_write_wontblock_cb;
    if (ssh_add_channel_callbacks(ch->channel, cb) != SSH_OK) {
        acton_free(cb);
        return SSH_ERROR;
    }
    ACTON_STORE(ch, ch->callbacks, cb);
    return SSH_OK;
}

static void channel_notify_eof(ssh_channel_ctx *ch) {
    if (ch->channel == NULL)
        return;
    if (ssh_channel_is_eof(ch->channel)) {
        sshQ_libQ_Channel actor = channel_actor_ref(ch);
        if (!ch->stdout_eof && ch->on_stdout) {
            $action2 f = ($action2)ch->on_stdout;
            SSH_DELIVER(f, actor, B_None);
            ch->stdout_eof = 1;
        }
        if (!ch->stderr_eof && ch->on_stderr) {
            $action2 f = ($action2)ch->on_stderr;
            SSH_DELIVER(f, actor, B_None);
            ch->stderr_eof = 1;
        }
    }
}

static void channel_finalize(ssh_client_ctx *c, ssh_channel_ctx *ch) {
    if (ssh_debug_enabled)
        ssh_debug_log("client channel finalize: session=%p ch=%p state=%d remote_close=%d", c ? (void *)c->session : NULL, (void *)ch, (int)ch->state, ch->remote_close_seen);
    int exit_status = -1;
    B_str exit_signal = B_None;
    sshQ_libQ_Channel actor = channel_actor_ref(ch);

    while (ch->write_head != NULL) {
        write_chunk_t *chunk = ch->write_head;
        ACTON_STORE(ch, ch->write_head, chunk->next);
        acton_free(chunk);
    }
    ch->write_tail = NULL;
    ch->write_buffered = 0;
    if (ch->pending_req != CHAN_REQ_NONE) {
        ch->pending_req = CHAN_REQ_NONE;
        channel_notify_error(ch, "SSH channel request failed: channel closed");
    }
    if (ch->channel != NULL) {
        if (ssh_channel_is_closed(ch->channel)) {
            uint32_t exit_code = 0;
            char *signal = NULL;
            int core_dumped = 0;
            int rc = ssh_channel_get_exit_state(ch->channel, &exit_code, &signal, &core_dumped);
            if (rc == SSH_OK) {
                exit_status = (int)exit_code;
                if (signal != NULL)
                    exit_signal = actStrFromCStringCopy(signal);
            }
            if (signal)
                ssh_string_free_char(signal);
            (void)core_dumped;
        }
        if (ch->callbacks) {
            ssh_remove_channel_callbacks(ch->channel, ch->callbacks);
            acton_free(ch->callbacks);
            ch->callbacks = NULL;
        }
        ssh_channel_free(ch->channel);
        ch->channel = NULL;
    }
    ch->state = CHAN_STATE_CLOSED;
    if (actor)
        actor->_channel_id = NULL;

    /* Teardown callback ordering contract: on_exit first, then stream EOFs,
     * then on_close. RunCommand and similar consumers depend on this. */
    channel_notify_exit(ch, exit_status, exit_signal);
    if (!ch->stdout_eof && ch->on_stdout) {
        $action2 f = ($action2)ch->on_stdout;
        SSH_DELIVER(f, actor, B_None);
        ch->stdout_eof = 1;
    }
    if (!ch->stderr_eof && ch->on_stderr) {
        $action2 f = ($action2)ch->on_stderr;
        SSH_DELIVER(f, actor, B_None);
        ch->stderr_eof = 1;
    }
    channel_notify_close(ch, "closed");
    ch->actor = NULL;
    /* ch stays on c->retired_channels until the client finalizes. Nothing
     * is delivered after this point, so drop the callbacks: each refers to
     * the consumer that created the channel (RunCommand, ScpPut, ...), which
     * would otherwise stay alive as long as the client. */
    ch->on_open = NULL;
    ch->on_close = NULL;
    ch->on_stdout = NULL;
    ch->on_stderr = NULL;
    ch->on_exit = NULL;
    ch->on_write_progress = NULL;
    (void)c;
}

static int channel_remote_closed(ssh_channel_ctx *ch) {
    return ch->channel != NULL && ch->remote_close_seen &&
           ssh_channel_is_closed(ch->channel);
}

static void channel_fail(ssh_client_ctx *c, ssh_channel_ctx *ch, const char *msg) {
    if (ch->state == CHAN_STATE_ERROR || ch->state == CHAN_STATE_CLOSED)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("client channel fail: session=%p ch=%p state=%d msg=%s", c ? (void *)c->session : NULL, (void *)ch, (int)ch->state, msg);
    ch->state = CHAN_STATE_ERROR;
    channel_notify_error(ch, msg);
    if (ch->channel) {
        ssh_channel_close(ch->channel);
    }
    channel_finalize(c, ch);
}

static int channel_queue_write(ssh_client_ctx *c, ssh_channel_ctx *ch, B_bytes data) {
    if (c->max_write_buffer > 0 && data != NULL &&
        ch->write_buffered + (size_t)data->nbytes > (size_t)c->max_write_buffer) {
        return -1;
    }
    // The writes read the bytes in one run, so a node is flattened once here
    B_bytes flat = data != NULL ? actBytesFlat(data) : NULL;
    write_chunk_t *chunk = acton_calloc(1, sizeof(write_chunk_t));
    chunk->data = flat;
    chunk->offset = 0;
    chunk->next = NULL;
    write_chunk_t *tail = ch->write_tail;
    if (tail) {
        ACTON_STORE(tail, tail->next, chunk);
    } else {
        ACTON_STORE(ch, ch->write_head, chunk);
    }
    ACTON_STORE(ch, ch->write_tail, chunk);
    if (data != NULL)
        ch->write_buffered += (size_t)data->nbytes;
    return 0;
}

static void channel_try_write(ssh_client_ctx *c, ssh_channel_ctx *ch) {
    while (ch->write_head != NULL) {
        write_chunk_t *chunk = ch->write_head;
        if (chunk->data->nbytes == chunk->offset) {
            ACTON_STORE(ch, ch->write_head, chunk->next);
            acton_free(chunk);
            if (ch->write_head == NULL)
                ch->write_tail = NULL;
            continue;
        }
        if (!ch->write_wontblock || session_has_pending_write(c->session))
            return;

        size_t remaining = chunk->data->nbytes - chunk->offset;
        if (remaining > SSH_WRITE_CALL_MAX)
            remaining = SSH_WRITE_CALL_MAX;
        int rc = ssh_channel_write(ch->channel, chunk->data->bytes + chunk->offset, (uint32_t)remaining);
        if (rc > 0) {
            chunk->offset += (size_t)rc;
            ch->write_sent += (size_t)rc;
            if (ch->write_buffered >= (size_t)rc)
                ch->write_buffered -= (size_t)rc;
            else
                ch->write_buffered = 0;
            if (chunk->offset >= chunk->data->nbytes) {
                ACTON_STORE(ch, ch->write_head, chunk->next);
                acton_free(chunk);
                if (ch->write_head == NULL)
                    ch->write_tail = NULL;
            }
        } else if (rc == 0 || rc == SSH_AGAIN) {
            /* Channel window or socket full; wait for write_wontblock or poll. */
            ch->write_wontblock = 0;
            c->write_ready = 0;
            return;
        } else {
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "SSH channel write error: %s", ssh_get_error(c->session));
            channel_fail(c, ch, errmsg);
            return;
        }
    }
}

static void channel_drive(ssh_client_ctx *c, ssh_channel_ctx *ch) {
    if (ch->state == CHAN_STATE_CLOSED || ch->state == CHAN_STATE_ERROR)
        return;

    /* Fast path: the peer fully closed the channel and we have no request
     * in flight - finalize now (delivers exit status / EOFs / close in
     * order). When a request IS in flight we must fall through into the
     * state machine first: its reply may already sit processed in libssh
     * (request_state ACCEPTED/DENIED, everything up to the peer's close can
     * arrive in one packet batch) and the request call below collects it.
     * Only if the request comes back SSH_AGAIN on a remotely-closed channel
     * is the reply provably never coming (the peer sends nothing after
     * CHANNEL_CLOSE) - that case is failed in the AGAIN branches below,
     * which also breaks the otherwise-deadly cycle where a forever-pending
     * request early-returns out of every drive, the finalize check at the
     * bottom is never reached, and both sides wait on each other forever. */
    if (channel_remote_closed(ch) &&
        ch->pending_req == CHAN_REQ_NONE && !(ch->pty_pending && !ch->pty_done)) {
        channel_finalize(c, ch);
        return;
    }

    if (ch->state == CHAN_STATE_INIT) {
        ch->channel = ssh_channel_new(c->session);
        if (ch->channel == NULL) {
            channel_fail(c, ch, "Failed to create SSH channel");
            return;
        }
        if (client_channel_setup_callbacks(ch) != SSH_OK) {
            channel_fail(c, ch, "Failed to set SSH channel callbacks");
            return;
        }
        ch->state = CHAN_STATE_OPENING;
    }

    if (ch->state == CHAN_STATE_OPENING) {
        int rc = ssh_channel_open_session(ch->channel);
        if (ssh_debug_enabled && rc != SSH_AGAIN)
            ssh_debug_log("client channel open rc=%d session=%p ch=%p", rc, (void *)c->session, (void *)ch);
        if (rc == SSH_OK) {
            ch->state = CHAN_STATE_OPEN;
            channel_notify_open(ch, NULL);
        } else if (rc == SSH_AGAIN) {
            c->write_ready = 0;
            return;
        } else {
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "Failed to open SSH channel: %s", ssh_get_error(c->session));
            channel_fail(c, ch, errmsg);
            return;
        }
    }

    if (ch->state == CHAN_STATE_OPEN || ch->state == CHAN_STATE_RUNNING) {
        if (ch->pty_pending && !ch->pty_done) {
            char *term = NULL;
            if (ch->term != NULL) {
                char errmsg[256] = {0};
                term = str_to_cstring(ch->term, "terminal type", errmsg, sizeof(errmsg));
                if (term == NULL) {
                    channel_fail(c, ch, errmsg);
                    return;
                }
            }
            int rc = ssh_channel_request_pty_size(ch->channel, term != NULL ? term : "xterm-256color",
                                                  ch->cols, ch->rows);
            free(term);
            if (rc == SSH_OK) {
                ch->pty_done = 1;
            } else if (rc == SSH_AGAIN) {
                c->write_ready = 0;
                if (channel_remote_closed(ch))
                    channel_fail(c, ch, "SSH channel closed by peer");
                return;
            } else {
                char errmsg[256] = {0};
                snprintf(errmsg, sizeof(errmsg), "Failed to request PTY: %s", ssh_get_error(c->session));
                channel_fail(c, ch, errmsg);
                return;
            }
        }

        if (ch->pending_req != CHAN_REQ_NONE) {
            int rc = SSH_ERROR;
            if (ch->pending_req == CHAN_REQ_SHELL) {
                if (ssh_debug_enabled)
                    ssh_debug_log("shell req: session=%p blocking=%d", (void *)c->session, ssh_is_blocking(c->session));
                rc = ssh_channel_request_shell(ch->channel);
            } else if (ch->pending_req == CHAN_REQ_EXEC) {
                char errmsg[256] = {0};
                char *cmd = str_to_cstring(ch->exec_cmd, "command", errmsg, sizeof(errmsg));
                if (cmd == NULL) {
                    channel_fail(c, ch, errmsg);
                    return;
                }
                rc = ssh_channel_request_exec(ch->channel, cmd);
                free(cmd);
            } else if (ch->pending_req == CHAN_REQ_SUBSYSTEM) {
                char errmsg[256] = {0};
                char *name = str_to_cstring(ch->subsystem, "subsystem name", errmsg, sizeof(errmsg));
                if (name == NULL) {
                    channel_fail(c, ch, errmsg);
                    return;
                }
                rc = ssh_channel_request_subsystem(ch->channel, name);
                free(name);
            }

            if (rc == SSH_OK) {
                ch->pending_req = CHAN_REQ_NONE;
                ch->req_submitted = 0;
                ch->state = CHAN_STATE_RUNNING;
            } else if (rc == SSH_AGAIN) {
                /* The request is packed into libssh's out buffer on the first
                 * call (flushing is covered by SSH_WRITE_PENDING); from here
                 * on we are waiting for the peer's reply, which arrives via
                 * readable events. It must NOT count as a write need or the
                 * always-writable socket turns the poll loop into a hot spin
                 * (and the spin starves the very actor that would reply). */
                ch->req_submitted = 1;
                c->write_ready = 0;
                /* The request call processes inbound packets internally; the
                 * peer may have closed the channel during it, in which case
                 * the reply will never come. */
                if (channel_remote_closed(ch))
                    channel_fail(c, ch, "SSH channel closed by peer");
                return;
            } else {
                char errmsg[256] = {0};
                snprintf(errmsg, sizeof(errmsg), "SSH channel request failed: %s", ssh_get_error(c->session));
                channel_fail(c, ch, errmsg);
                return;
            }
        }
    }

    if (ch->state == CHAN_STATE_OPEN || ch->state == CHAN_STATE_RUNNING) {
        /* window-change asks for no reply, but libssh sends it as a channel
         * request, which waits for the reply of a request still in flight.
         * So it goes out only when the shell runs. */
        if (ch->resize_pending && ch->state == CHAN_STATE_RUNNING) {
            ch->resize_pending = 0;
            if (ch->pty_done && ssh_channel_change_pty_size(ch->channel, ch->cols, ch->rows) == SSH_ERROR) {
                char errmsg[256] = {0};
                snprintf(errmsg, sizeof(errmsg), "Failed to change PTY size: %s", ssh_get_error(c->session));
                channel_fail(c, ch, errmsg);
                return;
            }
        }

        if (ch->write_head != NULL) {
            size_t sent = ch->write_sent;
            channel_try_write(c, ch);
            if (ch->state == CHAN_STATE_ERROR)
                return;
            /* One report per pass, however many writes the pass made. */
            if (ch->write_sent != sent)
                channel_notify_write_progress(ch);
        }

        if (ch->send_eof && !ch->eof_sent && ch->write_head == NULL &&
            !session_has_pending_write(c->session)) {
            int rc = ssh_channel_send_eof(ch->channel);
            if (rc == SSH_OK) {
                ch->eof_sent = 1;
            } else if (rc == SSH_AGAIN) {
                c->write_ready = 0;
                return;
            } else {
                char errmsg[256] = {0};
                snprintf(errmsg, sizeof(errmsg), "Failed to send EOF: %s", ssh_get_error(c->session));
                channel_fail(c, ch, errmsg);
                return;
            }
        }

        if (ch->close_requested && !ch->close_sent && ch->write_head == NULL &&
            (!ch->send_eof || ch->eof_sent) &&
            !session_has_pending_write(c->session)) {
            int rc = ssh_channel_close(ch->channel);
            if (rc == SSH_OK) {
                ch->close_sent = 1;
                ch->state = CHAN_STATE_CLOSING;
            } else if (rc == SSH_AGAIN) {
                c->write_ready = 0;
                return;
            } else {
                char errmsg[256] = {0};
                snprintf(errmsg, sizeof(errmsg), "Failed to close channel: %s", ssh_get_error(c->session));
                channel_fail(c, ch, errmsg);
                return;
            }
        }
    }

    if (ch->channel != NULL && ch->remote_close_seen &&
        ssh_channel_is_closed(ch->channel)) {
        channel_finalize(c, ch);
    }
}

static void client_drive_channels(ssh_client_ctx *c) {
    ssh_channel_ctx *prev = NULL;
    ssh_channel_ctx *ch = c->channels;
    while (ch != NULL) {
        ssh_channel_ctx *next = ch->next;
        channel_drive(c, ch);
        if (ch->state == CHAN_STATE_CLOSED || ch->state == CHAN_STATE_ERROR) {
            if (prev != NULL) {
                ACTON_STORE(prev, prev->next, next);
            } else {
                ACTON_STORE(c, c->channels, next);
            }
            client_retire_channel(c, ch);
        } else {
            prev = ch;
        }
        ch = next;
    }
}

static int client_get_hostkey_info(ssh_client_ctx *c, B_str *key_type_out, B_str *fingerprint_out) {
    ssh_key key = NULL;
    unsigned char *hash = NULL;
    size_t hash_len = 0;
    char *fingerprint = NULL;

    int rc = ssh_get_server_publickey(c->session, &key);
    if (rc != SSH_OK || key == NULL)
        return -1;

    enum ssh_keytypes_e key_type = ssh_key_type(key);
    const char *key_type_str = ssh_key_type_to_char(key_type);

    rc = ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &hash_len);
    if (rc != SSH_OK) {
        ssh_key_free(key);
        return -1;
    }

    fingerprint = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, hash_len);

    if (key_type_out)
        *key_type_out = actStrFromCString(key_type_str ? key_type_str : "");
    if (fingerprint_out)
        *fingerprint_out = actStrFromCStringCopy(fingerprint ? fingerprint : "");

    ssh_clean_pubkey_hash(&hash);
    ssh_key_free(key);
    if (fingerprint)
        ssh_string_free_char(fingerprint);

    return 0;
}

static char *bytes_to_cstring(B_bytes data) {
    if (data == NULL)
        return NULL;
    char *copy = malloc((size_t)data->nbytes + 1);
    if (copy == NULL)
        return NULL;
    actBytesCopyTo((unsigned char *)copy, data);
    copy[data->nbytes] = '\0';
    return copy;
}

static void clear_and_free(char *data, size_t len) {
    if (data == NULL)
        return;
    volatile unsigned char *p = (volatile unsigned char *)data;
    while (len-- > 0)
        *p++ = 0;
    free(data);
}

static int private_key_attach_certificate(ssh_key private_key,
                                          B_bytes certificate,
                                          char *errmsg,
                                          size_t errlen) {
    if (certificate == NULL)
        return SSH_OK;

    char *line = bytes_to_cstring(certificate);
    if (line == NULL) {
        snprintf(errmsg, errlen, "Unable to copy SSH certificate material");
        return SSH_ERROR;
    }

    char *algorithm = line;
    while (*algorithm == ' ' || *algorithm == '\t')
        algorithm++;
    char *algorithm_end = algorithm;
    while (*algorithm_end != '\0' && *algorithm_end != ' ' && *algorithm_end != '\t')
        algorithm_end++;
    if (*algorithm_end == '\0') {
        free(line);
        snprintf(errmsg, errlen, "SSH certificate must be an OpenSSH public key line");
        return SSH_ERROR;
    }
    *algorithm_end++ = '\0';
    while (*algorithm_end == ' ' || *algorithm_end == '\t')
        algorithm_end++;
    char *encoded = algorithm_end;
    while (*algorithm_end != '\0' && *algorithm_end != ' ' &&
           *algorithm_end != '\t' && *algorithm_end != '\r' && *algorithm_end != '\n')
        algorithm_end++;
    *algorithm_end = '\0';

    enum ssh_keytypes_e type = ssh_key_type_from_name(algorithm);
    ssh_key cert_key = NULL;
    int rc = SSH_ERROR;
    if (type != SSH_KEYTYPE_UNKNOWN && encoded[0] != '\0')
        rc = ssh_pki_import_cert_base64(encoded, type, &cert_key);
    if (rc == SSH_OK && cert_key != NULL)
        rc = ssh_pki_copy_cert_to_privkey(cert_key, private_key);

    ssh_key_free(cert_key);
    free(line);
    if (rc != SSH_OK) {
        snprintf(errmsg, errlen, "Failed to import SSH certificate material");
        return SSH_ERROR;
    }
    return SSH_OK;
}

static int import_private_key(sshQ_libQ_PrivateKey key_value,
                              ssh_key *key_out,
                              char *errmsg,
                              size_t errlen) {
    if (key_value == NULL || key_value->material == NULL ||
        key_value->material->nbytes == 0) {
        snprintf(errmsg, errlen, "SSH private key material is empty");
        return SSH_ERROR;
    }

    B_bytes material = key_value->material;
    char *encoded = bytes_to_cstring(material);
    if (encoded == NULL) {
        snprintf(errmsg, errlen, "Unable to copy SSH private key material");
        return SSH_ERROR;
    }
    char *passphrase = NULL;
    if (key_value->passphrase != NULL) {
        passphrase = str_to_cstring(key_value->passphrase, "private key passphrase", errmsg, errlen);
        if (passphrase == NULL) {
            clear_and_free(encoded, (size_t)material->nbytes + 1);
            return SSH_ERROR;
        }
    }
    ssh_key key = NULL;
    int rc = ssh_pki_import_privkey_base64(encoded, passphrase, NULL, NULL, &key);
    clear_and_free(encoded, (size_t)material->nbytes + 1);
    if (passphrase != NULL)
        clear_and_free(passphrase, (size_t)key_value->passphrase->nbytes + 1);
    if (rc != SSH_OK || key == NULL) {
        ssh_key_free(key);
        snprintf(errmsg, errlen, "Failed to import SSH private key material");
        return SSH_ERROR;
    }

    rc = private_key_attach_certificate(key, key_value->certificate, errmsg, errlen);
    if (rc != SSH_OK) {
        ssh_key_free(key);
        return SSH_ERROR;
    }
    *key_out = key;
    return SSH_OK;
}

static int session_set_algorithm(ssh_session session,
                                 enum ssh_options_e option,
                                 B_str algorithms,
                                 const char *label,
                                 char *errmsg,
                                 size_t errlen) {
    if (algorithms == NULL)
        return SSH_OK;
    char *list = str_to_cstring(algorithms, label, errmsg, errlen);
    if (list == NULL)
        return SSH_ERROR;
    int rc = ssh_options_set(session, option, list);
    free(list);
    if (rc == SSH_OK)
        return SSH_OK;
    snprintf(errmsg, errlen, "Failed to set SSH %s: %s",
             label, ssh_get_error(session));
    return SSH_ERROR;
}

static int bind_set_algorithm(ssh_bind bind,
                              enum ssh_bind_options_e option,
                              B_str algorithms,
                              const char *label,
                              char *errmsg,
                              size_t errlen) {
    if (algorithms == NULL)
        return SSH_OK;
    char *list = str_to_cstring(algorithms, label, errmsg, errlen);
    if (list == NULL)
        return SSH_ERROR;
    int rc = ssh_bind_options_set(bind, option, list);
    free(list);
    if (rc == SSH_OK)
        return SSH_OK;
    snprintf(errmsg, errlen, "Failed to set SSH server %s: %s",
             label, ssh_get_error(bind));
    return SSH_ERROR;
}

static int apply_client_transport(ssh_session session,
                                  sshQ_libQ_Client actor,
                                  char *errmsg,
                                  size_t errlen) {
    if (session_set_algorithm(session, SSH_OPTIONS_CIPHERS_C_S,
                              actor->_ciphers, "client-to-server ciphers",
                              errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_CIPHERS_S_C,
                              actor->_ciphers, "server-to-client ciphers",
                              errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_HMAC_C_S,
                              actor->_macs, "client-to-server MACs",
                              errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_HMAC_S_C,
                              actor->_macs, "server-to-client MACs",
                              errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_KEY_EXCHANGE,
                              actor->_key_exchanges, "key exchanges",
                              errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_HOSTKEYS,
                              actor->_host_key_algorithms, "host key algorithms",
                              errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_PUBLICKEY_ACCEPTED_TYPES,
                              actor->_public_key_algorithms,
                              "public key algorithms", errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_COMPRESSION_C_S,
                              actor->_compression_algorithms,
                              "client-to-server compression algorithms",
                              errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_COMPRESSION_S_C,
                              actor->_compression_algorithms,
                              "server-to-client compression algorithms",
                              errmsg, errlen) != SSH_OK) {
        return SSH_ERROR;
    }

    if (actor->_compression_level > 0) {
        int level = (int)actor->_compression_level;
        if (ssh_options_set(session, SSH_OPTIONS_COMPRESSION_LEVEL, &level) != SSH_OK) {
            snprintf(errmsg, errlen, "Failed to set SSH compression level: %s",
                     ssh_get_error(session));
            return SSH_ERROR;
        }
    }
    if (actor->_rekey_after_bytes >= 0) {
        uint64_t bytes = (uint64_t)actor->_rekey_after_bytes;
        if (ssh_options_set(session, SSH_OPTIONS_REKEY_DATA, &bytes) != SSH_OK) {
            snprintf(errmsg, errlen, "Failed to set SSH rekey byte limit: %s",
                     ssh_get_error(session));
            return SSH_ERROR;
        }
    }
    if (actor->_rekey_after_seconds >= 0) {
        uint32_t seconds = (uint32_t)actor->_rekey_after_seconds;
        if (ssh_options_set(session, SSH_OPTIONS_REKEY_TIME, &seconds) != SSH_OK) {
            snprintf(errmsg, errlen, "Failed to set SSH rekey time limit: %s",
                     ssh_get_error(session));
            return SSH_ERROR;
        }
    }
    if (actor->_minimum_rsa_bits >= 0) {
        int bits = (int)actor->_minimum_rsa_bits;
        if (ssh_options_set(session, SSH_OPTIONS_RSA_MIN_SIZE, &bits) != SSH_OK) {
            snprintf(errmsg, errlen, "Failed to set SSH minimum RSA size: %s",
                     ssh_get_error(session));
            return SSH_ERROR;
        }
    }
    return SSH_OK;
}

static int apply_server_bind_transport(ssh_bind bind,
                                       sshQ_libQ_Server actor,
                                       char *errmsg,
                                       size_t errlen) {
    if (bind_set_algorithm(bind, SSH_BIND_OPTIONS_CIPHERS_C_S,
                           actor->_ciphers, "client-to-server ciphers",
                           errmsg, errlen) != SSH_OK ||
        bind_set_algorithm(bind, SSH_BIND_OPTIONS_CIPHERS_S_C,
                           actor->_ciphers, "server-to-client ciphers",
                           errmsg, errlen) != SSH_OK ||
        bind_set_algorithm(bind, SSH_BIND_OPTIONS_HMAC_C_S,
                           actor->_macs, "client-to-server MACs",
                           errmsg, errlen) != SSH_OK ||
        bind_set_algorithm(bind, SSH_BIND_OPTIONS_HMAC_S_C,
                           actor->_macs, "server-to-client MACs",
                           errmsg, errlen) != SSH_OK ||
        bind_set_algorithm(bind, SSH_BIND_OPTIONS_KEY_EXCHANGE,
                           actor->_key_exchanges, "key exchanges",
                           errmsg, errlen) != SSH_OK ||
        bind_set_algorithm(bind, SSH_BIND_OPTIONS_HOSTKEY_ALGORITHMS,
                           actor->_host_key_algorithms, "host key algorithms",
                           errmsg, errlen) != SSH_OK ||
        bind_set_algorithm(bind, SSH_BIND_OPTIONS_PUBKEY_ACCEPTED_KEY_TYPES,
                           actor->_public_key_algorithms,
                           "public key algorithms", errmsg, errlen) != SSH_OK) {
        return SSH_ERROR;
    }

    if (actor->_minimum_rsa_bits >= 0) {
        int bits = (int)actor->_minimum_rsa_bits;
        if (ssh_bind_options_set(bind, SSH_BIND_OPTIONS_RSA_MIN_SIZE, &bits) != SSH_OK) {
            snprintf(errmsg, errlen, "Failed to set SSH server minimum RSA size: %s",
                     ssh_get_error(bind));
            return SSH_ERROR;
        }
    }
    return SSH_OK;
}

static int apply_server_session_transport(ssh_session session,
                                          sshQ_libQ_Server actor,
                                          char *errmsg,
                                          size_t errlen) {
    if (session_set_algorithm(session, SSH_OPTIONS_COMPRESSION_C_S,
                              actor->_compression_algorithms,
                              "client-to-server compression algorithms",
                              errmsg, errlen) != SSH_OK ||
        session_set_algorithm(session, SSH_OPTIONS_COMPRESSION_S_C,
                              actor->_compression_algorithms,
                              "server-to-client compression algorithms",
                              errmsg, errlen) != SSH_OK) {
        return SSH_ERROR;
    }

    if (actor->_compression_level > 0) {
        int level = (int)actor->_compression_level;
        if (ssh_options_set(session, SSH_OPTIONS_COMPRESSION_LEVEL, &level) != SSH_OK) {
            snprintf(errmsg, errlen, "Failed to set SSH server compression level: %s",
                     ssh_get_error(session));
            return SSH_ERROR;
        }
    }
    if (actor->_rekey_after_bytes >= 0) {
        uint64_t bytes = (uint64_t)actor->_rekey_after_bytes;
        if (ssh_options_set(session, SSH_OPTIONS_REKEY_DATA, &bytes) != SSH_OK) {
            snprintf(errmsg, errlen, "Failed to set SSH server rekey byte limit: %s",
                     ssh_get_error(session));
            return SSH_ERROR;
        }
    }
    if (actor->_rekey_after_seconds >= 0) {
        uint32_t seconds = (uint32_t)actor->_rekey_after_seconds;
        if (ssh_options_set(session, SSH_OPTIONS_REKEY_TIME, &seconds) != SSH_OK) {
            snprintf(errmsg, errlen, "Failed to set SSH server rekey time limit: %s",
                     ssh_get_error(session));
            return SSH_ERROR;
        }
    }
    return SSH_OK;
}

static enum ssh_known_hosts_e client_known_hosts_state(ssh_client_ctx *c,
                                                        B_bytes known_hosts) {
    ssh_key server_key = NULL;
    if (ssh_get_server_publickey(c->session, &server_key) != SSH_OK || server_key == NULL)
        return SSH_KNOWN_HOSTS_ERROR;

    sshQ_libQ_Client actor = client_actor_ref(c);
    char errmsg[256] = {0};
    char *host = actor != NULL ? str_to_cstring(actor->_host, "host", errmsg, sizeof(errmsg)) : NULL;
    if (host == NULL) {
        ssh_key_free(server_key);
        return SSH_KNOWN_HOSTS_ERROR;
    }

    char *lookup = NULL;
    if (actor->port == 22) {
        lookup = strdup(host);
    } else {
        size_t lookup_len = strlen(host) + 32;
        lookup = malloc(lookup_len);
        if (lookup != NULL)
            snprintf(lookup, lookup_len, "[%s]:%u", host, (unsigned int)actor->port);
    }
    free(host);
    if (lookup == NULL) {
        ssh_key_free(server_key);
        return SSH_KNOWN_HOSTS_ERROR;
    }
    /* libssh's match_hostname() requires the host in all lowercase; it
     * lowercases only the known_hosts pattern side. */
    for (char *lc = lookup; *lc != '\0'; lc++)
        *lc = (char)tolower((unsigned char)*lc);

    /* The lines are read from one run of the bytes, a malloc'd copy for a
     * node, made without raising since this runs in the client's event
     * callbacks */
    const unsigned char *kh = known_hosts->bytes;
    unsigned char *kh_copy = NULL;
    if (kh == NULL) {
        kh_copy = malloc((size_t)known_hosts->nbytes);
        if (kh_copy == NULL) {
            free(lookup);
            ssh_key_free(server_key);
            return SSH_KNOWN_HOSTS_ERROR;
        }
        actBytesCopyTo(kh_copy, known_hosts);
        kh = kh_copy;
    }

    enum ssh_known_hosts_e found = SSH_KNOWN_HOSTS_UNKNOWN;
    size_t offset = 0;
    while (offset < (size_t)known_hosts->nbytes) {
        size_t end = offset;
        while (end < (size_t)known_hosts->nbytes && kh[end] != '\n')
            end++;
        size_t len = end - offset;
        if (len > 0 && kh[offset + len - 1] == '\r')
            len--;

        size_t first = 0;
        while (first < len && (kh[offset + first] == ' ' ||
                               kh[offset + first] == '\t'))
            first++;
        /* Skip @cert-authority / @revoked marker lines like libssh does
         * ("we do not completely support them anyway", knownhosts.c); a
         * marker's hostname pattern could otherwise never match, so this
         * makes the ignore explicit rather than coincidental. */
        if (first < len && kh[offset + first] != '#' &&
            kh[offset + first] != '@') {
            char *line = malloc(len - first + 1);
            if (line == NULL) {
                found = SSH_KNOWN_HOSTS_ERROR;
                break;
            }
            memcpy(line, kh + offset + first, len - first);
            line[len - first] = '\0';

            struct ssh_knownhosts_entry *entry = NULL;
            int rc = ssh_known_hosts_parse_line(lookup, line, &entry);
            free(line);
            if (rc == SSH_OK && entry != NULL) {
                int cmp = ssh_key_cmp(server_key, entry->publickey, SSH_KEY_CMP_PUBLIC);
                if (cmp == 0) {
                    ssh_knownhosts_entry_free(entry);
                    found = SSH_KNOWN_HOSTS_OK;
                    break;
                }
                if (ssh_key_type(server_key) == ssh_key_type(entry->publickey)) {
                    found = SSH_KNOWN_HOSTS_CHANGED;
                } else if (found != SSH_KNOWN_HOSTS_CHANGED) {
                    found = SSH_KNOWN_HOSTS_OTHER;
                }
                ssh_knownhosts_entry_free(entry);
            } else if (rc == SSH_ERROR) {
                SSH_KNOWNHOSTS_ENTRY_FREE(entry);
                found = SSH_KNOWN_HOSTS_ERROR;
                break;
            }
        }
        offset = end < (size_t)known_hosts->nbytes ? end + 1 : end;
    }

    free(kh_copy);
    free(lookup);
    ssh_key_free(server_key);
    return found;
}

/* Returns 0 = hostkey OK (continue to auth), 1 = waiting for app verdict,
 * -1 = failed (client already failed). */
static int client_check_hostkey(ssh_client_ctx *c) {
    enum ssh_known_hosts_e state = SSH_KNOWN_HOSTS_UNKNOWN;
    sshQ_libQ_Client actor = client_actor_ref(c);

    if (actor != NULL && actor->_known_hosts != NULL) {
        state = client_known_hosts_state(c, actor->_known_hosts);
        if (state == SSH_KNOWN_HOSTS_OK)
            return 0;

        if (state == SSH_KNOWN_HOSTS_ERROR) {
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "Unable to parse or check SSH known_hosts data");
            client_fail(c, CLIENT_ERR_HOSTKEY, errmsg);
            return -1;
        }
    }

    c->hostkey_state = state;

    if (!c->on_hostkey) {
        char errmsg[256] = {0};
        snprintf(errmsg, sizeof(errmsg), "Host key not accepted (%s)", hostkey_state_str(state));
        client_fail(c, CLIENT_ERR_HOSTKEY, errmsg);
        return -1;
    }

    B_str key_type = actStrFromCString("");
    B_str fingerprint = actStrFromCString("");
    if (client_get_hostkey_info(c, &key_type, &fingerprint) != 0) {
        key_type = actStrFromCString("");
        fingerprint = actStrFromCString("");
    }

    sshQ_libQ_HostKeyInfo info = sshQ_libQ_HostKeyInfoG_new(key_type, fingerprint);
    $action3 f = ($action3)c->on_hostkey;
    SSH_DELIVER(f, actor, actStrFromCString(hostkey_state_str(state)), info);
    return 1;
}

/* One authentication step. Tries public key auth first (if configured), then
 * password. Returns SSH_AUTH_SUCCESS, SSH_AUTH_AGAIN (call again on next
 * event) or SSH_AUTH_ERROR with errmsg and kind filled in. kind is
 * CLIENT_ERR_AUTH when the server refused the credentials or there were none
 * to offer. */
static int client_auth_step(ssh_client_ctx *c, char *errmsg, size_t errlen, client_err_t *kind) {
    *kind = CLIENT_ERR_AUTH;
    sshQ_libQ_Client actor = client_actor_ref(c);
    if (actor == NULL) {
        *kind = CLIENT_ERR_SSH;
        snprintf(errmsg, errlen, "SSH client actor gone during auth");
        return SSH_AUTH_ERROR;
    }

    B_list private_keys = actor->_private_keys;
    if (private_keys != NULL && !c->auth_pubkey_done) {
        while (c->auth_key_index < (size_t)private_keys->length) {
            if (c->auth_key == NULL) {
                sshQ_libQ_PrivateKey key_value =
                    (sshQ_libQ_PrivateKey)private_keys->data[c->auth_key_index];
                if (import_private_key(key_value, &c->auth_key, errmsg, errlen) != SSH_OK)
                    return SSH_AUTH_ERROR;
            }
            int rc = ssh_userauth_publickey(c->session, NULL, c->auth_key);
            if (rc == SSH_AUTH_SUCCESS) {
                ssh_key_free(c->auth_key);
                c->auth_key = NULL;
                return SSH_AUTH_SUCCESS;
            }
            if (rc == SSH_AUTH_AGAIN)
                return SSH_AUTH_AGAIN;
            ssh_key_free(c->auth_key);
            c->auth_key = NULL;
            c->auth_key_index++;
        }
        c->auth_pubkey_done = 1;
        if (actor->_password == NULL) {
            snprintf(errmsg, errlen, "SSH public key auth failed: %s", ssh_get_error(c->session));
            return SSH_AUTH_ERROR;
        }
    }

    if (actor->_password != NULL) {
        char *password = str_to_cstring(actor->_password, "password", errmsg, errlen);
        if (password == NULL)
            return SSH_AUTH_ERROR;
        int rc = ssh_userauth_password(c->session, NULL, password);
        clear_and_free(password, (size_t)actor->_password->nbytes + 1);
        if (rc == SSH_AUTH_SUCCESS)
            return SSH_AUTH_SUCCESS;
        if (rc == SSH_AUTH_AGAIN)
            return SSH_AUTH_AGAIN;
        if (rc == SSH_AUTH_ERROR)
            *kind = CLIENT_ERR_SSH;
        snprintf(errmsg, errlen, "SSH auth failed: %s", ssh_get_error(c->session));
        return SSH_AUTH_ERROR;
    }

    snprintf(errmsg, errlen, "No SSH authentication method configured (need password or private_keys)");
    return SSH_AUTH_ERROR;
}

static void connect_timeout_cb(uv_timer_t *timer) {
    ssh_client_ctx *c = (ssh_client_ctx *)timer->data;
    if (c == NULL)
        return;
    if (c->state == CLIENT_STATE_HOSTKEY_WAIT) {
        client_fail(c, CLIENT_ERR_HOSTKEY, "SSH host key verification timeout");
        return;
    }
    if (c->state == CLIENT_STATE_CONNECTING || c->state == CLIENT_STATE_HOSTKEY) {
        client_fail(c, client_session_error(c), "SSH connect timeout");
    }
}

static void auth_timeout_cb(uv_timer_t *timer) {
    ssh_client_ctx *c = (ssh_client_ctx *)timer->data;
    if (c == NULL)
        return;
    if (c->state == CLIENT_STATE_AUTH) {
        client_fail(c, CLIENT_ERR_SSH, "SSH authentication timeout");
    }
}

static void keepalive_cb(uv_timer_t *timer) {
    ssh_client_ctx *c = (ssh_client_ctx *)timer->data;
    if (c == NULL)
        return;
    if (c->state != CLIENT_STATE_READY || c->session == NULL)
        return;
    int rc = ssh_send_ignore(c->session, "keepalive");
    if (rc == SSH_AGAIN) {
        client_update_poll(c);
        return;
    }
    if (rc != SSH_OK) {
        char errmsg[256] = {0};
        snprintf(errmsg, sizeof(errmsg), "SSH keepalive failed: %s", ssh_get_error(c->session));
        client_fail(c, CLIENT_ERR_SSH, errmsg);
        return;
    }
    client_update_poll(c);
}

static void client_close_timeout_cb(uv_timer_t *timer) {
    ssh_client_ctx *c = (ssh_client_ctx *)timer->data;
    if (c == NULL)
        return;
    if (c->state == CLIENT_STATE_CLOSING && !c->close_force) {
        if (ssh_debug_enabled)
            ssh_debug_log("client close deadline: session=%p forcing", (void *)c->session);
        client_close_internal(c, "close timeout", 1);
    }
}

static void client_start_close_timer(ssh_client_ctx *c) {
    if (c->close_timeout <= 0.0 || c->close_timer != NULL)
        return;
    ACTON_STORE(c, c->close_timer, acton_malloc_rescanned(sizeof(uv_timer_t)));
    c->close_timer->data = c;
    uv_timer_init(get_uv_loop(), c->close_timer);
    uv_timer_start(c->close_timer, client_close_timeout_cb, (uint64_t)(c->close_timeout * 1000), 0);
}

static void client_start_connect_timer(ssh_client_ctx *c) {
    if (c->connect_timeout <= 0.0 || c->connect_timer != NULL)
        return;
    ACTON_STORE(c, c->connect_timer, acton_malloc_rescanned(sizeof(uv_timer_t)));
    c->connect_timer->data = c;
    uv_timer_init(get_uv_loop(), c->connect_timer);
    uv_timer_start(c->connect_timer, connect_timeout_cb, (uint64_t)(c->connect_timeout * 1000), 0);
}

static void client_start_auth_timer(ssh_client_ctx *c) {
    if (c->auth_timeout <= 0.0 || c->auth_timer != NULL)
        return;
    ACTON_STORE(c, c->auth_timer, acton_malloc_rescanned(sizeof(uv_timer_t)));
    c->auth_timer->data = c;
    uv_timer_init(get_uv_loop(), c->auth_timer);
    uv_timer_start(c->auth_timer, auth_timeout_cb, (uint64_t)(c->auth_timeout * 1000), 0);
}

/* connect_timer covers CONNECTING, HOSTKEY and HOSTKEY_WAIT (the states
 * connect_timeout_cb acts on), so it ends here, where AUTH begins. */
static void client_on_hostkey_accepted(ssh_client_ctx *c) {
    c->state = CLIENT_STATE_AUTH;
    stop_timer(&c->connect_timer, client_timer_close_cb);
    client_start_auth_timer(c);
}

static void client_start_keepalive(ssh_client_ctx *c) {
    if (!c->keepalive_enabled || c->keepalive_interval <= 0.0 || c->keepalive_timer != NULL)
        return;
    ACTON_STORE(c, c->keepalive_timer, acton_malloc_rescanned(sizeof(uv_timer_t)));
    c->keepalive_timer->data = c;
    uv_timer_init(get_uv_loop(), c->keepalive_timer);
    uint64_t interval_ms = (uint64_t)(c->keepalive_interval * 1000);
    uv_timer_start(c->keepalive_timer, keepalive_cb, interval_ms, interval_ms);
}

static void client_poll_cb(uv_poll_t *handle, int status, int events) {
    ssh_client_ctx *c = (ssh_client_ctx *)handle->data;
    if (c == NULL)
        return;
    if (ssh_debug_enabled) {
        ssh_debug_log("client poll: session=%p status=%d events=0x%x state=%d sshst=0x%x", (void *)c->session, status, events, c->state,
                      c->session ? ssh_get_status(c->session) : -1);
    }
    if (status < 0) {
        char errmsg[256] = {0};
        poll_status_text(c->fd, status, errmsg, sizeof(errmsg));
        client_fail(c, CLIENT_ERR_OS, errmsg);
        return;
    }
    sftp_new_turn(c);
    int ready = 0;
    if ((events & UV_READABLE) && fd_has_data(c->fd)) {
        ssh_set_fd_toread(c->session);
        ready = 1;
    }
#ifdef UV_DISCONNECT
    if (events & UV_DISCONNECT) {
        ssh_set_fd_toread(c->session);
        ready = 1;
    }
#endif
    if ((events & UV_WRITABLE) && fd_can_write(c->fd)) {
        c->write_ready = 1;
        ssh_set_fd_towrite(c->session);
        ready = 1;
    }
    if (ready && session_event_poll(c->event) != 0) {
        char errmsg[256] = {0};
        session_failure_reason(c->session, errmsg, sizeof(errmsg));
        client_fail(c, client_session_error(c), errmsg);
        return;
    }
    client_drive(c);
    client_pump_io(c);
    c->write_ready = 0;
}

static void client_update_poll(ssh_client_ctx *c) {
    if (c->poll == NULL || c->session == NULL)
        return;
    if (c->state == CLIENT_STATE_CLOSED)
        return;
    if (uv_is_closing((uv_handle_t *)c->poll))
        return;
    int status = ssh_get_status(c->session);
    if (status & SSH_CLOSED_ERROR) {
        client_fail(c, client_session_error(c), "SSH session closed with error");
        return;
    }
    if (status & SSH_CLOSED) {
        client_close_internal(c, "SSH session closed", 1);
        return;
    }
    int flags = ssh_get_poll_flags(c->session);
    int pending = flags | status;
    int events = UV_READABLE;
#ifdef UV_DISCONNECT
    events |= UV_DISCONNECT;
#endif
    if (pending & SSH_WRITE_PENDING)
        events |= UV_WRITABLE;
    if ((events & UV_WRITABLE) == 0 && client_needs_write(c))
        events |= UV_WRITABLE;
    if (events != c->poll_events) {
        int uv_rc = uv_poll_start(c->poll, events, client_poll_cb);
        if (uv_rc != 0) {
            char errmsg[256] = {0};
            uv_strerror_r(uv_rc, errmsg + strlen(errmsg), sizeof(errmsg) - strlen(errmsg));
            client_fail(c, CLIENT_ERR_OS, errmsg);
            return;
        }
        c->poll_events = events;
    }
}

static void client_pump_io(ssh_client_ctx *c) {
    if (c == NULL || c->session == NULL)
        return;
    int i;
    for (i = 0; i < SSH_IO_PUMP_LIMIT; i++) {
        int did = 0;
        if (c->session == NULL)
            return;
        int has_data = fd_has_data(c->fd);
        if (has_data) {
            ssh_set_fd_toread(c->session);
            if (session_event_poll(c->event) != 0) {
                char errmsg[256] = {0};
                session_failure_reason(c->session, errmsg, sizeof(errmsg));
                client_fail(c, client_session_error(c), errmsg);
                return;
            }
            client_drive(c);
            did = 1;
        }
        if (c->session == NULL)
            return;
        if (!did) {
            int status = ssh_get_status(c->session);
            if (status & SSH_READ_PENDING) {
                client_drive(c);
                /* Avoid spinning when only buffered data remains. */
                break;
            }
        }
        if (!did)
            break;
    }
    if (ssh_debug_enabled && i >= SSH_IO_PUMP_LIMIT) {
        int status = ssh_get_status(c->session);
        int flags = ssh_get_poll_flags(c->session);
        ssh_debug_log("client pump: hit limit status=0x%x flags=0x%x", status, flags);
    }
}

static int client_needs_write(ssh_client_ctx *c) {
    if (c == NULL)
        return 0;
    /* An Sftp session that used up its budget runs again on the next turn
     * of the event loop: the socket is writable then. */
    if (sftp_wants_run(c))
        return 1;
    ssh_channel_ctx *ch = c->channels;
    while (ch != NULL) {
        if (ch->pending_req != CHAN_REQ_NONE) {
            if (!ch->req_submitted)
                return 1;
            /* Request submitted, awaiting the peer's reply (a readable
             * event). channel_drive early-returns until it arrives, so
             * queued writes/EOF/close cannot be acted on yet - counting
             * them here would arm UV_WRITABLE on an always-writable
             * socket and hot-spin, starving the very actor that would
             * reply in loopback setups. */
        } else if (ch->write_head != NULL) {
            /* With the peer's window shut, only a WINDOW_ADJUST - a
             * readable event, which sets write_wontblock again - lets the
             * queue move; arming UV_WRITABLE on an always-writable socket
             * would spin. With the window open but write_wontblock clear
             * (a rekey, libssh's own buffer), writability is what
             * restores write_wontblock. EOF and close wait for the queue. */
            if (ch->write_wontblock ||
                (ch->channel != NULL && ssh_channel_window_size(ch->channel) > 0))
                return 1;
        } else {
            if (ch->send_eof && !ch->eof_sent)
                return 1;
            if (ch->close_requested && !ch->close_sent)
                return 1;
        }
        ch = ch->next;
    }
    return 0;
}

static void client_on_ready(ssh_client_ctx *c) {
    c->state = CLIENT_STATE_READY;
    stop_timer(&c->auth_timer, client_timer_close_cb);
    client_notify_connect(c, CLIENT_ERR_SSH, NULL);
    client_start_keepalive(c);
    client_drive_channels(c);
    client_drive_sftps(c);
    client_update_poll(c);
}

static void client_drive(ssh_client_ctx *c) {
    if (c == NULL)
        return;
    if (c->state == CLIENT_STATE_ERROR || c->state == CLIENT_STATE_CLOSED)
        return;
    if (c->state == CLIENT_STATE_CLOSING) {
        client_drive_channels(c);
        client_finish_close(c);
        return;
    }

    int spin = 0;
    while (1) {
        if (c->state == CLIENT_STATE_CONNECTING) {
            int rc = ssh_connect(c->session);
            if (rc == SSH_OK) {
                if (fd_set_nonblocking(c->fd) != 0) {
                    client_fail(c, CLIENT_ERR_OS, "Failed to restore SSH session fd nonblocking");
                    return;
                }
                c->state = CLIENT_STATE_HOSTKEY;
                spin = 0;
                continue;
            } else if (rc == SSH_AGAIN) {
                int status = ssh_get_status(c->session);
                if (status & SSH_WRITE_PENDING)
                    c->write_ready = 0;
                if ((status & SSH_READ_PENDING) && spin++ < SSH_IO_PUMP_LIMIT) {
                    continue;
                }
                client_update_poll(c);
                return;
            } else {
                char errmsg[256] = {0};
                snprintf(errmsg, sizeof(errmsg), "SSH connect failed: %s", ssh_get_error(c->session));
                client_fail(c, client_session_error(c), errmsg);
                return;
            }
        }

        if (c->state == CLIENT_STATE_HOSTKEY) {
            int rc = client_check_hostkey(c);
            if (rc == 0) {
                client_on_hostkey_accepted(c);
                spin = 0;
                continue;
            } else if (rc == 1) {
                c->state = CLIENT_STATE_HOSTKEY_WAIT;
                return;
            } else {
                return;
            }
        }

        if (c->state == CLIENT_STATE_HOSTKEY_WAIT) {
            client_update_poll(c);
            return;
        }

        if (c->state == CLIENT_STATE_AUTH) {
            char errmsg[512] = {0};
            client_err_t kind;
            int rc = client_auth_step(c, errmsg, sizeof(errmsg), &kind);
            if (rc == SSH_AUTH_SUCCESS) {
                client_on_ready(c);
                return;
            } else if (rc == SSH_AUTH_AGAIN) {
                int status = ssh_get_status(c->session);
                if (status & SSH_WRITE_PENDING)
                    c->write_ready = 0;
                if ((status & SSH_READ_PENDING) && spin++ < SSH_IO_PUMP_LIMIT) {
                    continue;
                }
                client_update_poll(c);
                return;
            } else {
                client_fail(c, kind, errmsg);
                return;
            }
        }

        if (c->state == CLIENT_STATE_READY) {
            client_drive_channels(c);
            client_drive_sftps(c);
            client_update_poll(c);
            return;
        }

        return;
    }
}

static void client_finalize(ssh_client_ctx *c) {
    if (c == NULL || c->close_finalized)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("client finalize: session=%p state=%d", (void *)c->session, (int)c->state);
    c->close_finalized = 1;
    stop_timer(&c->close_timer, client_timer_close_cb);

    if (c->auth_key != NULL) {
        ssh_key_free(c->auth_key);
        c->auth_key = NULL;
    }
    /* Normally done by client_close_internal already; the libssh objects
     * of the Sftp sessions must go before the session that holds them. */
    client_abort_sftps(c, c->close_reason ? c->close_reason : "closed");
    if (c->session != NULL) {
        session_event_detach(c->session, &c->event);
        ssh_disconnect(c->session);
        ssh_free(c->session);
        c->session = NULL;
    }
    client_free_retired_channels(c);
    client_free_retired_sftps(c);

    client_notify_close(c, c->close_reason ? c->close_reason : "closed");
    c->state = CLIENT_STATE_CLOSED;
    sshQ_libQ_Client actor = client_actor_ref(c);
    if (actor)
        actor->_client = NULL;
    c->actor = NULL;
    client_maybe_release(c);
}

static void client_abort_channels(ssh_client_ctx *c, int notify_channel_error) {
    ssh_channel_ctx *ch = c->channels;
    while (ch != NULL) {
        ssh_channel_ctx *next = ch->next;
        if (notify_channel_error)
            channel_notify_error(ch, "Session closed");
        channel_notify_eof(ch);
        channel_finalize(c, ch);
        client_retire_channel(c, ch);
        ch = next;
    }
    c->channels = NULL;
}

static void client_request_channel_close(ssh_client_ctx *c) {
    ssh_channel_ctx *ch = c->channels;
    while (ch != NULL) {
        if (ch->state != CHAN_STATE_CLOSED && ch->state != CHAN_STATE_ERROR) {
            ch->send_eof = 1;
            ch->close_requested = 1;
        }
        ch = ch->next;
    }
}

static void client_finish_close(ssh_client_ctx *c) {
    if (c == NULL || c->state != CLIENT_STATE_CLOSING)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("client finish_close: session=%p force=%d channels=%d pending_write=%d poll=%d",
                      (void *)c->session, c->close_force, c->channels != NULL,
                      c->session ? session_has_pending_write(c->session) : -1, c->poll != NULL);
    if (c->close_force) {
        if (c->poll != NULL) {
            close_poll(&c->poll, client_poll_close_cb);
            c->poll_events = 0;
            return;
        }
        client_finalize(c);
        return;
    }
    if (c->channels != NULL) {
        client_update_poll(c);
        return;
    }
    if (c->session != NULL && session_has_pending_write(c->session)) {
        client_update_poll(c);
        return;
    }
    if (c->poll != NULL) {
        close_poll(&c->poll, client_poll_close_cb);
        c->poll_events = 0;
        return;
    }
    client_finalize(c);
}

static void client_close_internal(ssh_client_ctx *c, const char *reason, int force_close) {
    if (c == NULL || c->state == CLIENT_STATE_CLOSED)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("client close: session=%p state=%d force=%d reason=%s", (void *)c->session, (int)c->state, force_close, reason ? reason : "?");
    if (!force_close && c->state != CLIENT_STATE_READY)
        force_close = 1;

    if (!c->connected_ok && !c->connect_notified) {
        client_notify_connect(c, CLIENT_ERR_SSH, reason ? reason : "closed");
    }
    if (reason != NULL && c->close_reason == NULL)
        ACTON_STORE(c, c->close_reason, acton_strdup(reason));

    if (c->state == CLIENT_STATE_CLOSING) {
        if (force_close && !c->close_force) {
            c->close_force = 1;
            client_abort_channels(c, 1);
        }
        client_finish_close(c);
        return;
    }

    /* The Sftp sessions end at once, also on a graceful close: their
     * pending operations fail with the close reason. sftp_free() queues the
     * EOF and close of their channels, which the graceful close below
     * flushes before it closes the socket. */
    client_abort_sftps(c, c->close_reason ? c->close_reason : "closed");

    stop_timer(&c->connect_timer, client_timer_close_cb);
    stop_timer(&c->auth_timer, client_timer_close_cb);
    stop_timer(&c->keepalive_timer, client_timer_close_cb);

    c->state = CLIENT_STATE_CLOSING;
    c->close_force = force_close;
    if (force_close) {
        client_abort_channels(c, 1);
        client_finish_close(c);
        return;
    }

    /* Graceful teardown must be bounded: if the peer stalls (never answers a
     * channel close, half-open connection, ...) escalate to a forced close. */
    client_start_close_timer(c);
    client_request_channel_close(c);
    client_drive(c);
}

void sshQ_libQ___ext_init__() {
    const char *dbg_env = getenv("ACTON_SSH_DEBUG");
    const char *log_env = getenv("ACTON_SSH_LIBSSH_LOG");
    if (dbg_env != NULL && dbg_env[0] != '\0')
        ssh_debug_enabled = 1;
    if (log_env != NULL && log_env[0] != '\0') {
        ssh_libssh_log_level = parse_libssh_log_level(log_env);
    }
    /* libssh (and mbedtls underneath it) run on the libc heap with their
     * default allocators; see the memory model notes at the top of this
     * file. We deliberately do NOT call libssh_replace_allocator(). */
    int r = ssh_threads_set_callbacks(ssh_threads_get_default());
    if (r != SSH_OK) {
        log_warn("SSH thread callbacks setup failed");
    }
    r = ssh_init();
    if (r != SSH_OK) {
        log_warn("SSH init failed");
    }
}

B_str sshQ_libQ_version() {
    return actStrFromCString(ssh_version(0));
}

B_NoneType sshQ_libQ__debug(B_str msg) {
    if (ssh_debug_enabled) {
        unsigned char *copy = NULL;
        const unsigned char *p = actStrRead(msg, &copy);
        ssh_debug_log("%.*s", msg->nbytes < INT_MAX ? (int)msg->nbytes : INT_MAX, (const char *)p);
        free(copy);
    }
    return B_None;
}

$R sshQ_libQ_ClientD__pin_affinityG_local(sshQ_libQ_Client self, $Cont c$cont) {
    pin_actor_affinity();
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__initG_local(sshQ_libQ_Client self, $Cont c$cont, $action report_connect, $action report_close) {
    ssh_configure_libssh_logging();
    ssh_client_ctx *c = acton_calloc(1, sizeof(ssh_client_ctx));
    c->actor = self;
    c->on_connect = ($action2)report_connect;
    c->on_close = ($action2)report_close;
    c->on_hostkey = ($action3)self->_on_hostkey;
    c->connect_timeout = self->_connect_timeout;
    c->auth_timeout = self->_auth_timeout;
    c->keepalive_interval = self->_keepalive_interval;
    c->keepalive_enabled = self->_keepalive_enabled ? 1 : 0;
    c->close_timeout = self->_close_timeout;
    c->max_write_buffer = self->_max_write_buffer;

    ACTON_STORE(self, self->_client, c);

    c->session = ssh_new();
    if (c->session == NULL) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to create SSH session");
        return $R_CONT(c$cont, B_None);
    }

    int rc;
    int strict = 1;
    int port = (int)self->port;
    bool process_config = false;

    rc = ssh_options_set(c->session, SSH_OPTIONS_PROCESS_CONFIG, &process_config);
    if (rc != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to disable SSH config processing");
        return $R_CONT(c$cont, B_None);
    }

    /* Host key verification uses only the in-memory known_hosts data (see
     * client_check_hostkey). Pin libssh's known_hosts paths to /dev/null;
     * see the header note. */
    rc = ssh_options_set(c->session, SSH_OPTIONS_KNOWNHOSTS, "/dev/null");
    if (rc != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to disable SSH known_hosts files");
        return $R_CONT(c$cont, B_None);
    }
    rc = ssh_options_set(c->session, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null");
    if (rc != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to disable SSH global known_hosts files");
        return $R_CONT(c$cont, B_None);
    }
    /* So that ssh_connect needs no home directory; see the header note. */
    rc = ssh_options_set(c->session, SSH_OPTIONS_SSH_DIR, "/dev/null");
    if (rc != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to set the SSH directory");
        return $R_CONT(c$cont, B_None);
    }

    char copy_errmsg[256] = {0};
    char *host = str_to_cstring(self->_host, "host", copy_errmsg, sizeof(copy_errmsg));
    if (host == NULL) {
        client_fail(c, CLIENT_ERR_SSH, copy_errmsg);
        return $R_CONT(c$cont, B_None);
    }
    rc = ssh_options_set(c->session, SSH_OPTIONS_HOST, host);
    free(host);
    if (rc != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to set SSH host");
        return $R_CONT(c$cont, B_None);
    }
    rc = ssh_options_set(c->session, SSH_OPTIONS_PORT, &port);
    if (rc != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to set SSH port");
        return $R_CONT(c$cont, B_None);
    }
    char *username = str_to_cstring(self->_username, "username", copy_errmsg, sizeof(copy_errmsg));
    if (username == NULL) {
        client_fail(c, CLIENT_ERR_SSH, copy_errmsg);
        return $R_CONT(c$cont, B_None);
    }
    rc = ssh_options_set(c->session, SSH_OPTIONS_USER, username);
    free(username);
    if (rc != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to set SSH username");
        return $R_CONT(c$cont, B_None);
    }
    rc = ssh_options_set(c->session, SSH_OPTIONS_STRICTHOSTKEYCHECK, &strict);
    if (rc != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to set SSH strict host key checking");
        return $R_CONT(c$cont, B_None);
    }

    char transport_error[256] = {0};
    if (apply_client_transport(c->session, self,
                               transport_error, sizeof(transport_error)) != SSH_OK) {
        client_fail(c, CLIENT_ERR_SSH, transport_error);
        return $R_CONT(c$cont, B_None);
    }

    ssh_set_blocking(c->session, 0);
    if (ssh_debug_enabled)
        ssh_debug_log("client init: session=%p blocking=%d", (void *)c->session, ssh_is_blocking(c->session));

    c->state = CLIENT_STATE_CONNECTING;
    rc = ssh_connect(c->session);
    if (rc == SSH_OK) {
        c->state = CLIENT_STATE_HOSTKEY;
    } else if (rc == SSH_AGAIN) {
        c->state = CLIENT_STATE_CONNECTING;
    } else {
        char errmsg[256] = {0};
        snprintf(errmsg, sizeof(errmsg), "SSH connect failed: %s", ssh_get_error(c->session));
        client_fail(c, client_session_error(c), errmsg);
        return $R_CONT(c$cont, B_None);
    }

    c->fd = ssh_get_fd(c->session);
    if (c->fd < 0) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to get SSH session fd");
        return $R_CONT(c$cont, B_None);
    }
    if (c->state != CLIENT_STATE_CONNECTING && fd_set_nonblocking(c->fd) != 0) {
        client_fail(c, CLIENT_ERR_OS, "Failed to set SSH session fd nonblocking");
        return $R_CONT(c$cont, B_None);
    }
    /* Only valid after the ssh_connect() above; see session_event_attach(). */
    if (session_event_attach(c->session, &c->event) != 0) {
        client_fail(c, CLIENT_ERR_SSH, "Failed to attach SSH session event");
        return $R_CONT(c$cont, B_None);
    }

    c->poll = acton_malloc_rescanned(sizeof(uv_poll_t));
    c->poll->data = c;
    int uv_rc = uv_poll_init(get_uv_loop(), c->poll, c->fd);
    if (uv_rc != 0) {
        char errmsg[256] = {0};
        uv_strerror_r(uv_rc, errmsg + strlen(errmsg), sizeof(errmsg) - strlen(errmsg));
        acton_free(c->poll);
        c->poll = NULL;
        client_fail(c, CLIENT_ERR_OS, errmsg);
        return $R_CONT(c$cont, B_None);
    }
    c->poll_events = UV_READABLE | UV_WRITABLE;
    uv_rc = uv_poll_start(c->poll, c->poll_events, client_poll_cb);
    if (uv_rc != 0) {
        char errmsg[256] = {0};
        uv_strerror_r(uv_rc, errmsg + strlen(errmsg), sizeof(errmsg) - strlen(errmsg));
        client_fail(c, CLIENT_ERR_OS, errmsg);
        return $R_CONT(c$cont, B_None);
    }

    client_start_connect_timer(c);
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_accept_hostkeyG_local(sshQ_libQ_Client self, $Cont c$cont) {
    ssh_client_ctx *c = client_from_actor(self);
    if (c == NULL)
        return $R_CONT(c$cont, B_None);
    if (c->state != CLIENT_STATE_HOSTKEY_WAIT)
        return $R_CONT(c$cont, B_None);

    client_on_hostkey_accepted(c);
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_reject_hostkeyG_local(sshQ_libQ_Client self, $Cont c$cont, B_str reason) {
    ssh_client_ctx *c = client_from_actor(self);
    if (c == NULL)
        return $R_CONT(c$cont, B_None);
    if (c->state != CLIENT_STATE_HOSTKEY_WAIT)
        return $R_CONT(c$cont, B_None);

    char errmsg[256] = {0};
    int reason_len = reason->nbytes < (int64_t)sizeof(errmsg) ? (int)reason->nbytes : (int)sizeof(errmsg);
    unsigned char *copy = NULL;
    const unsigned char *p = actStrRead(reason, &copy);
    snprintf(errmsg, sizeof(errmsg), "Host key rejected: %.*s", reason_len, (const char *)p);
    free(copy);
    client_fail(c, CLIENT_ERR_HOSTKEY, errmsg);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_closeG_local(sshQ_libQ_Client self, $Cont c$cont) {
    ssh_client_ctx *c = client_from_actor(self);
    if (c == NULL)
        return $R_CONT(c$cont, B_None);
    client_close_internal(c, "closed", 0);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__cleanup_nativeG_local(sshQ_libQ_Client self, $Cont c$cont) {
    ssh_client_ctx *c = client_from_actor(self);
    if (c != NULL)
        client_close_internal(c, "collected", 1);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_channel_createG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Channel channel,
                                      $action on_open,
                                      $action on_stdout,
                                      $action on_stderr,
                                      $action on_exit,
                                      $action on_close,
                                      $action on_write_progress) {
    ssh_client_ctx *c = client_from_actor(self);
    if (c == NULL) {
        if (on_open) {
            $action2 f = ($action2)on_open;
            SSH_DELIVER(f, channel, actStrFromCString("Client not initialized"));
        }
        return $R_CONT(c$cont, B_None);
    }
    if (c->state == CLIENT_STATE_CLOSING || c->state == CLIENT_STATE_CLOSED ||
        c->state == CLIENT_STATE_ERROR) {
        if (on_open) {
            $action2 f = ($action2)on_open;
            SSH_DELIVER(f, channel, actStrFromCString("Client is closed"));
        }
        return $R_CONT(c$cont, B_None);
    }

    ssh_channel_ctx *ch = acton_calloc(1, sizeof(ssh_channel_ctx));
    ch->client = c;
    ch->actor = channel;
    ch->callbacks = NULL;
    ch->state = CHAN_STATE_INIT;
    ch->pending_req = CHAN_REQ_NONE;
    ch->pty_pending = 0;
    ch->pty_done = 0;
    ch->term = actStrFromCString("xterm-256color");
    ch->cols = 80;
    ch->rows = 24;
    ch->width_px = 0;
    ch->height_px = 0;
    ch->on_open = ($action2)on_open;
    ch->on_close = ($action2)on_close;
    ch->on_stdout = ($action2)on_stdout;
    ch->on_stderr = ($action2)on_stderr;
    ch->on_exit = ($action3)on_exit;
    ch->on_write_progress = ($action2)on_write_progress;

    ch->next = c->channels;
    ACTON_STORE(c, c->channels, ch);

    ACTON_STORE(channel, channel->_channel_id, ch);

    if (c->state == CLIENT_STATE_READY)
        client_drive(c);

    return $R_CONT(c$cont, B_None);
}

/* Returns 0 = OK, 1 = invalid (silently ignore), 2 = channel in terminal
 * state (notify error). */
static int channel_validate(ssh_client_ctx *c, ssh_channel_ctx *ch) {
    if (c == NULL || ch == NULL) {
        return 1;
    }
    if (c->state != CLIENT_STATE_READY) {
        return 1;
    }
    if (ch->client != c) {
        return 1;
    }
    if (ch->state == CHAN_STATE_ERROR || ch->state == CHAN_STATE_CLOSED) {
        return 2;
    }
    return 0;
}

$R sshQ_libQ_ClientD_channel_request_execG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Channel channel, B_str cmd) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_channel_ctx *ch = channel_from_actor(channel);
    int valid = channel_validate(c, ch);
    if (valid != 0) {
        if (valid == 2 && ch != NULL)
            channel_notify_error(ch, "Channel not ready");
        return $R_CONT(c$cont, B_None);
    }

    if (ch->pending_req != CHAN_REQ_NONE) {
        channel_notify_error(ch, "Channel already has a pending request");
        return $R_CONT(c$cont, B_None);
    }
    if (ch->state == CHAN_STATE_RUNNING || ch->state == CHAN_STATE_CLOSING) {
        channel_notify_error(ch, "Channel already running");
        return $R_CONT(c$cont, B_None);
    }

    ACTON_STORE(ch, ch->exec_cmd, cmd);
    ch->pending_req = CHAN_REQ_EXEC;
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_channel_request_shellG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Channel channel, B_str term, int64_t cols, int64_t rows, int64_t width_px, int64_t height_px, bool with_pty) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_channel_ctx *ch = channel_from_actor(channel);
    int valid = channel_validate(c, ch);
    if (valid != 0) {
        if (valid == 2 && ch != NULL)
            channel_notify_error(ch, "Channel not ready");
        return $R_CONT(c$cont, B_None);
    }

    if (ch->pending_req != CHAN_REQ_NONE) {
        channel_notify_error(ch, "Channel already has a pending request");
        return $R_CONT(c$cont, B_None);
    }
    if (ch->state == CHAN_STATE_RUNNING || ch->state == CHAN_STATE_CLOSING) {
        channel_notify_error(ch, "Channel already running");
        return $R_CONT(c$cont, B_None);
    }

    ACTON_STORE(ch, ch->term, term);
    ch->cols = (int)cols;
    ch->rows = (int)rows;
    ch->width_px = (int)width_px;
    ch->height_px = (int)height_px;
    ch->pty_pending = with_pty ? 1 : 0;

    ch->pending_req = CHAN_REQ_SHELL;
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_channel_change_pty_sizeG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Channel channel, int64_t cols, int64_t rows) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_channel_ctx *ch = channel_from_actor(channel);
    int valid = channel_validate(c, ch);
    if (valid != 0) {
        if (valid == 2 && ch != NULL)
            channel_notify_error(ch, "Channel not ready");
        return $R_CONT(c$cont, B_None);
    }

    ch->cols = (int)cols;
    ch->rows = (int)rows;
    ch->resize_pending = 1;
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_channel_request_subsystemG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Channel channel, B_str name) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_channel_ctx *ch = channel_from_actor(channel);
    int valid = channel_validate(c, ch);
    if (valid != 0) {
        if (valid == 2 && ch != NULL)
            channel_notify_error(ch, "Channel not ready");
        return $R_CONT(c$cont, B_None);
    }

    if (ch->pending_req != CHAN_REQ_NONE) {
        channel_notify_error(ch, "Channel already has a pending request");
        return $R_CONT(c$cont, B_None);
    }
    if (ch->state == CHAN_STATE_RUNNING || ch->state == CHAN_STATE_CLOSING) {
        channel_notify_error(ch, "Channel already running");
        return $R_CONT(c$cont, B_None);
    }

    ACTON_STORE(ch, ch->subsystem, name);
    ch->pending_req = CHAN_REQ_SUBSYSTEM;
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_channel_writeG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Channel channel, B_bytes data) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_channel_ctx *ch = channel_from_actor(channel);
    int valid = channel_validate(c, ch);
    if (valid != 0) {
        if (valid == 2 && ch != NULL)
            channel_notify_error(ch, "Channel not ready");
        return $R_CONT(c$cont, B_None);
    }

    if (channel_queue_write(c, ch, data) != 0) {
        channel_fail(c, ch, "SSH channel write buffer limit exceeded");
        return $R_CONT(c$cont, B_None);
    }
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_channel_send_eofG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Channel channel) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_channel_ctx *ch = channel_from_actor(channel);
    if (channel_validate(c, ch) != 0)
        return $R_CONT(c$cont, B_None);

    ch->send_eof = 1;
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD_channel_closeG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Channel channel) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_channel_ctx *ch = channel_from_actor(channel);
    if (channel_validate(c, ch) != 0)
        return $R_CONT(c$cont, B_None);

    ch->send_eof = 1;
    ch->close_requested = 1;
    client_drive(c);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ChannelD__cleanup_nativeG_local(sshQ_libQ_Channel self, $Cont c$cont) {
    ssh_channel_ctx *ch = channel_from_actor(self);
    if (ch == NULL || ch->state == CHAN_STATE_CLOSED || ch->state == CHAN_STATE_ERROR)
        return $R_CONT(c$cont, B_None);
    ssh_client_ctx *c = ch->client;
    if (c == NULL)
        return $R_CONT(c$cont, B_None);
    ch->send_eof = 1;
    ch->close_requested = 1;
    client_drive(c);
    return $R_CONT(c$cont, B_None);
}

// --- SFTP (the Sftp actor)
//
// See "SFTP client (Sftp)" in the header comment. Everything here runs on
// the worker thread of the Client that owns the session.

/* The operations of Sftp. Keep the first four in sync with _SFTP_OP_* in
 * lib.act, which passes them to Client.sftp_simple. */
typedef enum {
    SFTP_OP_MKDIR = 1,
    SFTP_OP_RMDIR = 2,
    SFTP_OP_REMOVE = 3,
    SFTP_OP_RENAME = 4,
    SFTP_OP_PUT = 16,
    SFTP_OP_GET,
    SFTP_OP_STAT,
    SFTP_OP_LSTAT,
    SFTP_OP_LISTDIR,
    SFTP_OP_REALPATH,
} sftp_op_kind_t;

typedef enum {
    SFTP_SESS_INIT = 0,   /* waiting for the Client to be ready */
    SFTP_SESS_OPENING,    /* ssh_channel_open_session() */
    SFTP_SESS_SUBSYSTEM,  /* ssh_channel_request_sftp() */
    SFTP_SESS_HANDSHAKE,  /* sftp_init() */
    SFTP_SESS_READY,
    SFTP_SESS_CLOSED,
} sftp_sess_state_t;

typedef enum {
    SFTP_STEP_START = 0,  /* the first request: open, opendir, stat, ... */
    SFTP_STEP_TRANSFER,   /* put/get: sftp_aio requests in flight */
    SFTP_STEP_LIST,       /* listdir: sftp_readdir() */
    SFTP_STEP_CLOSE,      /* sftp_close()/sftp_closedir() */
} sftp_step_t;

/* What one step of an operation ended with */
typedef enum {
    SFTP_RUN_DONE = 0,    /* finished and reported */
    SFTP_RUN_AGAIN,       /* waits for the server */
    SFTP_RUN_FATAL,       /* broke the session; the reason is in s->fatal */
} sftp_run_t;

#define SFTP_MAX_INFLIGHT 1024
#define SFTP_MIN_CHUNK 512
#define SFTP_MAX_CHUNK (1024 * 1024)
#define SFTP_ERRLEN 512
/* What one run of a session may do before it lets the event loop go on:
 * bytes sent or received, where every request and reply counts at least
 * SFTP_STEP_MIN_COST. Replies from a fast server keep a transfer busy
 * without end, which would hold the thread of every actor on it. */
#define SFTP_STEP_BUDGET (512 * 1024)
#define SFTP_STEP_MIN_COST 4096

/* One sftp_aio request of a transfer. No GC pointers: the ring is
 * acton_malloc_atomic() memory. */
typedef struct sftp_aio_slot {
    sftp_aio aio;
    uint64_t offset;
    uint32_t len;
} sftp_aio_slot_t;

typedef struct ssh_sftp_op {
    struct ssh_sftp_op *next;
    sftp_op_kind_t kind;
    sftp_step_t step;
    B_str path;
    B_str path2;               /* rename: the new path */
    const char *cpath;         /* path and path2 as C strings for libssh, */
    const char *cpath2;        /* GC memory, set by sftp_submit */
    B_bytes data;              /* put */
    int64_t mode;              /* put, mkdir */
    $action on_done;           /* its arity depends on kind, see sftp_op_report */
    $action on_data;           /* get */
    sftp_file file;            /* put, get: libc memory */
    sftp_dir dir;              /* listdir: libc memory */
    sftp_aio_slot_t *ring;     /* put, get: requests in flight, oldest first */
    int ring_cap;
    int ring_head;
    int ring_count;
    uint64_t offset;           /* put, get: the offset of the next request */
    uint64_t done;             /* put: bytes confirmed; get: bytes delivered */
    int eof;                   /* get: the server reported the end at done */
    int resync;                /* get: a short read; drain, then read on at done */
    unsigned char *scratch;    /* get: what replies are read into */
    B_list entries;            /* listdir */
    char *error;               /* set: the operation failed; it is cleaning up */
} ssh_sftp_op;

typedef struct ssh_sftp_ctx {
    struct ssh_sftp_ctx *next;
    struct ssh_client_ctx *client;
    sshQ_libQ_Sftp actor;
    sftp_sess_state_t state;
    ssh_channel channel;       /* owned by sftp once that is set */
    sftp_session sftp;
    int max_inflight;
    uint32_t chunk_size;
    uint32_t read_chunk;       /* chunk_size lowered to the server's limits */
    uint32_t write_chunk;
    ssh_sftp_op *ops;          /* in call order; the first one runs */
    ssh_sftp_op *ops_tail;
    int open_notified;
    int open_succeeded;
    int close_notified;
    int64_t budget;            /* what this run may still do, see SFTP_STEP_BUDGET */
    int yield;                 /* stopped by the budget; runs again soon */
    char fatal[SFTP_ERRLEN];   /* the reason of SFTP_RUN_FATAL */
    $action2 on_open;
    $action2 on_close;
} ssh_sftp_ctx;

/* SftpStats, for the whole process. Updated with atomics, since every
 * Client runs its sessions on its own worker thread. */
static uint64_t sftp_stat_steps = 0;
static uint64_t sftp_stat_again = 0;
static uint64_t sftp_stat_max_step_ns = 0;
static uint64_t sftp_stat_total_step_ns = 0;

static uint64_t sftp_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* A libssh SFTP call returned instead of waiting */
static void sftp_count_again(void) {
    __atomic_fetch_add(&sftp_stat_again, 1, __ATOMIC_RELAXED);
}

static void sftp_count_step(uint64_t ns) {
    __atomic_fetch_add(&sftp_stat_steps, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&sftp_stat_total_step_ns, ns, __ATOMIC_RELAXED);
    uint64_t max = __atomic_load_n(&sftp_stat_max_step_ns, __ATOMIC_RELAXED);
    while (ns > max &&
           !__atomic_compare_exchange_n(&sftp_stat_max_step_ns, &max, ns, 1,
                                        __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
    }
}

/* An Acton str of text from the server: file names and error messages are
 * bytes there, and str_from_c raises on invalid UTF-8. Each byte that does
 * not start a valid UTF-8 sequence becomes '?'. */
static B_str sftp_str(const char *text) {
    if (text == NULL)
        return actStrFromCString("");
    size_t len = strlen(text);
    const unsigned char *p = (const unsigned char *)text;
    char *out = acton_malloc_atomic(len + 1);
    size_t i = 0;
    while (i < len) {
        unsigned char b = p[i];
        size_t n = 0;
        uint32_t cp = 0;
        if (b < 0x80) {
            out[i] = (char)b;
            i++;
            continue;
        } else if (b >= 0xC2 && b <= 0xDF) {
            n = 2;
            cp = b & 0x1F;
        } else if (b >= 0xE0 && b <= 0xEF) {
            n = 3;
            cp = b & 0x0F;
        } else if (b >= 0xF0 && b <= 0xF4) {
            n = 4;
            cp = b & 0x07;
        }
        int ok = n > 0 && i + n <= len;
        for (size_t k = 1; ok && k < n; k++) {
            if ((p[i + k] & 0xC0) != 0x80)
                ok = 0;
            else
                cp = (cp << 6) | (p[i + k] & 0x3F);
        }
        /* Overlong forms, surrogates and code points past U+10FFFF */
        if (ok && ((n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) ||
                   (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF))
            ok = 0;
        if (!ok) {
            out[i] = '?';
            i++;
            continue;
        }
        memcpy(out + i, p + i, n);
        i += n;
    }
    out[len] = '\0';
    return actStrFromCStringLength(out, (int64_t)len);
}

static const char *sftp_fx_name(int code) {
    switch (code) {
    case SSH_FX_OK: return "ok";
    case SSH_FX_EOF: return "end of file";
    case SSH_FX_NO_SUCH_FILE: return "no such file";
    case SSH_FX_PERMISSION_DENIED: return "permission denied";
    case SSH_FX_FAILURE: return "failure";
    case SSH_FX_BAD_MESSAGE: return "bad message";
    case SSH_FX_NO_CONNECTION: return "no connection";
    case SSH_FX_CONNECTION_LOST: return "connection lost";
    case SSH_FX_OP_UNSUPPORTED: return "operation unsupported";
    case SSH_FX_INVALID_HANDLE: return "invalid handle";
    case SSH_FX_NO_SUCH_PATH: return "no such path";
    case SSH_FX_FILE_ALREADY_EXISTS: return "file already exists";
    case SSH_FX_WRITE_PROTECT: return "write protected";
    case SSH_FX_NO_MEDIA: return "no media";
    default: return "error";
    }
}

static ssh_sftp_ctx *sftp_from_actor(sshQ_libQ_Sftp sftp) {
    if (sftp == NULL)
        return NULL;
    return sftp->_sftp;
}

/* Whether the session can go on after a libssh SFTP call failed. It can
 * after a status the server sent: libssh reports those, and only those, with
 * SSH_REQUEST_DENIED ("SFTP server: ..."). Any other failure (the channel or
 * connection ended, a reply that breaks the protocol, out of memory) may
 * have left the SFTP stream out of step. */
static int sftp_failure_is_fatal(ssh_sftp_ctx *s) {
    ssh_session session = s->client != NULL ? s->client->session : NULL;
    if (session == NULL || s->channel == NULL)
        return 1;
    if (ssh_get_status(session) & (SSH_CLOSED | SSH_CLOSED_ERROR))
        return 1;
    if (ssh_channel_is_closed(s->channel) || ssh_channel_is_eof(s->channel))
        return 1;
    return ssh_get_error_code(session) != SSH_REQUEST_DENIED;
}

/* "<what> <path>: <libssh error> [<SFTP status>]" for the last failure */
static void sftp_error_text(ssh_sftp_ctx *s, const char *what, const char *path,
                            char *buf, size_t len) {
    ssh_session session = s->client != NULL ? s->client->session : NULL;
    const char *err = session != NULL ? ssh_get_error(session) : NULL;
    if (err == NULL || err[0] == '\0')
        err = "SFTP error";
    if (session != NULL && s->sftp != NULL &&
        ssh_get_error_code(session) == SSH_REQUEST_DENIED &&
        sftp_get_error(s->sftp) != SSH_FX_OK) {
        snprintf(buf, len, "%s %s: %s [%s]", what, path, err,
                 sftp_fx_name(sftp_get_error(s->sftp)));
    } else {
        snprintf(buf, len, "%s %s: %s", what, path, err);
    }
}

static void sftp_op_set_error(ssh_sftp_op *op, const char *msg) {
    if (op->error == NULL)
        ACTON_STORE(op, op->error, acton_strdup(msg));
}

/* A libssh call of op failed: SFTP_RUN_FATAL with the reason in s->fatal if
 * that broke the session, otherwise op->error is set and the operation
 * cleans up and reports it (SFTP_RUN_DONE). */
static sftp_run_t sftp_op_failed(ssh_sftp_ctx *s, ssh_sftp_op *op,
                                 const char *what, const char *path) {
    char buf[SFTP_ERRLEN];
    sftp_error_text(s, what, path, buf, sizeof(buf));
    if (sftp_failure_is_fatal(s)) {
        snprintf(s->fatal, sizeof(s->fatal), "%s", buf);
        return SFTP_RUN_FATAL;
    }
    sftp_op_set_error(op, buf);
    return SFTP_RUN_DONE;
}

static void sftp_notify_open(ssh_sftp_ctx *s, const char *err) {
    if (s->open_notified)
        return;
    s->open_notified = 1;
    if (err == NULL)
        s->open_succeeded = 1;
    if (s->on_open != NULL) {
        $action2 f = s->on_open;
        SSH_DELIVER(f, s->actor, err != NULL ? (B_value)sftp_str(err) : B_None);
    }
}

static void sftp_notify_close(ssh_sftp_ctx *s, const char *reason) {
    if (s->close_notified || !s->open_succeeded)
        return;
    s->close_notified = 1;
    if (s->on_close != NULL) {
        $action2 f = s->on_close;
        SSH_DELIVER(f, s->actor, sftp_str(reason));
    }
}

/* Report the end of op to its on_done. err NULL is success; result is the
 * attributes of stat and lstat and the path of realpath. */
static void sftp_op_report(sshQ_libQ_Sftp actor, ssh_sftp_op *op,
                           const char *err, B_value result) {
    B_value e = err != NULL ? (B_value)sftp_str(err) : B_None;
    if (op->on_done == NULL)
        return;
    switch (op->kind) {
    case SFTP_OP_STAT:
    case SFTP_OP_LSTAT:
    case SFTP_OP_REALPATH: {
        $action3 f = ($action3)op->on_done;
        SSH_DELIVER(f, actor, err == NULL ? result : B_None, e);
        break;
    }
    case SFTP_OP_LISTDIR: {
        $action3 f = ($action3)op->on_done;
        B_list entries = err == NULL && op->entries != NULL ? op->entries : B_listD_new(0);
        SSH_DELIVER(f, actor, entries, e);
        break;
    }
    default: {
        $action2 f = ($action2)op->on_done;
        SSH_DELIVER(f, actor, e);
        break;
    }
    }
    /* Nothing is delivered for op after this; let the GC have what it holds */
    op->on_done = NULL;
    op->on_data = NULL;
    op->data = NULL;
    op->entries = NULL;
}

/* Free a file or directory handle without a CLOSE to the server, for a
 * session that ends: the server closes the handles of a channel that
 * closes. The structs are public in sftp.h, and libssh allocates them and
 * their fields with the libc allocator. */
static void sftp_discard_file(sftp_file file) {
    if (file == NULL)
        return;
    if (file->handle != NULL)
        ssh_string_free(file->handle);
    free(file->name);
    free(file);
}

static void sftp_discard_dir(sftp_dir dir) {
    if (dir == NULL)
        return;
    if (dir->handle != NULL)
        ssh_string_free(dir->handle);
    if (dir->buffer != NULL)
        ssh_buffer_free(dir->buffer);
    free(dir->name);
    free(dir);
}

/* Spend n bytes of the run's budget. False once it is used up: the
 * caller stops, returns SFTP_RUN_AGAIN and the session runs again on the
 * next turn of the event loop. */
static int sftp_spend(ssh_sftp_ctx *s, size_t n) {
    s->budget -= n < SFTP_STEP_MIN_COST ? SFTP_STEP_MIN_COST : (int64_t)n;
    if (s->budget > 0)
        return 1;
    s->yield = 1;
    return 0;
}

/* A turn of the event loop for c: the sessions that used up their budget
 * may run again. client_pump_io drives c many times in one turn while data
 * keeps arriving, so the budget is per turn, not per run. */
static void sftp_new_turn(ssh_client_ctx *c) {
    for (ssh_sftp_ctx *s = c->sftps; s != NULL; s = s->next)
        s->yield = 0;
}

static int sftp_wants_run(ssh_client_ctx *c) {
    for (ssh_sftp_ctx *s = c->sftps; s != NULL; s = s->next) {
        if (s->yield && s->state != SFTP_SESS_CLOSED)
            return 1;
    }
    return 0;
}

static void sftp_ring_push(ssh_sftp_op *op, sftp_aio aio, uint64_t offset, uint32_t len) {
    int i = (op->ring_head + op->ring_count) % op->ring_cap;
    op->ring[i].aio = aio;
    op->ring[i].offset = offset;
    op->ring[i].len = len;
    op->ring_count++;
}

static void sftp_ring_pop(ssh_sftp_op *op) {
    op->ring[op->ring_head].aio = NULL;
    op->ring_head = (op->ring_head + 1) % op->ring_cap;
    op->ring_count--;
}

/* Release the libssh objects of an operation that is abandoned */
static void sftp_op_release(ssh_sftp_op *op) {
    while (op->ring_count > 0) {
        sftp_aio aio = op->ring[op->ring_head].aio;
        if (aio != NULL)
            sftp_aio_free(aio);
        sftp_ring_pop(op);
    }
    sftp_discard_file(op->file);
    op->file = NULL;
    sftp_discard_dir(op->dir);
    op->dir = NULL;
}

/* End the session: fail its operations with reason, free its libssh
 * objects and report on_open(reason) or on_close(reason). Leaves s on
 * c->sftps; client_drive_sftps and client_abort_sftps retire it. */
static void sftp_finalize(ssh_sftp_ctx *s, const char *reason) {
    if (s->state == SFTP_SESS_CLOSED)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("sftp finalize: ctx=%p state=%d reason=%s", (void *)s, (int)s->state, reason);
    s->state = SFTP_SESS_CLOSED;
    sshQ_libQ_Sftp actor = s->actor;

    while (s->ops != NULL) {
        ssh_sftp_op *op = s->ops;
        ACTON_STORE(s, s->ops, op->next);
        sftp_op_release(op);
        sftp_op_report(actor, op, reason, NULL);
    }
    s->ops_tail = NULL;

    /* sftp_free() sends EOF and closes the channel, without waiting */
    if (s->sftp != NULL) {
        sftp_free(s->sftp);
        s->sftp = NULL;
        s->channel = NULL;
    } else if (s->channel != NULL) {
        ssh_channel_free(s->channel);
        s->channel = NULL;
    }

    if (s->open_succeeded)
        sftp_notify_close(s, reason);
    else
        sftp_notify_open(s, reason);
    if (actor != NULL)
        actor->_sftp = NULL;
    s->actor = NULL;
    s->on_open = NULL;
    s->on_close = NULL;
}

static sftp_run_t sftp_close_file(ssh_sftp_ctx *s, ssh_sftp_op *op, const char *what) {
    const char *path = op->cpath;
    if (op->file != NULL) {
        int rc = sftp_close(op->file);
        if (rc == SSH_AGAIN) {
            sftp_count_again();
            return SFTP_RUN_AGAIN;
        }
        /* sftp_close() freed the file */
        op->file = NULL;
        if (rc != SSH_OK) {
            char buf[SFTP_ERRLEN];
            snprintf(buf, sizeof(buf), "%s (close)", what);
            if (sftp_op_failed(s, op, buf, path) == SFTP_RUN_FATAL)
                return SFTP_RUN_FATAL;
        }
    }
    sftp_op_report(s->actor, op, op->error, NULL);
    return SFTP_RUN_DONE;
}

static sftp_run_t sftp_transfer_put(ssh_sftp_ctx *s, ssh_sftp_op *op) {
    ssh_session session = s->client->session;
    const char *path = op->cpath;
    uint64_t size = (uint64_t)op->data->nbytes;
    while (sftp_spend(s, 0)) {
        int progress = 0;
        /* Collect the replies, oldest first. Each ends its request even
         * when the operation has failed, so that no reply comes for a
         * request libssh has forgotten. */
        while (op->ring_count > 0) {
            sftp_aio_slot_t *slot = &op->ring[op->ring_head];
            uint32_t len = slot->len;
            ssize_t rc = sftp_aio_wait_write(&slot->aio);
            if (rc == SSH_AGAIN) {
                sftp_count_again();
                break;
            }
            /* sftp_aio_wait_write() freed the aio */
            sftp_ring_pop(op);
            progress = 1;
            if (rc < 0) {
                if (sftp_op_failed(s, op, "put", path) == SFTP_RUN_FATAL)
                    return SFTP_RUN_FATAL;
                continue;
            }
            if ((uint64_t)rc != len && op->error == NULL) {
                char buf[SFTP_ERRLEN];
                snprintf(buf, sizeof(buf), "put %s: the server wrote %zd of %u bytes",
                         path, rc, (unsigned)len);
                sftp_op_set_error(op, buf);
            }
            op->done += (uint64_t)rc;
            if (!sftp_spend(s, 0))
                break;
        }
        /* Keep max_inflight requests in flight. While libssh has not passed
         * everything to the socket, new requests wait, and this session
         * runs again when the socket is writable: that bounds what a
         * connection buffers, and the sessions on it take turns. */
        while (op->error == NULL && op->ring_count < op->ring_cap && op->offset < size &&
               !session_has_pending_write(session)) {
            uint64_t left = size - op->offset;
            size_t n = left < s->write_chunk ? (size_t)left : s->write_chunk;
            sftp_aio aio = NULL;
            ssize_t rc = sftp_aio_begin_write(op->file, op->data->str + op->offset, n, &aio);
            if (rc < 0 || aio == NULL) {
                if (sftp_op_failed(s, op, "put", path) == SFTP_RUN_FATAL)
                    return SFTP_RUN_FATAL;
                break;
            }
            sftp_ring_push(op, aio, op->offset, (uint32_t)rc);
            op->offset += (uint64_t)rc;
            progress = 1;
            if (!sftp_spend(s, (size_t)rc))
                break;
        }
        if (op->ring_count == 0 && (op->error != NULL || op->offset >= size))
            return SFTP_RUN_DONE;
        if (!progress)
            return SFTP_RUN_AGAIN;
    }
    return SFTP_RUN_AGAIN;
}

static sftp_run_t sftp_transfer_get(ssh_sftp_ctx *s, ssh_sftp_op *op) {
    ssh_session session = s->client->session;
    const char *path = op->cpath;
    while (sftp_spend(s, 0)) {
        int progress = 0;
        while (op->ring_count > 0) {
            sftp_aio_slot_t *slot = &op->ring[op->ring_head];
            uint64_t offset = slot->offset;
            uint32_t len = slot->len;
            ssize_t rc = sftp_aio_wait_read(&slot->aio, op->scratch, s->read_chunk);
            if (rc == SSH_AGAIN) {
                sftp_count_again();
                break;
            }
            /* sftp_aio_wait_read() freed the aio */
            sftp_ring_pop(op);
            progress = 1;
            if (rc < 0) {
                if (sftp_op_failed(s, op, "get", path) == SFTP_RUN_FATAL)
                    return SFTP_RUN_FATAL;
                continue;
            }
            /* After an error, the end of the file or a short read, the
             * replies in flight are for offsets past a gap: drop them. */
            if (op->error != NULL || op->eof || op->resync || offset != op->done)
                continue;
            if (rc == 0) {
                op->eof = 1;
                continue;
            }
            if (op->on_data != NULL) {
                B_bytes chunk = actBytesFromCStringLengthCopy((const char *)op->scratch, (int64_t)rc);
                $action2 f = ($action2)op->on_data;
                SSH_DELIVER(f, s->actor, chunk);
            }
            op->done += (uint64_t)rc;
            /* A server may send less than asked before the end of the
             * file; the requests after this one then leave a gap. */
            if ((uint64_t)rc < len)
                op->resync = 1;
            if (!sftp_spend(s, (size_t)rc))
                break;
        }
        if (op->resync && op->ring_count == 0) {
            sftp_seek64(op->file, op->done);
            op->offset = op->done;
            op->resync = 0;
        }
        while (op->error == NULL && !op->eof && !op->resync &&
               op->ring_count < op->ring_cap && !session_has_pending_write(session)) {
            sftp_aio aio = NULL;
            ssize_t rc = sftp_aio_begin_read(op->file, s->read_chunk, &aio);
            if (rc < 0 || aio == NULL) {
                if (sftp_op_failed(s, op, "get", path) == SFTP_RUN_FATAL)
                    return SFTP_RUN_FATAL;
                break;
            }
            sftp_ring_push(op, aio, op->offset, (uint32_t)rc);
            op->offset += (uint64_t)rc;
            progress = 1;
        }
        if (op->ring_count == 0 && (op->error != NULL || op->eof))
            return SFTP_RUN_DONE;
        if (!progress)
            return SFTP_RUN_AGAIN;
    }
    return SFTP_RUN_AGAIN;
}

/* put and get: open, transfer, close */
static sftp_run_t sftp_step_transfer(ssh_sftp_ctx *s, ssh_sftp_op *op) {
    int put = op->kind == SFTP_OP_PUT;
    const char *what = put ? "put" : "get";
    const char *path = op->cpath;
    if (op->step == SFTP_STEP_START) {
        int flags = put ? (O_WRONLY | O_CREAT | O_TRUNC) : O_RDONLY;
        sftp_file file = sftp_open(s->sftp, path, flags, (mode_t)(put ? op->mode : 0));
        if (file == NULL) {
            if (sftp_is_pending(s->sftp)) {
                sftp_count_again();
                return SFTP_RUN_AGAIN;
            }
            if (sftp_op_failed(s, op, what, path) == SFTP_RUN_FATAL)
                return SFTP_RUN_FATAL;
            sftp_op_report(s->actor, op, op->error, NULL);
            return SFTP_RUN_DONE;
        }
        op->file = file;
        op->ring_cap = s->max_inflight;
        ACTON_STORE(op, op->ring, acton_malloc_atomic(sizeof(sftp_aio_slot_t) * (size_t)op->ring_cap));
        memset(op->ring, 0, sizeof(sftp_aio_slot_t) * (size_t)op->ring_cap);
        if (!put)
            ACTON_STORE(op, op->scratch, acton_malloc_atomic(s->read_chunk));
        op->step = SFTP_STEP_TRANSFER;
    }
    if (op->step == SFTP_STEP_TRANSFER) {
        sftp_run_t rc = put ? sftp_transfer_put(s, op) : sftp_transfer_get(s, op);
        if (rc != SFTP_RUN_DONE)
            return rc;
        op->step = SFTP_STEP_CLOSE;
    }
    return sftp_close_file(s, op, what);
}

static B_value sftp_attributes_value(sftp_attributes a, const char *name) {
    const char *kind = "unknown";
    uint32_t fmt = a->permissions & 0170000;
    if ((a->flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 && fmt != 0) {
        if (fmt == 0100000)
            kind = "file";
        else if (fmt == 0040000)
            kind = "dir";
        else if (fmt == 0120000)
            kind = "symlink";
        else
            kind = "special";
    } else {
        switch (a->type) {
        case SSH_FILEXFER_TYPE_REGULAR: kind = "file"; break;
        case SSH_FILEXFER_TYPE_DIRECTORY: kind = "dir"; break;
        case SSH_FILEXFER_TYPE_SYMLINK: kind = "symlink"; break;
        case SSH_FILEXFER_TYPE_SPECIAL: kind = "special"; break;
        default: break;
        }
    }
    uint64_t atime = a->atime64 != 0 ? a->atime64 : a->atime;
    uint64_t mtime = a->mtime64 != 0 ? a->mtime64 : a->mtime;
    return (B_value)sshQ_libQ_SftpAttributesG_new(
        sftp_str(name), actStrFromCString(kind),
        (int64_t)a->size, (int64_t)a->permissions,
        (int64_t)a->uid, (int64_t)a->gid,
        (int64_t)atime, (int64_t)mtime);
}

static sftp_run_t sftp_step_listdir(ssh_sftp_ctx *s, ssh_sftp_op *op) {
    const char *path = op->cpath;
    if (op->step == SFTP_STEP_START) {
        sftp_dir dir = sftp_opendir(s->sftp, path);
        if (dir == NULL) {
            if (sftp_is_pending(s->sftp)) {
                sftp_count_again();
                return SFTP_RUN_AGAIN;
            }
            if (sftp_op_failed(s, op, "listdir", path) == SFTP_RUN_FATAL)
                return SFTP_RUN_FATAL;
            sftp_op_report(s->actor, op, op->error, NULL);
            return SFTP_RUN_DONE;
        }
        op->dir = dir;
        ACTON_STORE(op, op->entries, B_listD_new(0));
        op->step = SFTP_STEP_LIST;
    }
    while (op->step == SFTP_STEP_LIST) {
        sftp_attributes a = sftp_readdir(s->sftp, op->dir);
        if (a != NULL) {
            const char *name = a->name != NULL ? a->name : "";
            if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0)
                B_list_base_append((B_list_base)op->entries, sftp_attributes_value(a, name));
            sftp_attributes_free(a);
            /* A packet of entries is read at a time; this bounds what one
             * run converts */
            if (!sftp_spend(s, 256))
                return SFTP_RUN_AGAIN;
            continue;
        }
        if (sftp_dir_eof(op->dir)) {
            op->step = SFTP_STEP_CLOSE;
            break;
        }
        if (sftp_is_pending(s->sftp)) {
            sftp_count_again();
            return SFTP_RUN_AGAIN;
        }
        /* sftp_readdir() reports a status other than the end of the list
         * with SSH_FATAL ("Unknown error status"), but the reply was read
         * whole: only a broken channel or session ends the session here. */
        ssh_session session = s->client->session;
        if (session == NULL || ssh_channel_is_closed(s->channel) || ssh_channel_is_eof(s->channel) ||
            (ssh_get_status(session) & (SSH_CLOSED | SSH_CLOSED_ERROR)) ||
            sftp_get_error(s->sftp) == SSH_FX_OK || sftp_get_error(s->sftp) == SSH_FX_BAD_MESSAGE) {
            if (sftp_op_failed(s, op, "listdir", path) == SFTP_RUN_FATAL)
                return SFTP_RUN_FATAL;
        } else {
            char buf[SFTP_ERRLEN];
            snprintf(buf, sizeof(buf), "listdir %s: SFTP server: readdir failed [%s]",
                     path, sftp_fx_name(sftp_get_error(s->sftp)));
            sftp_op_set_error(op, buf);
        }
        op->step = SFTP_STEP_CLOSE;
    }
    if (op->dir != NULL) {
        int rc = sftp_closedir(op->dir);
        if (rc == SSH_AGAIN) {
            sftp_count_again();
            return SFTP_RUN_AGAIN;
        }
        /* sftp_closedir() freed the dir */
        op->dir = NULL;
        if (rc != SSH_OK && sftp_op_failed(s, op, "listdir (close)", path) == SFTP_RUN_FATAL)
            return SFTP_RUN_FATAL;
    }
    sftp_op_report(s->actor, op, op->error, NULL);
    return SFTP_RUN_DONE;
}

/* The operations made of one request */
static sftp_run_t sftp_step_single(ssh_sftp_ctx *s, ssh_sftp_op *op) {
    const char *path = op->cpath;
    const char *what = "";
    B_value result = B_None;
    int failed = 0;
    switch (op->kind) {
    case SFTP_OP_STAT:
    case SFTP_OP_LSTAT: {
        what = op->kind == SFTP_OP_STAT ? "stat" : "lstat";
        sftp_attributes a = op->kind == SFTP_OP_STAT ? sftp_stat(s->sftp, path)
                                                      : sftp_lstat(s->sftp, path);
        if (a == NULL) {
            if (sftp_is_pending(s->sftp)) {
                sftp_count_again();
                return SFTP_RUN_AGAIN;
            }
            failed = 1;
            break;
        }
        result = sftp_attributes_value(a, path);
        sftp_attributes_free(a);
        break;
    }
    case SFTP_OP_REALPATH: {
        what = "realpath";
        char *resolved = sftp_canonicalize_path(s->sftp, path);
        if (resolved == NULL) {
            if (sftp_is_pending(s->sftp)) {
                sftp_count_again();
                return SFTP_RUN_AGAIN;
            }
            failed = 1;
            break;
        }
        result = (B_value)sftp_str(resolved);
        ssh_string_free_char(resolved);
        break;
    }
    default: {
        int rc = SSH_ERROR;
        switch (op->kind) {
        case SFTP_OP_MKDIR:
            what = "mkdir";
            rc = sftp_mkdir(s->sftp, path, (mode_t)op->mode);
            break;
        case SFTP_OP_RMDIR:
            what = "rmdir";
            rc = sftp_rmdir(s->sftp, path);
            break;
        case SFTP_OP_REMOVE:
            what = "remove";
            rc = sftp_unlink(s->sftp, path);
            break;
        case SFTP_OP_RENAME:
            what = "rename";
            rc = sftp_rename(s->sftp, path, op->cpath2);
            break;
        default:
            break;
        }
        if (rc == SSH_AGAIN) {
            sftp_count_again();
            return SFTP_RUN_AGAIN;
        }
        failed = rc != SSH_OK;
        break;
    }
    }
    if (failed && sftp_op_failed(s, op, what, path) == SFTP_RUN_FATAL)
        return SFTP_RUN_FATAL;
    sftp_op_report(s->actor, op, op->error, result);
    return SFTP_RUN_DONE;
}

static sftp_run_t sftp_op_step(ssh_sftp_ctx *s, ssh_sftp_op *op) {
    switch (op->kind) {
    case SFTP_OP_PUT:
    case SFTP_OP_GET:
        return sftp_step_transfer(s, op);
    case SFTP_OP_LISTDIR:
        return sftp_step_listdir(s, op);
    default:
        return sftp_step_single(s, op);
    }
}

/* Advance s as far as it goes without waiting */
static void sftp_step(ssh_client_ctx *c, ssh_sftp_ctx *s) {
    char errmsg[SFTP_ERRLEN];
    if (s->state == SFTP_SESS_INIT) {
        /* SFTP is request and reply. With Nagle's algorithm the end of a
         * request that does not fill a segment waits for the ACK of the
         * one before, which the server delays (40 ms on Linux): one
         * request in flight then makes about 30 requests a second. */
        if (!c->sftp_nodelay && c->fd >= 0) {
            int one = 1;
            if (setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 && ssh_debug_enabled)
                ssh_debug_log("sftp: TCP_NODELAY failed: %s", strerror(errno));
            c->sftp_nodelay = 1;
        }
        s->channel = ssh_channel_new(c->session);
        if (s->channel == NULL) {
            sftp_finalize(s, "Failed to create SFTP channel");
            return;
        }
        s->state = SFTP_SESS_OPENING;
    }
    if (s->state == SFTP_SESS_OPENING) {
        int rc = ssh_channel_open_session(s->channel);
        if (rc == SSH_AGAIN) {
            sftp_count_again();
            return;
        }
        if (rc != SSH_OK) {
            format_session_error(c->session, "Failed to open SFTP channel", errmsg, sizeof(errmsg));
            sftp_finalize(s, errmsg);
            return;
        }
        s->state = SFTP_SESS_SUBSYSTEM;
    }
    if (s->state == SFTP_SESS_SUBSYSTEM) {
        int rc = ssh_channel_request_sftp(s->channel);
        if (rc == SSH_AGAIN) {
            sftp_count_again();
            /* The peer sends nothing after its close, so no reply comes */
            if (ssh_channel_is_closed(s->channel))
                sftp_finalize(s, "SFTP channel closed by server");
            return;
        }
        if (rc != SSH_OK) {
            format_session_error(c->session, "SFTP subsystem request failed", errmsg, sizeof(errmsg));
            sftp_finalize(s, errmsg);
            return;
        }
        s->sftp = sftp_new_channel(c->session, s->channel);
        if (s->sftp == NULL) {
            format_session_error(c->session, "Failed to create SFTP session", errmsg, sizeof(errmsg));
            sftp_finalize(s, errmsg);
            return;
        }
        if (sftp_set_blocking(s->sftp, 0) != SSH_OK) {
            format_session_error(c->session, "Failed to make the SFTP session non-blocking", errmsg, sizeof(errmsg));
            sftp_finalize(s, errmsg);
            return;
        }
        s->state = SFTP_SESS_HANDSHAKE;
    }
    if (s->state == SFTP_SESS_HANDSHAKE) {
        int rc = sftp_init(s->sftp);
        if (rc == SSH_AGAIN) {
            sftp_count_again();
            return;
        }
        if (rc != SSH_OK) {
            format_session_error(c->session, "SFTP init failed", errmsg, sizeof(errmsg));
            sftp_finalize(s, errmsg);
            return;
        }
        s->read_chunk = s->chunk_size;
        s->write_chunk = s->chunk_size;
        sftp_limits_t limits = sftp_limits(s->sftp);
        if (limits != NULL) {
            if (limits->max_read_length > 0 && limits->max_read_length < s->read_chunk)
                s->read_chunk = (uint32_t)limits->max_read_length;
            if (limits->max_write_length > 0 && limits->max_write_length < s->write_chunk)
                s->write_chunk = (uint32_t)limits->max_write_length;
            sftp_limits_free(limits);
        }
        s->state = SFTP_SESS_READY;
        if (ssh_debug_enabled)
            ssh_debug_log("sftp ready: ctx=%p version=%d read_chunk=%u write_chunk=%u",
                          (void *)s, sftp_server_version(s->sftp), s->read_chunk, s->write_chunk);
        sftp_notify_open(s, NULL);
    }
    if (s->state != SFTP_SESS_READY)
        return;
    while (s->ops != NULL) {
        ssh_sftp_op *op = s->ops;
        sftp_run_t rc = sftp_op_step(s, op);
        if (rc == SFTP_RUN_AGAIN)
            return;
        if (rc == SFTP_RUN_FATAL) {
            /* Copied: finalize reports it after s->fatal may change */
            snprintf(errmsg, sizeof(errmsg), "%s", s->fatal);
            sftp_finalize(s, errmsg);
            return;
        }
        ACTON_STORE(s, s->ops, op->next);
        if (s->ops == NULL)
            s->ops_tail = NULL;
        op->next = NULL;
        if (s->ops != NULL && !sftp_spend(s, 0))
            return;
    }
    /* Idle: notice a server that has ended the session */
    if (ssh_channel_is_closed(s->channel) || ssh_channel_is_eof(s->channel))
        sftp_finalize(s, "SFTP channel closed by server");
}

static void sftp_drive(ssh_client_ctx *c, ssh_sftp_ctx *s) {
    if (s->state == SFTP_SESS_CLOSED || c->state != CLIENT_STATE_READY || c->session == NULL)
        return;
    /* Used up its budget in this turn of the event loop */
    if (s->yield)
        return;
    uint64_t start = sftp_now_ns();
    s->budget = SFTP_STEP_BUDGET;
    sftp_step(c, s);
    sftp_count_step(sftp_now_ns() - start);
}

static void client_retire_sftp(ssh_client_ctx *c, ssh_sftp_ctx *s) {
    ACTON_STORE(s, s->next, c->retired_sftps);
    ACTON_STORE(c, c->retired_sftps, s);
}

static void client_drive_sftps(ssh_client_ctx *c) {
    ssh_sftp_ctx *prev = NULL;
    ssh_sftp_ctx *s = c->sftps;
    while (s != NULL) {
        ssh_sftp_ctx *next = s->next;
        sftp_drive(c, s);
        if (s->state == SFTP_SESS_CLOSED) {
            if (prev != NULL) {
                ACTON_STORE(prev, prev->next, next);
            } else {
                ACTON_STORE(c, c->sftps, next);
            }
            client_retire_sftp(c, s);
        } else {
            prev = s;
        }
        s = next;
    }
    /* Take turns: the session that went first goes last next time, since
     * new requests wait while libssh still has data for the socket. */
    if (c->sftps != NULL && c->sftps->next != NULL) {
        ssh_sftp_ctx *first = c->sftps;
        ssh_sftp_ctx *last = first;
        while (last->next != NULL)
            last = last->next;
        ACTON_STORE(c, c->sftps, first->next);
        ACTON_STORE(last, last->next, first);
        first->next = NULL;
    }
}

static void client_abort_sftps(ssh_client_ctx *c, const char *reason) {
    ssh_sftp_ctx *s = c->sftps;
    while (s != NULL) {
        ssh_sftp_ctx *next = s->next;
        sftp_finalize(s, reason);
        client_retire_sftp(c, s);
        s = next;
    }
    c->sftps = NULL;
}

static void client_free_retired_sftps(ssh_client_ctx *c) {
    ssh_sftp_ctx *s = c->retired_sftps;
    c->retired_sftps = NULL;
    while (s != NULL) {
        ssh_sftp_ctx *next = s->next;
        s->next = NULL;
        acton_free(s);
        s = next;
    }
}

/* Report the end of an operation that cannot run, with no context */
static void sftp_reject_op(sshQ_libQ_Sftp sftp, ssh_sftp_op *op, const char *err) {
    sftp_op_report(sftp, op, err, NULL);
}

/* A NUL-terminated GC copy of path, for libssh, which takes C strings, or
 * NULL if path contains a NUL, where a C string would end. The copy lives
 * as long as the operation that holds it. */
static const char *sftp_path_cstring(B_str path) {
    if (memchr(path->str, 0, (size_t)path->nbytes) != NULL)
        return NULL;
    char *copy = acton_malloc_atomic((size_t)path->nbytes + 1);
    memcpy(copy, path->str, (size_t)path->nbytes);
    copy[path->nbytes] = '\0';
    return copy;
}

/* Queue op on the session of sftp and drive it. */
static void sftp_submit(sshQ_libQ_Client self, sshQ_libQ_Sftp sftp, ssh_sftp_op *op) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_sftp_ctx *s = sftp_from_actor(sftp);
    if (c == NULL || s == NULL || s->client != c || s->state == SFTP_SESS_CLOSED) {
        sftp_reject_op(sftp, op, "SFTP session is closed");
        return;
    }
    op->cpath = sftp_path_cstring(op->path);
    if (op->cpath != NULL && op->kind == SFTP_OP_RENAME)
        op->cpath2 = sftp_path_cstring(op->path2);
    if (op->cpath == NULL || (op->kind == SFTP_OP_RENAME && op->cpath2 == NULL)) {
        sftp_reject_op(sftp, op, "NUL byte in SFTP path");
        return;
    }
    if (s->ops_tail != NULL) {
        ACTON_STORE(s->ops_tail, s->ops_tail->next, op);
    } else {
        ACTON_STORE(s, s->ops, op);
    }
    ACTON_STORE(s, s->ops_tail, op);
    if (c->state == CLIENT_STATE_READY)
        client_drive(c);
}

static ssh_sftp_op *sftp_new_op(sftp_op_kind_t kind, B_str path, $action on_done) {
    ssh_sftp_op *op = acton_calloc(1, sizeof(ssh_sftp_op));
    op->kind = kind;
    op->step = SFTP_STEP_START;
    op->path = path;
    op->on_done = on_done;
    return op;
}

$R sshQ_libQ_ClientD__sftp_createG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Sftp sftp,
                                         $action on_open, $action on_close,
                                         int64_t max_inflight, int64_t chunk_size) {
    ssh_client_ctx *c = client_from_actor(self);
    const char *err = NULL;
    if (c == NULL)
        err = "Client is closed";
    else if (c->state == CLIENT_STATE_CLOSING || c->state == CLIENT_STATE_CLOSED ||
             c->state == CLIENT_STATE_ERROR)
        err = "Client is closed";
    if (err != NULL) {
        if (on_open) {
            $action2 f = ($action2)on_open;
            SSH_DELIVER(f, sftp, actStrFromCString(err));
        }
        return $R_CONT(c$cont, B_None);
    }

    ssh_sftp_ctx *s = acton_calloc(1, sizeof(ssh_sftp_ctx));
    s->client = c;
    s->actor = sftp;
    s->state = SFTP_SESS_INIT;
    if (max_inflight < 1)
        max_inflight = 1;
    if (max_inflight > SFTP_MAX_INFLIGHT)
        max_inflight = SFTP_MAX_INFLIGHT;
    if (chunk_size < SFTP_MIN_CHUNK)
        chunk_size = SFTP_MIN_CHUNK;
    if (chunk_size > SFTP_MAX_CHUNK)
        chunk_size = SFTP_MAX_CHUNK;
    s->max_inflight = (int)max_inflight;
    s->chunk_size = (uint32_t)chunk_size;
    s->on_open = ($action2)on_open;
    s->on_close = ($action2)on_close;

    s->next = c->sftps;
    ACTON_STORE(c, c->sftps, s);
    ACTON_STORE(sftp, sftp->_sftp, s);

    if (c->state == CLIENT_STATE_READY)
        client_drive(c);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__sftp_putG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Sftp sftp,
                                      B_str path, B_bytes data, int64_t mode, $action on_done) {
    ssh_sftp_op *op = sftp_new_op(SFTP_OP_PUT, path, on_done);
    op->data = data;
    op->mode = mode;
    sftp_submit(self, sftp, op);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__sftp_getG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Sftp sftp,
                                      B_str path, $action on_data, $action on_done) {
    ssh_sftp_op *op = sftp_new_op(SFTP_OP_GET, path, on_done);
    op->on_data = on_data;
    sftp_submit(self, sftp, op);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__sftp_simpleG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Sftp sftp,
                                         int64_t kind, B_str path, B_str path2, int64_t mode,
                                         $action on_done) {
    sftp_op_kind_t k;
    switch (kind) {
    case SFTP_OP_MKDIR:
    case SFTP_OP_RMDIR:
    case SFTP_OP_REMOVE:
    case SFTP_OP_RENAME:
        k = (sftp_op_kind_t)kind;
        break;
    default:
        k = SFTP_OP_MKDIR;
        break;
    }
    ssh_sftp_op *op = sftp_new_op(k, path, on_done);
    op->path2 = path2;
    op->mode = mode;
    if (k != (sftp_op_kind_t)kind) {
        sftp_reject_op(sftp, op, "Unknown SFTP operation");
        return $R_CONT(c$cont, B_None);
    }
    sftp_submit(self, sftp, op);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__sftp_statG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Sftp sftp,
                                       B_str path, bool follow, $action on_done) {
    ssh_sftp_op *op = sftp_new_op(follow ? SFTP_OP_STAT : SFTP_OP_LSTAT, path, on_done);
    sftp_submit(self, sftp, op);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__sftp_listdirG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Sftp sftp,
                                          B_str path, $action on_done) {
    ssh_sftp_op *op = sftp_new_op(SFTP_OP_LISTDIR, path, on_done);
    sftp_submit(self, sftp, op);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__sftp_realpathG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Sftp sftp,
                                           B_str path, $action on_done) {
    ssh_sftp_op *op = sftp_new_op(SFTP_OP_REALPATH, path, on_done);
    sftp_submit(self, sftp, op);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ClientD__sftp_closeG_local(sshQ_libQ_Client self, $Cont c$cont, sshQ_libQ_Sftp sftp) {
    ssh_client_ctx *c = client_from_actor(self);
    ssh_sftp_ctx *s = sftp_from_actor(sftp);
    if (c == NULL || s == NULL || s->client != c)
        return $R_CONT(c$cont, B_None);
    /* client_drive_sftps retires it */
    sftp_finalize(s, "closed");
    if (c->state == CLIENT_STATE_READY)
        client_drive(c);
    return $R_CONT(c$cont, B_None);
}

/* Like Channel's: it runs only once the actor no longer holds a context,
 * see "Actor/GC/threading model" in the header comment. */
$R sshQ_libQ_SftpD__cleanup_nativeG_local(sshQ_libQ_Sftp self, $Cont c$cont) {
    ssh_sftp_ctx *s = sftp_from_actor(self);
    if (s == NULL || s->state == SFTP_SESS_CLOSED)
        return $R_CONT(c$cont, B_None);
    ssh_client_ctx *c = s->client;
    sftp_finalize(s, "collected");
    if (c != NULL && c->state == CLIENT_STATE_READY)
        client_drive(c);
    return $R_CONT(c$cont, B_None);
}

sshQ_libQ_SftpStats sshQ_libQ_sftp_stats() {
    return sshQ_libQ_SftpStatsG_new(
        (int64_t)__atomic_load_n(&sftp_stat_steps, __ATOMIC_RELAXED),
        (int64_t)__atomic_load_n(&sftp_stat_again, __ATOMIC_RELAXED),
        (int64_t)__atomic_load_n(&sftp_stat_max_step_ns, __ATOMIC_RELAXED),
        (int64_t)__atomic_load_n(&sftp_stat_total_step_ns, __ATOMIC_RELAXED));
}

// --- Server implementation

static void server_notify_listen(ssh_server_ctx *s, const char *err) {
    if (s == NULL)
        return;
    if (s->listen_notified)
        return;
    sshQ_libQ_Server actor = server_actor_ref(s);
    if (s->on_listen) {
        $action2 f = ($action2)s->on_listen;
        SSH_DELIVER(f, actor, err ? actStrFromCStringCopy(err) : B_None);
    }
    s->listen_notified = 1;
    if (err == NULL)
        s->listen_ok = 1;
}

static void server_notify_close(ssh_server_ctx *s, const char *reason) {
    if (s->close_notified)
        return;
    if (!s->listen_ok)
        return;
    sshQ_libQ_Server actor = server_actor_ref(s);
    if (s->on_close) {
        $action2 f = ($action2)s->on_close;
        SSH_DELIVER(f, actor, actStrFromCStringCopy(reason));
    }
    s->close_notified = 1;
}

static void session_notify_close(ssh_server_session_ctx *s, const char *reason) {
    if (s->close_notified)
        return;
    sshQ_libQ_ServerSession actor = session_actor_ref(s);
    if (s->on_close) {
        $action2 f = ($action2)s->on_close;
        SSH_DELIVER(f, actor, actStrFromCStringCopy(reason));
    }
    s->close_notified = 1;
}

static void server_channel_notify_close(ssh_server_channel_ctx *ch, const char *reason) {
    if (ch->close_notified)
        return;
    sshQ_libQ_ServerChannel actor = server_channel_actor_ref(ch);
    if (ch->on_close) {
        $action2 f = ($action2)ch->on_close;
        SSH_DELIVER(f, actor, actStrFromCStringCopy(reason));
    }
    ch->close_notified = 1;
}

static int server_channel_data_cb(ssh_session session, ssh_channel channel, void *data,
                                  uint32_t len, int is_stderr, void *userdata) {
    ssh_server_channel_ctx *ch = (ssh_server_channel_ctx *)userdata;
    (void)session;
    (void)channel;
    if (ch == NULL || ch->state == SCHAN_STATE_CLOSED || ch->state == SCHAN_STATE_ERROR)
        return 0;
    if (len == 0)
        return 0;
    B_bytes out = actBytesFromCStringLengthCopy((const char *)data, len);
    sshQ_libQ_ServerChannel actor = server_channel_actor_ref(ch);
    if (is_stderr) {
        if (ch->on_stderr) {
            $action2 f = ($action2)ch->on_stderr;
            SSH_DELIVER(f, actor, out);
        }
    } else {
        if (ch->on_data) {
            $action2 f = ($action2)ch->on_data;
            SSH_DELIVER(f, actor, out);
        }
    }
    return (int)len;
}

static void server_channel_eof_cb(ssh_session session, ssh_channel channel, void *userdata) {
    ssh_server_channel_ctx *ch = (ssh_server_channel_ctx *)userdata;
    (void)session;
    (void)channel;
    if (ch == NULL)
        return;
    sshQ_libQ_ServerChannel actor = server_channel_actor_ref(ch);
    if (!ch->stdout_eof && ch->on_data) {
        $action2 f = ($action2)ch->on_data;
        SSH_DELIVER(f, actor, B_None);
        ch->stdout_eof = 1;
    }
    if (!ch->stderr_eof && ch->on_stderr) {
        $action2 f = ($action2)ch->on_stderr;
        SSH_DELIVER(f, actor, B_None);
        ch->stderr_eof = 1;
    }
}

static void server_channel_close_cb(ssh_session session, ssh_channel channel, void *userdata) {
    ssh_server_channel_ctx *ch = (ssh_server_channel_ctx *)userdata;
    (void)session;
    (void)channel;
    if (ch == NULL)
        return;
    ch->remote_close_seen = 1;
}

static int server_channel_write_wontblock_cb(ssh_session session, ssh_channel channel,
                                             uint32_t bytes, void *userdata) {
    ssh_server_channel_ctx *ch = (ssh_server_channel_ctx *)userdata;
    (void)session;
    (void)channel;
    if (ch == NULL || ch->state == SCHAN_STATE_CLOSED || ch->state == SCHAN_STATE_ERROR)
        return 0;
    ch->write_wontblock = bytes > 0 ? 1 : 0;
    return 0;
}

static int server_channel_setup_callbacks(ssh_server_channel_ctx *ch) {
    if (ch == NULL || ch->channel == NULL)
        return SSH_ERROR;
    if (ch->callbacks != NULL)
        return SSH_OK;
    struct ssh_channel_callbacks_struct *cb = acton_calloc(1, sizeof(*cb));
    ssh_callbacks_init(cb);
    cb->userdata = ch;
    cb->channel_data_function = server_channel_data_cb;
    cb->channel_eof_function = server_channel_eof_cb;
    cb->channel_close_function = server_channel_close_cb;
    cb->channel_write_wontblock_function = server_channel_write_wontblock_cb;
    if (ssh_add_channel_callbacks(ch->channel, cb) != SSH_OK) {
        acton_free(cb);
        return SSH_ERROR;
    }
    ACTON_STORE(ch, ch->callbacks, cb);
    return SSH_OK;
}

static void server_channel_finalize(ssh_server_channel_ctx *ch) {
    if (ssh_debug_enabled)
        ssh_debug_log("server channel finalize ch=%p state=%d remote_close=%d", (void *)ch, (int)ch->state, ch->remote_close_seen);
    sshQ_libQ_ServerChannel actor = server_channel_actor_ref(ch);
    while (ch->write_head != NULL) {
        server_write_chunk_t *chunk = ch->write_head;
        ACTON_STORE(ch, ch->write_head, chunk->next);
        acton_free(chunk);
    }
    ch->write_tail = NULL;
    ch->write_buffered = 0;
    if (ch->pending_req) {
        ssh_message_reply_default(ch->pending_req);
        ssh_message_free(ch->pending_req);
        ch->pending_req = NULL;
        ch->pending_req_type = SCHAN_REQ_NONE;
    }
    if (ch->channel != NULL) {
        if (ch->callbacks) {
            ssh_remove_channel_callbacks(ch->channel, ch->callbacks);
            acton_free(ch->callbacks);
            ch->callbacks = NULL;
        }
        ssh_channel_free(ch->channel);
        ch->channel = NULL;
    }
    ch->state = SCHAN_STATE_CLOSED;
    if (actor)
        actor->_channel_id = NULL;
    if (!ch->stdout_eof && ch->on_data) {
        $action2 f = ($action2)ch->on_data;
        SSH_DELIVER(f, actor, B_None);
        ch->stdout_eof = 1;
    }
    if (!ch->stderr_eof && ch->on_stderr) {
        $action2 f = ($action2)ch->on_stderr;
        SSH_DELIVER(f, actor, B_None);
        ch->stderr_eof = 1;
    }
    server_channel_notify_close(ch, "closed");
    ch->actor = NULL;
    /* ch stays on s->retired_channels until the session finalizes. Nothing
     * is delivered after this point, so drop the callbacks: each refers to
     * the application actor that handles the channel, which would otherwise
     * stay alive as long as the session. */
    ch->on_data = NULL;
    ch->on_stderr = NULL;
    ch->on_close = NULL;
    ch->on_window_change = NULL;
}

static int server_channel_queue_write(ssh_server_session_ctx *s, ssh_server_channel_ctx *ch,
                                      B_bytes data, int is_stderr) {
    int64_t limit = (s != NULL && s->server != NULL) ? s->server->max_write_buffer : 0;
    if (limit > 0 && data != NULL &&
        ch->write_buffered + (size_t)data->nbytes > (size_t)limit) {
        return -1;
    }
    // The writes read the bytes in one run, so a node is flattened once here
    B_bytes flat = data != NULL ? actBytesFlat(data) : NULL;
    server_write_chunk_t *chunk = acton_calloc(1, sizeof(server_write_chunk_t));
    chunk->data = flat;
    chunk->offset = 0;
    chunk->is_stderr = is_stderr;
    chunk->next = NULL;
    server_write_chunk_t *tail = ch->write_tail;
    if (tail) {
        ACTON_STORE(tail, tail->next, chunk);
    } else {
        ACTON_STORE(ch, ch->write_head, chunk);
    }
    ACTON_STORE(ch, ch->write_tail, chunk);
    if (data != NULL)
        ch->write_buffered += (size_t)data->nbytes;
    return 0;
}

static void server_channel_fail(ssh_server_session_ctx *s, ssh_server_channel_ctx *ch, const char *msg) {
    (void)s;
    if (ch->state == SCHAN_STATE_ERROR || ch->state == SCHAN_STATE_CLOSED)
        return;
    server_channel_notify_close(ch, msg);
    ch->state = SCHAN_STATE_ERROR;
}

static void server_channel_try_write(ssh_server_session_ctx *s, ssh_server_channel_ctx *ch) {
    while (ch->write_head != NULL) {
        server_write_chunk_t *chunk = ch->write_head;
        if (chunk->data->nbytes == chunk->offset) {
            ACTON_STORE(ch, ch->write_head, chunk->next);
            acton_free(chunk);
            if (ch->write_head == NULL)
                ch->write_tail = NULL;
            continue;
        }
        if (!ch->write_wontblock || session_has_pending_write(s->session))
            return;

        size_t remaining = chunk->data->nbytes - chunk->offset;
        if (remaining > SSH_WRITE_CALL_MAX)
            remaining = SSH_WRITE_CALL_MAX;
        int rc;
        if (chunk->is_stderr) {
            rc = ssh_channel_write_stderr(ch->channel, chunk->data->bytes + chunk->offset, (uint32_t)remaining);
        } else {
            rc = ssh_channel_write(ch->channel, chunk->data->bytes + chunk->offset, (uint32_t)remaining);
        }
        if (rc > 0) {
            chunk->offset += (size_t)rc;
            if (ch->write_buffered >= (size_t)rc)
                ch->write_buffered -= (size_t)rc;
            else
                ch->write_buffered = 0;
            if (chunk->offset >= chunk->data->nbytes) {
                ACTON_STORE(ch, ch->write_head, chunk->next);
                acton_free(chunk);
                if (ch->write_head == NULL)
                    ch->write_tail = NULL;
            }
        } else if (rc == 0 || rc == SSH_AGAIN) {
            ch->write_wontblock = 0;
            s->write_ready = 0;
            return;
        } else {
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "SSH server channel write error: %s", ssh_get_error(s->session));
            server_channel_fail(s, ch, errmsg);
            return;
        }
    }
}

static void server_channel_drive(ssh_server_session_ctx *s, ssh_server_channel_ctx *ch) {
    if (ch->state == SCHAN_STATE_CLOSED || ch->state == SCHAN_STATE_ERROR)
        return;

    if (ch->write_head != NULL) {
        server_channel_try_write(s, ch);
        if (ch->state == SCHAN_STATE_ERROR)
            return;
    }

    /* Exit status goes out after all queued data but before EOF/close, with
     * SSH_AGAIN retry on subsequent drive cycles. */
    if (ch->exit_status_pending && !ch->exit_status_sent && ch->write_head == NULL &&
        !session_has_pending_write(s->session)) {
        int rc = ssh_channel_request_send_exit_status(ch->channel, ch->exit_status_value);
        if (rc == SSH_OK) {
            ch->exit_status_sent = 1;
            ch->exit_status_pending = 0;
        } else if (rc == SSH_AGAIN) {
            s->write_ready = 0;
            return;
        } else {
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "SSH server send exit status failed: %s", ssh_get_error(s->session));
            server_channel_fail(s, ch, errmsg);
            return;
        }
    }

    if (ch->send_eof && !ch->eof_sent && ch->write_head == NULL &&
        !ch->exit_status_pending &&
        !session_has_pending_write(s->session)) {
        int rc = ssh_channel_send_eof(ch->channel);
        if (ssh_debug_enabled)
            ssh_debug_log("server channel send_eof rc=%d session=%p ch=%p", rc, (void *)s->session, (void *)ch);
        if (rc == SSH_OK) {
            ch->eof_sent = 1;
        } else if (rc == SSH_AGAIN) {
            s->write_ready = 0;
            return;
        } else {
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "SSH server send EOF failed: %s", ssh_get_error(s->session));
            server_channel_fail(s, ch, errmsg);
            return;
        }
    }

    if (ch->close_requested && !ch->close_sent && ch->write_head == NULL &&
        !ch->exit_status_pending &&
        (!ch->send_eof || ch->eof_sent) &&
        !session_has_pending_write(s->session)) {
        int rc = ssh_channel_close(ch->channel);
        if (ssh_debug_enabled)
            ssh_debug_log("server channel close rc=%d session=%p ch=%p", rc, (void *)s->session, (void *)ch);
        if (rc == SSH_OK) {
            ch->close_sent = 1;
            ch->state = SCHAN_STATE_CLOSING;
        } else if (rc == SSH_AGAIN) {
            s->write_ready = 0;
            return;
        } else {
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "SSH server channel close failed: %s", ssh_get_error(s->session));
            server_channel_fail(s, ch, errmsg);
            return;
        }
    }

    if (ch->channel != NULL && ch->remote_close_seen &&
        ssh_channel_is_closed(ch->channel)) {
        server_channel_finalize(ch);
    }
}

static void session_drive_channels(ssh_server_session_ctx *s) {
    ssh_server_channel_ctx *prev = NULL;
    ssh_server_channel_ctx *ch = s->channels;
    while (ch != NULL) {
        ssh_server_channel_ctx *next = ch->next;
        server_channel_drive(s, ch);
        if (ch->state == SCHAN_STATE_ERROR) {
            server_channel_finalize(ch);
        }
        if (ch->state == SCHAN_STATE_CLOSED || ch->state == SCHAN_STATE_ERROR) {
            if (prev != NULL) {
                ACTON_STORE(prev, prev->next, next);
            } else {
                ACTON_STORE(s, s->channels, next);
            }
            session_retire_channel(s, ch);
        } else {
            prev = ch;
        }
        ch = next;
    }
}

static void session_fail(ssh_server_session_ctx *s, const char *msg) {
    if (s == NULL || s->state == SESSION_STATE_CLOSED || s->state == SESSION_STATE_ERROR)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("server session fail: session=%p %s (state=%d)", (void *)s->session, msg, (int)s->state);
    s->state = SESSION_STATE_ERROR;
    session_close_internal(s, msg, 1);
}

static int session_check_reply_rc(ssh_server_session_ctx *s, int rc, const char *context) {
    if (rc == SSH_OK || rc == SSH_AGAIN)
        return 0;
    char errmsg[256] = {0};
    snprintf(errmsg, sizeof(errmsg), "%s: %s",
             context, s != NULL && s->session != NULL ? ssh_get_error(s->session) : "unknown error");
    session_fail(s, errmsg);
    return -1;
}

/* Return the terminal of a pty-req message as a PtyRequest. The term
 * string belongs to the libssh message, so it is copied. */
static sshQ_libQ_PtyRequest session_pty_request(ssh_message msg) {
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
    const char *term = ssh_message_channel_request_pty_term(msg);
    int cols = ssh_message_channel_request_pty_width(msg);
    int rows = ssh_message_channel_request_pty_height(msg);
    int width_px = ssh_message_channel_request_pty_pxwidth(msg);
    int height_px = ssh_message_channel_request_pty_pxheight(msg);
#ifdef __clang__
#pragma clang diagnostic pop
#endif
    return sshQ_libQ_PtyRequestG_new(actStrFromCStringCopy(term ? term : ""),
                                     (int64_t)cols, (int64_t)rows,
                                     (int64_t)width_px, (int64_t)height_px);
}

/* Read the terminal size of a window-change message. */
static void session_window_size(ssh_message msg, int *cols, int *rows) {
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
    *cols = ssh_message_channel_request_pty_width(msg);
    *rows = ssh_message_channel_request_pty_height(msg);
#ifdef __clang__
#pragma clang diagnostic pop
#endif
}

/* Render a presented public key as an OpenSSH authorized_keys line
 * ("<type> <base64>"), returned as B_bytes for AuthRequest.pubkey so the
 * application can compare it directly against authorized_keys entries.
 * Returns B_None on failure. The key is owned by the libssh message; we only
 * read from it. */
static B_bytes session_pubkey_authkeys_bytes(ssh_key key) {
    if (key == NULL)
        return (B_bytes)B_None;
    const char *type_str = ssh_key_type_to_char(ssh_key_type(key));
    char *b64 = NULL;
    if (ssh_pki_export_pubkey_base64(key, &b64) != SSH_OK || b64 == NULL)
        return (B_bytes)B_None;
    if (type_str == NULL)
        type_str = "";
    size_t tlen = strlen(type_str);
    size_t blen = strlen(b64);
    size_t total = tlen + 1 + blen;
    B_bytes out = (B_bytes)B_None;
    char *line = malloc(total + 1);
    if (line != NULL) {
        memcpy(line, type_str, tlen);
        line[tlen] = ' ';
        memcpy(line + tlen + 1, b64, blen);
        line[total] = '\0';
        out = actBytesFromCStringLengthCopy(line, total);
        free(line);
    }
    ssh_string_free_char(b64);
    return out;
}

static void session_restart_auth_timer(ssh_server_session_ctx *s, double timeout_sec) {
    if (s == NULL)
        return;
    if (timeout_sec <= 0.0)
        return;
    if (s->auth_timer == NULL) {
        ACTON_STORE(s, s->auth_timer, acton_malloc_rescanned(sizeof(uv_timer_t)));
        s->auth_timer->data = s;
        uv_timer_init(get_uv_loop(), s->auth_timer);
    } else {
        if (uv_is_closing((uv_handle_t *)s->auth_timer))
            return;
        uv_timer_stop(s->auth_timer);
    }
    uv_timer_start(s->auth_timer, session_auth_timeout_cb,
                   (uint64_t)(timeout_sec * 1000.0), 0);
}

static void session_start_attach_timer(ssh_server_session_ctx *s) {
    if (s == NULL || s->attach_timer != NULL)
        return;
    ACTON_STORE(s, s->attach_timer, acton_malloc_rescanned(sizeof(uv_timer_t)));
    s->attach_timer->data = s;
    uv_timer_init(get_uv_loop(), s->attach_timer);
    uv_timer_start(s->attach_timer, session_auth_timeout_cb,
                   (uint64_t)(SSH_ATTACH_TIMEOUT_SEC * 1000.0), 0);
}

static void session_start_keyex_timer(ssh_server_session_ctx *s) {
    if (s == NULL)
        return;
    double timeout = s->auth_timeout > SSH_KEYEX_TIMEOUT_SEC ?
                     s->auth_timeout : SSH_KEYEX_TIMEOUT_SEC;
    session_restart_auth_timer(s, timeout);
}

static void session_start_auth_timer(ssh_server_session_ctx *s) {
    session_restart_auth_timer(s, s != NULL ? s->auth_timeout : 0.0);
}

static void session_close_timeout_cb(uv_timer_t *timer) {
    ssh_server_session_ctx *s = (ssh_server_session_ctx *)timer->data;
    if (s == NULL)
        return;
    if (s->state == SESSION_STATE_CLOSING && !s->close_force) {
        if (ssh_debug_enabled)
            ssh_debug_log("server close deadline: session=%p forcing", (void *)s->session);
        session_close_internal(s, "close timeout", 1);
    }
}

static void session_start_close_timer(ssh_server_session_ctx *s) {
    if (s->close_timeout <= 0.0 || s->close_timer != NULL)
        return;
    ACTON_STORE(s, s->close_timer, acton_malloc_rescanned(sizeof(uv_timer_t)));
    s->close_timer->data = s;
    uv_timer_init(get_uv_loop(), s->close_timer);
    uv_timer_start(s->close_timer, session_close_timeout_cb, (uint64_t)(s->close_timeout * 1000), 0);
}

static void session_start_keepalive(ssh_server_session_ctx *s) {
    if (s == NULL || !s->keepalive_enabled || s->keepalive_interval <= 0.0 || s->keepalive_timer != NULL)
        return;
    ACTON_STORE(s, s->keepalive_timer, acton_malloc_rescanned(sizeof(uv_timer_t)));
    s->keepalive_timer->data = s;
    uv_timer_init(get_uv_loop(), s->keepalive_timer);
    uv_timer_start(s->keepalive_timer, session_keepalive_cb, (uint64_t)(s->keepalive_interval * 1000.0), (uint64_t)(s->keepalive_interval * 1000.0));
}

static void server_fail(ssh_server_ctx *s, const char *msg) {
    if (s == NULL || s->state == SERVER_STATE_CLOSED || s->state == SERVER_STATE_ERROR)
        return;
    s->state = SERVER_STATE_ERROR;
    if (!s->listen_ok)
        server_notify_listen(s, msg);
    server_close_internal(s, msg);
}

static void session_auth_timeout_cb(uv_timer_t *timer) {
    ssh_server_session_ctx *s = (ssh_server_session_ctx *)timer->data;
    if (s == NULL)
        return;
    if (!s->attached && s->state == SESSION_STATE_KEYEX) {
        session_fail(s, "SSH session attach timeout");
        return;
    }
    if (s->attached && s->state == SESSION_STATE_KEYEX) {
        session_fail(s, "SSH key exchange timeout");
        return;
    }
    if (s->state == SESSION_STATE_AUTH) {
        session_fail(s, "SSH authentication timeout");
    }
}

/* Advance server key exchange by one step and apply the resulting state
 * transition. Returns 1 when key exchange completed, 0 when it needs more I/O,
 * and -1 on failure with errmsg filled in. */
static int session_step_keyex(ssh_server_session_ctx *s, char *errmsg, size_t errmsg_len) {
    int rc = ssh_handle_key_exchange(s->session);
    if (rc == SSH_OK) {
        s->state = SESSION_STATE_AUTH;
        stop_timer(&s->attach_timer, session_timer_close_cb);
        session_start_auth_timer(s);
        ssh_set_auth_methods(s->session,
                             SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY);
        return 1;
    }
    if (rc == SSH_AGAIN)
        return 0;
    snprintf(errmsg, errmsg_len, "SSH key exchange failed: %s", ssh_get_error(s->session));
    return -1;
}

static int session_start_poll(ssh_server_session_ctx *s, char *errmsg, size_t errmsg_len) {
    if (s == NULL || s->session == NULL || s->fd < 0) {
        snprintf(errmsg, errmsg_len, "Failed to start SSH session poll");
        return -1;
    }
    if (s->poll != NULL)
        return 0;

    /* The public event API can only adopt a session after libssh has created
     * its default poll context and put the socket handle in it, which the
     * first key exchange step does. session_drive() runs the remaining steps
     * from whatever state this leaves behind. */
    if (session_step_keyex(s, errmsg, errmsg_len) < 0)
        return -1;
    if (session_event_attach(s->session, &s->event) != 0) {
        snprintf(errmsg, errmsg_len, "Failed to attach SSH session event");
        return -1;
    }

    ACTON_STORE(s, s->poll, acton_malloc_rescanned(sizeof(uv_poll_t)));
    s->poll->data = s;
    int uv_rc = uv_poll_init(get_uv_loop(), s->poll, s->fd);
    if (uv_rc != 0) {
        uv_strerror_r(uv_rc, errmsg, errmsg_len);
        acton_free(s->poll);
        s->poll = NULL;
        return -1;
    }
    s->poll_events = UV_READABLE | UV_WRITABLE;
    uv_rc = uv_poll_start(s->poll, s->poll_events, session_poll_cb);
    if (uv_rc != 0) {
        uv_strerror_r(uv_rc, errmsg, errmsg_len);
        return -1;
    }
    return 0;
}

static void session_keepalive_cb(uv_timer_t *timer) {
    ssh_server_session_ctx *s = (ssh_server_session_ctx *)timer->data;
    if (s == NULL || s->session == NULL)
        return;
    if (s->state != SESSION_STATE_READY)
        return;
    int rc = ssh_send_ignore(s->session, "keepalive");
    if (rc == SSH_AGAIN) {
        session_update_poll(s);
        return;
    }
    if (rc != SSH_OK) {
        char errmsg[256] = {0};
        snprintf(errmsg, sizeof(errmsg), "SSH server keepalive failed: %s", ssh_get_error(s->session));
        session_fail(s, errmsg);
        return;
    }
    session_update_poll(s);
}

static void session_update_poll(ssh_server_session_ctx *s) {
    if (s->poll == NULL || s->session == NULL)
        return;
    if (s->state == SESSION_STATE_CLOSED)
        return;
    if (uv_is_closing((uv_handle_t *)s->poll))
        return;
    int status = ssh_get_status(s->session);
    if (status & SSH_CLOSED_ERROR) {
        session_fail(s, "SSH session closed with error");
        return;
    }
    if (status & SSH_CLOSED) {
        session_close_internal(s, "SSH session closed", 1);
        return;
    }
    int flags = ssh_get_poll_flags(s->session);
    int pending = flags | status;
    int events = UV_READABLE;
#ifdef UV_DISCONNECT
    events |= UV_DISCONNECT;
#endif
    if (pending & SSH_WRITE_PENDING)
        events |= UV_WRITABLE;
    if ((events & UV_WRITABLE) == 0 && session_needs_write(s))
        events |= UV_WRITABLE;
    if (events != s->poll_events) {
        int uv_rc = uv_poll_start(s->poll, events, session_poll_cb);
        if (uv_rc != 0) {
            char errmsg[256] = {0};
            uv_strerror_r(uv_rc, errmsg + strlen(errmsg), sizeof(errmsg) - strlen(errmsg));
            session_fail(s, errmsg);
            return;
        }
        s->poll_events = events;
    }
}

static void session_pump_io(ssh_server_session_ctx *s) {
    if (s == NULL || s->session == NULL)
        return;
    int i;
    for (i = 0; i < SSH_IO_PUMP_LIMIT; i++) {
        int did = 0;
        if (s->session == NULL)
            return;
        int has_data = fd_has_data(s->fd);
        if (has_data) {
            ssh_set_fd_toread(s->session);
            if (session_event_poll(s->event) != 0) {
                char errmsg[256] = {0};
                session_failure_reason(s->session, errmsg, sizeof(errmsg));
                session_fail(s, errmsg);
                return;
            }
            session_drive(s);
            did = 1;
        }
        if (s->session == NULL)
            return;
        if (!did) {
            int status = ssh_get_status(s->session);
            if (status & SSH_READ_PENDING) {
                session_drive(s);
                /* Avoid spinning when only buffered data remains. */
                break;
            }
        }
        if (!did)
            break;
    }
    if (ssh_debug_enabled && i >= SSH_IO_PUMP_LIMIT) {
        int status = ssh_get_status(s->session);
        int flags = ssh_get_poll_flags(s->session);
        ssh_debug_log("server pump: hit limit status=0x%x flags=0x%x", status, flags);
    }
}

static int session_needs_write(ssh_server_session_ctx *s) {
    if (s == NULL)
        return 0;
    ssh_server_channel_ctx *ch = s->channels;
    while (ch != NULL) {
        if (ch->write_head != NULL)
            return 1;
        if (ch->exit_status_pending && !ch->exit_status_sent)
            return 1;
        if (ch->send_eof && !ch->eof_sent)
            return 1;
        if (ch->close_requested && !ch->close_sent)
            return 1;
        ch = ch->next;
    }
    return 0;
}

static void session_drive(ssh_server_session_ctx *s) {
    if (s == NULL)
        return;
    if (s->state == SESSION_STATE_ERROR || s->state == SESSION_STATE_CLOSED)
        return;
    if (!s->attached)
        return;
    if (s->state == SESSION_STATE_CLOSING) {
        session_drive_channels(s);
        session_finish_close(s);
        return;
    }

    int spin = 0;
    while (1) {
        if (s->state == SESSION_STATE_KEYEX) {
            char errmsg[256] = {0};
            int rc = session_step_keyex(s, errmsg, sizeof(errmsg));
            if (rc < 0) {
                session_fail(s, errmsg);
                return;
            }
            if (rc > 0) {
                spin = 0;
                continue;
            }
            int status = ssh_get_status(s->session);
            if (status & SSH_WRITE_PENDING)
                s->write_ready = 0;
            if ((status & SSH_READ_PENDING) && spin++ < SSH_IO_PUMP_LIMIT) {
                continue;
            }
            session_update_poll(s);
            return;
        }

        if (s->state == SESSION_STATE_AUTH) {
            if (s->pending_auth != NULL) {
                session_update_poll(s);
                return;
            }
            ssh_message msg = ssh_message_get(s->session);
            if (msg == NULL) {
                session_update_poll(s);
                return;
            }
            int type = ssh_message_type(msg);
            if (type == SSH_REQUEST_SERVICE) {
                int rc;
                const char *service = ssh_message_service_service(msg);
                if (service && strcmp(service, "ssh-userauth") == 0) {
                    rc = ssh_message_service_reply_success(msg);
                } else {
                    rc = ssh_message_reply_default(msg);
                }
                ssh_message_free(msg);
                if (session_check_reply_rc(s, rc, "SSH service reply failed") != 0)
                    return;
                continue;
            }
            if (type == SSH_REQUEST_AUTH && ssh_message_subtype(msg) == SSH_AUTH_METHOD_PASSWORD) {
                if (s->on_auth == NULL) {
                    int rc;
                    ssh_message_auth_set_methods(msg,
                                                 SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY);
                    rc = ssh_message_reply_default(msg);
                    ssh_message_free(msg);
                    if (session_check_reply_rc(s, rc, "SSH auth reject failed") != 0)
                        return;
                    continue;
                }
                const char *user = ssh_message_auth_user(msg);
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
                const char *pass = ssh_message_auth_password(msg);
#ifdef __clang__
#pragma clang diagnostic pop
#endif
                s->pending_auth = msg;
                sshQ_libQ_ServerSession actor = session_actor_ref(s);
                sshQ_libQ_AuthRequest req = sshQ_libQ_AuthRequestG_new(
                    actStrFromCString("password"),
                    actStrFromCStringCopy(user ? user : ""),
                    pass ? actStrFromCStringCopy(pass) : B_None,
                    B_None,
                    actor->remote_address,
                    actor->remote_port);
                $action2 f = ($action2)s->on_auth;
                SSH_DELIVER(f, actor, req);
                session_update_poll(s);
                return;
            }
            if (type == SSH_REQUEST_AUTH && ssh_message_subtype(msg) == SSH_AUTH_METHOD_PUBLICKEY) {
                /* SSH publickey auth is a two-step protocol. First the client
                 * sends an unsigned "probe" (PUBLICKEY_STATE_NONE) asking
                 * whether the key would be accepted; we answer pk_ok so the
                 * client will sign. That grants nothing. The client then
                 * resends the request WITH a signature, which libssh verifies
                 * (PUBLICKEY_STATE_VALID = good signature). Only then do we ask
                 * the application to authorize the (user, key) pair, so on_auth
                 * fires once per key, always on a cryptographically verified
                 * signature. */
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
                enum ssh_publickey_state_e pkstate = ssh_message_auth_publickey_state(msg);
#ifdef __clang__
#pragma clang diagnostic pop
#endif
                if (pkstate == SSH_PUBLICKEY_STATE_NONE) {
                    int rc = ssh_message_auth_reply_pk_ok_simple(msg);
                    ssh_message_free(msg);
                    if (session_check_reply_rc(s, rc, "SSH pubkey probe reply failed") != 0)
                        return;
                    continue;
                }
                if (pkstate != SSH_PUBLICKEY_STATE_VALID || s->on_auth == NULL) {
                    ssh_message_auth_set_methods(msg,
                                                 SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY);
                    int rc = ssh_message_reply_default(msg);
                    ssh_message_free(msg);
                    if (session_check_reply_rc(s, rc, "SSH pubkey reject failed") != 0)
                        return;
                    continue;
                }
                const char *pkuser = ssh_message_auth_user(msg);
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
                ssh_key pubkey = ssh_message_auth_pubkey(msg);
#ifdef __clang__
#pragma clang diagnostic pop
#endif
                B_bytes pkbytes = session_pubkey_authkeys_bytes(pubkey);
                s->pending_auth = msg;
                sshQ_libQ_ServerSession actor = session_actor_ref(s);
                sshQ_libQ_AuthRequest req = sshQ_libQ_AuthRequestG_new(
                    actStrFromCString("publickey"),
                    actStrFromCStringCopy(pkuser ? pkuser : ""),
                    B_None,
                    pkbytes,
                    actor->remote_address,
                    actor->remote_port);
                $action2 f = ($action2)s->on_auth;
                SSH_DELIVER(f, actor, req);
                session_update_poll(s);
                return;
            }
            int rc = ssh_message_reply_default(msg);
            ssh_message_free(msg);
            if (session_check_reply_rc(s, rc, "SSH auth reply failed") != 0)
                return;
            continue;
        }

        if (s->state == SESSION_STATE_READY) {
            if (s->pending_channel_open != NULL) {
                session_drive_channels(s);
                session_update_poll(s);
                return;
            }
            while (1) {
                ssh_message msg = ssh_message_get(s->session);
                if (msg == NULL)
                    break;
                int type = ssh_message_type(msg);
                if (type == SSH_REQUEST_CHANNEL_OPEN) {
                    if (s->pending_channel_open != NULL) {
                        int rc = ssh_message_reply_default(msg);
                        ssh_message_free(msg);
                        if (session_check_reply_rc(s, rc, "SSH channel open reject failed") != 0)
                            return;
                    } else if (ssh_message_subtype(msg) != SSH_CHANNEL_SESSION) {
                        int rc = ssh_message_reply_default(msg);
                        ssh_message_free(msg);
                        if (session_check_reply_rc(s, rc, "SSH channel open reject failed") != 0)
                            return;
                    } else if (session_channel_limit_reached(s)) {
                        int rc = ssh_message_reply_default(msg);
                        ssh_message_free(msg);
                        if (session_check_reply_rc(s, rc, "SSH channel open reject failed") != 0)
                            return;
                    } else if (s->on_channel_open == NULL) {
                        int rc = ssh_message_reply_default(msg);
                        ssh_message_free(msg);
                        if (session_check_reply_rc(s, rc, "SSH channel open reject failed") != 0)
                            return;
                    } else {
                        s->pending_channel_open = msg;
                        $action f = ($action)s->on_channel_open;
                        SSH_DELIVER(f, session_actor_ref(s));
                        break;
                    }
                } else if (type == SSH_REQUEST_CHANNEL) {
                    ssh_channel chan = ssh_message_channel_request_channel(msg);
                    ssh_server_channel_ctx *ch = server_channel_from_ssh(s, chan);
                    if (ch != NULL && ssh_message_subtype(msg) == SSH_CHANNEL_REQUEST_WINDOW_CHANGE) {
                        /* A new size needs no answer from the application,
                         * so it goes to on_window_change also while another
                         * request on the channel waits for one. Clients ask
                         * for no reply. */
                        int rc;
                        if (ch->on_window_change == NULL) {
                            rc = ssh_message_reply_default(msg);
                        } else {
                            int cols = 0, rows = 0;
                            session_window_size(msg, &cols, &rows);
                            $action3 f = ch->on_window_change;
                            SSH_DELIVER(f, server_channel_actor_ref(ch), toB_int(cols), toB_int(rows));
                            rc = ssh_message_channel_request_reply_success(msg);
                        }
                        ssh_message_free(msg);
                        if (session_check_reply_rc(s, rc, "SSH window change reply failed") != 0)
                            return;
                    } else if (ch == NULL || ch->pending_req != NULL) {
                        int rc = ssh_message_reply_default(msg);
                        ssh_message_free(msg);
                        if (session_check_reply_rc(s, rc, "SSH channel request reject failed") != 0)
                            return;
                    } else if (ssh_message_subtype(msg) == SSH_CHANNEL_REQUEST_EXEC) {
                        if (s->on_exec == NULL) {
                            int rc = ssh_message_reply_default(msg);
                            ssh_message_free(msg);
                            if (session_check_reply_rc(s, rc, "SSH exec reject failed") != 0)
                                return;
                        } else {
                            const char *cmd = ssh_message_channel_request_command(msg);
                            ch->pending_req = msg;
                            ch->pending_req_type = SCHAN_REQ_EXEC;
                            $action3 f = ($action3)s->on_exec;
                            SSH_DELIVER(f, session_actor_ref(s), server_channel_actor_ref(ch),
                                               actStrFromCStringCopy(cmd ? cmd : ""));
                            break;
                        }
                    } else if (ssh_message_subtype(msg) == SSH_CHANNEL_REQUEST_PTY) {
                        /* The terminal is only for a shell. Accept it here,
                         * keep it on the channel, and give it to on_shell
                         * with the shell request that follows. */
                        int rc;
                        if (s->on_shell == NULL) {
                            rc = ssh_message_reply_default(msg);
                        } else {
                            ACTON_STORE(ch, ch->pty, session_pty_request(msg));
                            rc = ssh_message_channel_request_reply_success(msg);
                        }
                        ssh_message_free(msg);
                        if (session_check_reply_rc(s, rc, "SSH pty request reply failed") != 0)
                            return;
                    } else if (ssh_message_subtype(msg) == SSH_CHANNEL_REQUEST_SHELL) {
                        if (s->on_shell == NULL) {
                            int rc = ssh_message_reply_default(msg);
                            ssh_message_free(msg);
                            if (session_check_reply_rc(s, rc, "SSH shell reject failed") != 0)
                                return;
                        } else {
                            ch->pending_req = msg;
                            ch->pending_req_type = SCHAN_REQ_SHELL;
                            $action3 f = ($action3)s->on_shell;
                            SSH_DELIVER(f, session_actor_ref(s), server_channel_actor_ref(ch),
                                               ch->pty ? ($WORD)ch->pty : ($WORD)B_None);
                            break;
                        }
                    } else if (ssh_message_subtype(msg) == SSH_CHANNEL_REQUEST_SUBSYSTEM) {
                        if (s->on_subsystem == NULL) {
                            int rc = ssh_message_reply_default(msg);
                            ssh_message_free(msg);
                            if (session_check_reply_rc(s, rc, "SSH subsystem reject failed") != 0)
                                return;
                        } else {
                            const char *name = ssh_message_channel_request_subsystem(msg);
                            ch->pending_req = msg;
                            ch->pending_req_type = SCHAN_REQ_SUBSYSTEM;
                            $action3 f = ($action3)s->on_subsystem;
                            SSH_DELIVER(f, session_actor_ref(s), server_channel_actor_ref(ch),
                                               actStrFromCStringCopy(name ? name : ""));
                            break;
                        }
                    } else {
                        int rc = ssh_message_reply_default(msg);
                        ssh_message_free(msg);
                        if (session_check_reply_rc(s, rc, "SSH channel request reject failed") != 0)
                            return;
                    }
                } else if (type == SSH_REQUEST_SERVICE) {
                    int rc;
                    const char *service = ssh_message_service_service(msg);
                    if (service && strcmp(service, "ssh-connection") == 0) {
                        rc = ssh_message_service_reply_success(msg);
                    } else {
                        rc = ssh_message_reply_default(msg);
                    }
                    ssh_message_free(msg);
                    if (session_check_reply_rc(s, rc, "SSH connection service reply failed") != 0)
                        return;
                } else {
                    int rc = ssh_message_reply_default(msg);
                    ssh_message_free(msg);
                    if (session_check_reply_rc(s, rc, "SSH request reply failed") != 0)
                        return;
                }
            }
            session_drive_channels(s);
            session_update_poll(s);
            return;
        }
        return;
    }
}

static void session_poll_cb(uv_poll_t *handle, int status, int events) {
    ssh_server_session_ctx *s = (ssh_server_session_ctx *)handle->data;
    if (s == NULL)
        return;
    if (ssh_debug_enabled) {
        ssh_debug_log("server session poll: session=%p status=%d events=0x%x state=%d", (void *)s->session, status, events, s->state);
    }
    if (status < 0) {
        char errmsg[256] = {0};
        char reason[200] = {0};
        poll_status_text(s->fd, status, reason, sizeof(reason));
        snprintf(errmsg, sizeof(errmsg), "SSH session poll error: %s", reason);
        session_fail(s, errmsg);
        return;
    }
    int ready = 0;
    if ((events & UV_READABLE) && fd_has_data(s->fd)) {
        ssh_set_fd_toread(s->session);
        ready = 1;
    }
#ifdef UV_DISCONNECT
    if (events & UV_DISCONNECT) {
        ssh_set_fd_toread(s->session);
        ready = 1;
    }
#endif
    if ((events & UV_WRITABLE) && fd_can_write(s->fd)) {
        s->write_ready = 1;
        ssh_set_fd_towrite(s->session);
        ready = 1;
    }
    if (ready && session_event_poll(s->event) != 0) {
        char errmsg[256] = {0};
        session_failure_reason(s->session, errmsg, sizeof(errmsg));
        session_fail(s, errmsg);
        return;
    }
    session_drive(s);
    session_pump_io(s);
    s->write_ready = 0;
}

static void server_poll_cb(uv_poll_t *handle, int status, int events) {
    ssh_server_ctx *s = (ssh_server_ctx *)handle->data;
    if (s == NULL)
        return;
    if (status < 0) {
        char errmsg[256] = {0};
        char reason[200] = {0};
        poll_status_text(s->fd, status, reason, sizeof(reason));
        snprintf(errmsg, sizeof(errmsg), "SSH server poll error: %s", reason);
        server_fail(s, errmsg);
        return;
    }
    if (events & UV_READABLE)
        server_accept(s);
}

/* Formats an IPv4 or IPv6 socket address into addrbuf and sets *port, like
 * Acton's net does for endpoints(). An IPv6 address with a scope, like a
 * link-local address, gets its zone: fe80::1%eth0. Returns 0, or a libuv
 * error code. */
static int sockaddr_address_port(const struct sockaddr *addr, char *addrbuf,
                                 size_t addrbuf_len, int *port) {
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *addr4 = (const struct sockaddr_in *)addr;
        int r = uv_ip4_name(addr4, addrbuf, addrbuf_len);
        if (r != 0)
            return r;
        *port = (int)ntohs(addr4->sin_port);
        return 0;
    }
    if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *addr6 = (const struct sockaddr_in6 *)addr;
        int r = uv_ip6_name(addr6, addrbuf, addrbuf_len);
        if (r != 0)
            return r;
        if (addr6->sin6_scope_id != 0) {
            size_t len = strlen(addrbuf);
            char zone[UV_IF_NAMESIZE];
            size_t zone_len = sizeof(zone);
            if (uv_if_indextoname(addr6->sin6_scope_id, zone, &zone_len) != 0)
                snprintf(zone, sizeof(zone), "%u", (unsigned)addr6->sin6_scope_id);
            snprintf(addrbuf + len, addrbuf_len - len, "%%%s", zone);
        }
        *port = (int)ntohs(addr6->sin6_port);
        return 0;
    }
    return UV_EINVAL;
}

static void server_accept(ssh_server_ctx *s) {
    if (s == NULL || s->state != SERVER_STATE_LISTENING)
        return;

    int accepted = 0;
    while (accepted < SSH_SERVER_ACCEPT_LIMIT) {
        struct sockaddr_storage remote;
        socklen_t remote_len = sizeof(remote);
        socket_t fd = accept(s->fd, (struct sockaddr *)&remote, &remote_len);
        if (fd == SSH_INVALID_SOCKET) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "SSH accept failed: %s", strerror(errno));
            server_fail(s, errmsg);
            return;
        }
        accepted++;

        /* Per-connection failures must never take down the server; skip the
         * offending fd and keep accepting. */
        if (server_session_limit_reached(s)) {
            close(fd);
            continue;
        }

        if (fd_set_nonblocking(fd) != 0) {
            log_warn("SSH accept: failed to set accepted fd nonblocking");
            close(fd);
            continue;
        }

        char remote_address[SSH_ADDRSTRLEN] = {0};
        int remote_port = 0;
        if (sockaddr_address_port((struct sockaddr *)&remote, remote_address,
                                  sizeof(remote_address), &remote_port) != 0) {
            log_warn("SSH accept: failed to read the client's address");
            close(fd);
            continue;
        }

        struct sockaddr_storage local;
        socklen_t local_len = sizeof(local);
        char local_address[SSH_ADDRSTRLEN] = {0};
        int local_port = 0;
        if (getsockname(fd, (struct sockaddr *)&local, &local_len) != 0 ||
            sockaddr_address_port((struct sockaddr *)&local, local_address,
                                  sizeof(local_address), &local_port) != 0) {
            log_warn("SSH accept: failed to read the local address");
            close(fd);
            continue;
        }

        ssh_session session = ssh_new();
        if (session == NULL) {
            log_warn("SSH accept: failed to create SSH session");
            close(fd);
            continue;
        }

        int rc = ssh_bind_accept_fd(s->bind, session, fd);
        if (rc != SSH_OK) {
            close(fd);
            ssh_free(session);
            continue;
        }

        sshQ_libQ_Server act = server_actor_ref(s);
        char transport_error[256] = {0};
        if (act == NULL ||
            apply_server_session_transport(session, act,
                                           transport_error,
                                           sizeof(transport_error)) != SSH_OK) {
            log_warn("SSH accept: %s",
                     transport_error[0] != '\0' ? transport_error :
                     "server actor gone while applying transport configuration");
            ssh_disconnect(session);
            ssh_free(session);
            continue;
        }

        ssh_set_blocking(session, 0);
        ssh_server_session_ctx *sess = acton_calloc(1, sizeof(ssh_server_session_ctx));
        sess->server = s;
        sess->session = session;
        sess->state = SESSION_STATE_KEYEX;
        sess->pending_id = alloc_pending_session_id();
        sess->fd = ssh_get_fd(session);
        sess->auth_timeout = act ? act->_auth_timeout : 0.0;
        if (sess->fd < 0) {
            log_warn("SSH accept: failed to get accepted session fd");
            ssh_disconnect(session);
            ssh_free(session);
            acton_free(sess);
            continue;
        }
        session_start_attach_timer(sess);

        sess->next = s->sessions;
        ACTON_STORE(s, s->sessions, sess);

        if (act) {
            act->$class->session_accepted(act, sess->pending_id,
                                          actStrFromCStringCopy(local_address),
                                          local_port,
                                          actStrFromCStringCopy(remote_address),
                                          remote_port);
        }
    }
}

static void server_remove_session(ssh_server_ctx *s, ssh_server_session_ctx *sess) {
    if (s == NULL || sess == NULL)
        return;
    ssh_server_session_ctx *prev = NULL;
    ssh_server_session_ctx *cur = s->sessions;
    while (cur != NULL) {
        if (cur == sess) {
            if (prev != NULL)
                ACTON_STORE(prev, prev->next, cur->next);
            else
                ACTON_STORE(s, s->sessions, cur->next);
            break;
        }
        prev = cur;
        cur = cur->next;
    }
    server_maybe_release(s);
}

static void server_finalize(ssh_server_ctx *s) {
    if (s == NULL || s->close_finalized)
        return;
    s->close_finalized = 1;

    if (s->bind != NULL) {
        ssh_bind_free(s->bind);
        s->bind = NULL;
    }
    if (s->hostkey != NULL) {
        ssh_key_free(s->hostkey);
        s->hostkey = NULL;
    }

    server_notify_close(s, s->close_reason ? s->close_reason : "closed");
    s->state = SERVER_STATE_CLOSED;
    sshQ_libQ_Server actor = server_actor_ref(s);
    if (actor)
        actor->_server = NULL;
    s->actor = NULL;
    server_maybe_release(s);
}

static void session_finalize(ssh_server_session_ctx *s) {
    if (s == NULL || s->close_finalized)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("server session finalize: session=%p state=%d", (void *)s->session, (int)s->state);
    s->close_finalized = 1;
    stop_timer(&s->close_timer, session_timer_close_cb);

    if (s->session != NULL) {
        session_event_detach(s->session, &s->event);
        ssh_disconnect(s->session);
        ssh_free(s->session);
        s->session = NULL;
    }
    session_free_retired_channels(s);

    server_remove_session(s->server, s);
    session_notify_close(s, s->close_reason ? s->close_reason : "closed");
    s->state = SESSION_STATE_CLOSED;
    s->pending_id = 0;
    sshQ_libQ_ServerSession actor = session_actor_ref(s);
    if (actor)
        actor->_session_id = NULL;
    s->actor = NULL;
    session_maybe_release(s);
}

static void session_reject_pending_messages(ssh_server_session_ctx *s) {
    if (s->pending_auth) {
        ssh_message_reply_default(s->pending_auth);
        ssh_message_free(s->pending_auth);
        s->pending_auth = NULL;
    }
    if (s->pending_channel_open) {
        ssh_message_reply_default(s->pending_channel_open);
        ssh_message_free(s->pending_channel_open);
        s->pending_channel_open = NULL;
    }
}

static void session_abort_channels(ssh_server_session_ctx *s) {
    ssh_server_channel_ctx *ch = s->channels;
    while (ch != NULL) {
        ssh_server_channel_ctx *next = ch->next;
        server_channel_notify_close(ch, "Session closed");
        server_channel_finalize(ch);
        session_retire_channel(s, ch);
        ch = next;
    }
    s->channels = NULL;
}

static void session_request_channel_close(ssh_server_session_ctx *s) {
    ssh_server_channel_ctx *ch = s->channels;
    while (ch != NULL) {
        if (ch->pending_req) {
            ssh_message_reply_default(ch->pending_req);
            ssh_message_free(ch->pending_req);
            ch->pending_req = NULL;
            ch->pending_req_type = SCHAN_REQ_NONE;
        }
        if (ch->state != SCHAN_STATE_CLOSED && ch->state != SCHAN_STATE_ERROR) {
            ch->send_eof = 1;
            ch->close_requested = 1;
        }
        ch = ch->next;
    }
}

static void session_finish_close(ssh_server_session_ctx *s) {
    if (s == NULL || s->state != SESSION_STATE_CLOSING)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("server finish_close: session=%p force=%d channels=%d pending_write=%d poll=%d",
                      (void *)s->session, s->close_force, s->channels != NULL,
                      s->session ? session_has_pending_write(s->session) : -1, s->poll != NULL);
    if (s->close_force) {
        if (s->poll != NULL) {
            close_poll(&s->poll, session_poll_close_cb);
            s->poll_events = 0;
            return;
        }
        session_finalize(s);
        return;
    }
    if (s->channels != NULL) {
        session_update_poll(s);
        return;
    }
    if (s->session != NULL && session_has_pending_write(s->session)) {
        session_update_poll(s);
        return;
    }
    if (s->poll != NULL) {
        close_poll(&s->poll, session_poll_close_cb);
        s->poll_events = 0;
        return;
    }
    session_finalize(s);
}

static void server_close_internal(ssh_server_ctx *s, const char *reason) {
    if (s == NULL || s->state == SERVER_STATE_CLOSED || s->state == SERVER_STATE_CLOSING)
        return;
    int force_sessions = (s->state == SERVER_STATE_ERROR);

    if (!s->listen_ok && !s->listen_notified) {
        server_notify_listen(s, reason ? reason : "closed");
    }

    s->state = SERVER_STATE_CLOSING;
    if (reason != NULL && s->close_reason == NULL)
        ACTON_STORE(s, s->close_reason, acton_strdup(reason));

    if (s->poll != NULL) {
        close_poll(&s->poll, server_poll_close_cb);
    }

    ssh_server_session_ctx *sess = s->sessions;
    while (sess != NULL) {
        ssh_server_session_ctx *next = sess->next;
        session_close_internal(sess, "Server closed", force_sessions);
        sess = next;
    }

    if (s->poll != NULL)
        return;

    server_finalize(s);
}

static void session_close_internal(ssh_server_session_ctx *s, const char *reason, int force_close) {
    if (s == NULL || s->state == SESSION_STATE_CLOSED)
        return;
    if (ssh_debug_enabled)
        ssh_debug_log("server session close: session=%p reason=%s force=%d state=%d", (void *)s->session, reason ? reason : "?", force_close, (int)s->state);
    if (!force_close && s->state != SESSION_STATE_READY)
        force_close = 1;
    if (reason != NULL && s->close_reason == NULL)
        ACTON_STORE(s, s->close_reason, acton_strdup(reason));
    if (s->state == SESSION_STATE_CLOSING) {
        if (force_close && !s->close_force) {
            s->close_force = 1;
            session_reject_pending_messages(s);
            session_abort_channels(s);
        }
        session_finish_close(s);
        return;
    }

    stop_timer(&s->auth_timer, session_timer_close_cb);
    stop_timer(&s->attach_timer, session_timer_close_cb);
    stop_timer(&s->keepalive_timer, session_timer_close_cb);

    s->state = SESSION_STATE_CLOSING;
    s->close_force = force_close;
    session_reject_pending_messages(s);
    if (force_close) {
        session_abort_channels(s);
        session_finish_close(s);
        return;
    }

    /* Bounded graceful teardown; see client_close_internal. */
    session_start_close_timer(s);
    session_request_channel_close(s);
    session_drive(s);
}

static enum ssh_keytypes_e parse_hostkey_type(const char *type_str, int *param_out) {
    if (type_str == NULL)
        return SSH_KEYTYPE_UNKNOWN;
    if (strcmp(type_str, "ed25519") == 0) {
        if (param_out)
            *param_out = 0;
        return SSH_KEYTYPE_ED25519;
    }
    if (strcmp(type_str, "rsa") == 0) {
        if (param_out)
            *param_out = 2048;
        return SSH_KEYTYPE_RSA;
    }
    if (strcmp(type_str, "ecdsa") == 0) {
        if (param_out)
            *param_out = 256;
        return SSH_KEYTYPE_ECDSA;
    }
    return SSH_KEYTYPE_UNKNOWN;
}

$R sshQ_libQ_ServerD__pin_affinityG_local(sshQ_libQ_Server self, $Cont c$cont) {
    pin_actor_affinity();
    return $R_CONT(c$cont, B_None);
}

/* Opens a TCP socket that listens on any address, "": on ::, where it takes
 * IPv4 too, or on 0.0.0.0 on a host without IPv6. SO_REUSEADDR and the
 * backlog are those that libssh uses when it binds a host itself. Returns the
 * socket, or -1 with errno set. */
static int listen_any_address(int port) {
    struct sockaddr_storage addr;
    socklen_t addr_len = sizeof(struct sockaddr_in6);
    uv_ip6_addr("::", port, (struct sockaddr_in6 *)&addr);
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0 && errno == EAFNOSUPPORT) {
        addr_len = sizeof(struct sockaddr_in);
        uv_ip4_addr("0.0.0.0", port, (struct sockaddr_in *)&addr);
        fd = socket(AF_INET, SOCK_STREAM, 0);
    }
    if (fd < 0)
        return -1;
    int off = 0;
    int on = 1;
    if ((addr.ss_family == AF_INET6
         && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off)) != 0)
        || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0
        || bind(fd, (struct sockaddr *)&addr, addr_len) != 0
        || listen(fd, 10) != 0) {
        int err = errno;
        close(fd);
        errno = err;
        return -1;
    }
    return fd;
}

$R sshQ_libQ_ServerD__initG_local(sshQ_libQ_Server self, $Cont c$cont, $action report_listen, $action report_close) {
    ssh_configure_libssh_logging();
    ssh_server_ctx *s = acton_calloc(1, sizeof(ssh_server_ctx));
    s->actor = self;
    s->on_listen = ($action2)report_listen;
    s->on_close = ($action2)report_close;
    s->state = SERVER_STATE_INIT;
    s->max_sessions = self->_max_sessions;
    s->max_channels_per_session = self->_max_channels_per_session;
    s->max_write_buffer = self->_max_write_buffer;

    ACTON_STORE(self, self->_server, s);

    s->bind = ssh_bind_new();
    if (s->bind == NULL) {
        server_fail(s, "Failed to create SSH bind");
        return $R_CONT(c$cont, B_None);
    }

    int rc;
    bool process_config = false;

    rc = ssh_bind_options_set(s->bind, SSH_BIND_OPTIONS_PROCESS_CONFIG, &process_config);
    if (rc != SSH_OK) {
        server_fail(s, "Failed to disable SSH bind config processing");
        return $R_CONT(c$cont, B_None);
    }

    char copy_errmsg[256] = {0};
    char *host = str_to_cstring(self->_host, "bind address", copy_errmsg, sizeof(copy_errmsg));
    if (host == NULL) {
        server_fail(s, copy_errmsg);
        return $R_CONT(c$cont, B_None);
    }
    int port = (int)self->_port;
    rc = ssh_bind_options_set(s->bind, SSH_BIND_OPTIONS_BINDADDR, host);
    free(host);
    if (rc != SSH_OK) {
        server_fail(s, "Failed to set bind address");
        return $R_CONT(c$cont, B_None);
    }
    rc = ssh_bind_options_set(s->bind, SSH_BIND_OPTIONS_BINDPORT, &port);
    if (rc != SSH_OK) {
        server_fail(s, "Failed to set bind port");
        return $R_CONT(c$cont, B_None);
    }

    char transport_error[256] = {0};
    if (apply_server_bind_transport(s->bind, self,
                                    transport_error, sizeof(transport_error)) != SSH_OK) {
        server_fail(s, transport_error);
        return $R_CONT(c$cont, B_None);
    }

    if (self->_host_keys != NULL) {
        B_list host_keys = self->_host_keys;
        for (size_t i = 0; i < (size_t)host_keys->length; i++) {
            sshQ_libQ_PrivateKey key_value =
                (sshQ_libQ_PrivateKey)host_keys->data[i];
            char key_error[256] = {0};
            if (import_private_key(key_value, &s->hostkey,
                                   key_error, sizeof(key_error)) != SSH_OK) {
                server_fail(s, key_error);
                return $R_CONT(c$cont, B_None);
            }
            rc = ssh_bind_options_set(s->bind,
                                      SSH_BIND_OPTIONS_IMPORT_KEY,
                                      s->hostkey);
            if (rc != SSH_OK) {
                char errmsg[256] = {0};
                snprintf(errmsg, sizeof(errmsg), "Failed to set SSH host key: %s",
                         ssh_get_error(s->bind));
                server_fail(s, errmsg);
                return $R_CONT(c$cont, B_None);
            }
            /* ssh_bind owns the imported key after a successful set. */
            s->hostkey = NULL;
        }
    } else {
        char *type_str = str_to_cstring(self->_host_key_type, "host key type", copy_errmsg, sizeof(copy_errmsg));
        if (type_str == NULL) {
            server_fail(s, copy_errmsg);
            return $R_CONT(c$cont, B_None);
        }
        int param = (int)self->_host_key_bits;
        int default_param = 0;
        enum ssh_keytypes_e type = parse_hostkey_type(type_str, &default_param);
        free(type_str);
        if (type == SSH_KEYTYPE_UNKNOWN) {
            server_fail(s, "Unsupported host key type");
            return $R_CONT(c$cont, B_None);
        }
        if (type == SSH_KEYTYPE_ED25519) {
            param = 0;
        } else if (param <= 0) {
            param = default_param;
        }
        rc = ssh_pki_generate(type, param, &s->hostkey);
        if (rc != SSH_OK) {
            server_fail(s, "Failed to generate host key");
            return $R_CONT(c$cont, B_None);
        }
        rc = ssh_bind_options_set(s->bind, SSH_BIND_OPTIONS_IMPORT_KEY, s->hostkey);
        if (rc != SSH_OK) {
            server_fail(s, "Failed to set host key");
            return $R_CONT(c$cont, B_None);
        }
        /* ssh_bind takes ownership of IMPORT_KEY and frees it via ssh_bind_free(). */
        s->hostkey = NULL;
    }

    ssh_bind_set_blocking(s->bind, 0);

    if (self->_host->nbytes == 0) {
        int fd = listen_any_address(port);
        if (fd < 0) {
            char errmsg[256] = {0};
            snprintf(errmsg, sizeof(errmsg), "SSH listen failed: %s", strerror(errno));
            server_fail(s, errmsg);
            return $R_CONT(c$cont, B_None);
        }
        ssh_bind_set_fd(s->bind, fd);
    }

    rc = ssh_bind_listen(s->bind);
    if (rc != SSH_OK) {
        char errmsg[256] = {0};
        snprintf(errmsg, sizeof(errmsg), "SSH listen failed: %s", ssh_get_error(s->bind));
        server_fail(s, errmsg);
        return $R_CONT(c$cont, B_None);
    }

    s->fd = ssh_bind_get_fd(s->bind);
    if (s->fd < 0) {
        server_fail(s, "Failed to get bind fd");
        return $R_CONT(c$cont, B_None);
    }
    if (fd_set_nonblocking(s->fd) != 0) {
        server_fail(s, "Failed to set bind fd nonblocking");
        return $R_CONT(c$cont, B_None);
    }

    struct sockaddr_storage ss_addr;
    socklen_t ss_len = sizeof(ss_addr);
    if (getsockname(s->fd, (struct sockaddr *)&ss_addr, &ss_len) == 0) {
        if (ss_addr.ss_family == AF_INET)
            self->_bound_port = ntohs(((struct sockaddr_in *)&ss_addr)->sin_port);
        else if (ss_addr.ss_family == AF_INET6)
            self->_bound_port = ntohs(((struct sockaddr_in6 *)&ss_addr)->sin6_port);
    }

    s->poll = acton_malloc_rescanned(sizeof(uv_poll_t));
    s->poll->data = s;
    int uv_rc = uv_poll_init(get_uv_loop(), s->poll, s->fd);
    if (uv_rc != 0) {
        char errmsg[256] = {0};
        uv_strerror_r(uv_rc, errmsg + strlen(errmsg), sizeof(errmsg) - strlen(errmsg));
        acton_free(s->poll);
        s->poll = NULL;
        server_fail(s, errmsg);
        return $R_CONT(c$cont, B_None);
    }
    uv_rc = uv_poll_start(s->poll, UV_READABLE, server_poll_cb);
    if (uv_rc != 0) {
        char errmsg[256] = {0};
        uv_strerror_r(uv_rc, errmsg + strlen(errmsg), sizeof(errmsg) - strlen(errmsg));
        server_fail(s, errmsg);
        return $R_CONT(c$cont, B_None);
    }

    s->state = SERVER_STATE_LISTENING;
    server_notify_listen(s, NULL);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerD_closeG_local(sshQ_libQ_Server self, $Cont c$cont) {
    ssh_server_ctx *s = server_from_actor(self);
    if (s == NULL)
        return $R_CONT(c$cont, B_None);
    server_close_internal(s, "closed");
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerD__cleanup_nativeG_local(sshQ_libQ_Server self, $Cont c$cont) {
    ssh_server_ctx *s = server_from_actor(self);
    if (ssh_debug_enabled)
        ssh_debug_log("server GC cleanup: ctx=%p", (void *)s);
    if (s != NULL)
        server_close_internal(s, "collected");
    return $R_CONT(c$cont, B_None);
}

/* A new actor is not pinned to a worker, so any worker can run the
 * __startup__ that calls this. The session's context, its attach timer and
 * the Server's list of sessions belong to the Server's worker, so pin the
 * session to that worker without reading any of them here. The Server
 * pinned itself in its own __startup__, before it accepted the
 * connection. */
$R sshQ_libQ_ServerSessionD__pin_affinityG_local(sshQ_libQ_ServerSession self, $Cont c$cont) {
    set_actor_affinity((int)self->server->$affinity);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD__attachG_local(sshQ_libQ_ServerSession self, $Cont c$cont, uint64_t session_id, $action report_close) {
    ssh_server_ctx *server = server_from_actor(self->server);
    ssh_server_session_ctx *s = session_from_pending_token(server, session_id);
    if (s == NULL)
        return $R_CONT(c$cont, B_None);
    if (s->session == NULL || s->state == SESSION_STATE_CLOSED ||
        s->state == SESSION_STATE_CLOSING || s->state == SESSION_STATE_ERROR) {
        return $R_CONT(c$cont, B_None);
    }
    char errmsg[256] = {0};
    if (session_start_poll(s, errmsg, sizeof(errmsg)) != 0) {
        session_close_internal(s, errmsg, 1);
        return $R_CONT(c$cont, B_None);
    }
    ACTON_STORE(s, s->actor, self);
    ACTON_STORE(self, self->_session_id, s);
    s->attached = 1;
    s->pending_id = 0;
    ACTON_STORE(s, s->on_auth, ($action2)self->_on_auth);
    ACTON_STORE(s, s->on_channel_open, ($action)self->_on_channel_open);
    ACTON_STORE(s, s->on_exec, (self->_on_exec == NULL) ? NULL : ($action3)self->_on_exec);
    ACTON_STORE(s, s->on_subsystem, (self->_on_subsystem == NULL) ? NULL : ($action3)self->_on_subsystem);
    ACTON_STORE(s, s->on_shell, (self->_on_shell == NULL) ? NULL : ($action3)self->_on_shell);
    ACTON_STORE(s, s->on_close, ($action2)report_close);
    s->auth_timeout = self->server->_auth_timeout;
    s->keepalive_interval = self->server->_keepalive_interval;
    s->keepalive_enabled = self->server->_keepalive_enabled ? 1 : 0;
    s->close_timeout = self->server->_close_timeout;
    if (s->state == SESSION_STATE_KEYEX) {
        stop_timer(&s->attach_timer, session_timer_close_cb);
        session_start_keyex_timer(s);
    }
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD__drive_attachedG_local(sshQ_libQ_ServerSession self, $Cont c$cont) {
    ssh_server_session_ctx *s = session_from_actor(self);
    if (s == NULL || !s->attached)
        return $R_CONT(c$cont, B_None);
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_accept_authG_local(sshQ_libQ_ServerSession self, $Cont c$cont) {
    ssh_server_session_ctx *s = session_from_actor(self);
    if (s == NULL || s->pending_auth == NULL)
        return $R_CONT(c$cont, B_None);

    const char *user = ssh_message_auth_user(s->pending_auth);
    B_str user_str = actStrFromCStringCopy(user ? user : "");
    int rc = ssh_message_auth_reply_success(s->pending_auth, 0);
    ssh_message_free(s->pending_auth);
    s->pending_auth = NULL;
    if (session_check_reply_rc(s, rc, "SSH auth accept failed") != 0)
        return $R_CONT(c$cont, B_None);
    ACTON_STORE(self, self->_user, user_str);
    s->state = SESSION_STATE_READY;
    stop_timer(&s->auth_timer, session_timer_close_cb);
    session_start_keepalive(s);
    session_drive(s);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_reject_authG_local(sshQ_libQ_ServerSession self, $Cont c$cont, B_str reason) {
    ssh_server_session_ctx *s = session_from_actor(self);
    if (s == NULL || s->pending_auth == NULL)
        return $R_CONT(c$cont, B_None);

    ssh_message_auth_set_methods(s->pending_auth,
                                 SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY);
    int rc = ssh_message_reply_default(s->pending_auth);
    ssh_message_free(s->pending_auth);
    s->pending_auth = NULL;
    (void)reason;
    if (session_check_reply_rc(s, rc, "SSH auth reject failed") != 0)
        return $R_CONT(c$cont, B_None);
    session_drive(s);

    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_accept_channel_openG_local(sshQ_libQ_ServerSession self, $Cont c$cont, sshQ_libQ_ServerChannel channel,
                                                  $action on_data,
                                                  $action on_stderr,
                                                  $action on_close,
                                                  $action on_window_change) {
    ssh_server_session_ctx *s = session_from_actor(self);
    if (s == NULL || s->pending_channel_open == NULL)
        return $R_CONT(c$cont, B_None);

    ssh_channel chan = ssh_channel_new(s->session);
    if (chan == NULL) {
        int rc = ssh_message_reply_default(s->pending_channel_open);
        ssh_message_free(s->pending_channel_open);
        s->pending_channel_open = NULL;
        if (on_close) {
            $action2 f = ($action2)on_close;
            SSH_DELIVER(f, channel, actStrFromCString("Failed to accept channel open"));
        }
        if (session_check_reply_rc(s, rc, "SSH channel open accept failed") != 0)
            return $R_CONT(c$cont, B_None);
        session_drive(s);
        return $R_CONT(c$cont, B_None);
    }
    int rc = ssh_message_channel_request_open_reply_accept_channel(s->pending_channel_open, chan);
    if (rc != SSH_OK && rc != SSH_AGAIN) {
        ssh_channel_free(chan);
        rc = ssh_message_reply_default(s->pending_channel_open);
        ssh_message_free(s->pending_channel_open);
        s->pending_channel_open = NULL;
        if (on_close) {
            $action2 f = ($action2)on_close;
            SSH_DELIVER(f, channel, actStrFromCString("Failed to accept channel open"));
        }
        if (session_check_reply_rc(s, rc, "SSH channel open accept failed") != 0)
            return $R_CONT(c$cont, B_None);
        session_drive(s);
        return $R_CONT(c$cont, B_None);
    }
    if (rc == SSH_AGAIN)
        s->write_ready = 0;
    ssh_channel_set_blocking(chan, 0);
    ssh_message_free(s->pending_channel_open);
    s->pending_channel_open = NULL;

    ssh_server_channel_ctx *ch = acton_calloc(1, sizeof(ssh_server_channel_ctx));
    ch->channel = chan;
    ch->session = s;
    ch->actor = channel;
    ch->callbacks = NULL;
    ch->state = SCHAN_STATE_OPEN;
    ch->pending_req = NULL;
    ch->pending_req_type = SCHAN_REQ_NONE;
    ch->on_data = ($action2)on_data;
    ch->on_stderr = ($action2)on_stderr;
    ch->on_close = ($action2)on_close;
    ch->on_window_change = ($action3)on_window_change;
    if (server_channel_setup_callbacks(ch) != SSH_OK) {
        server_channel_notify_close(ch, "Failed to set SSH channel callbacks");
        if (ch->channel != NULL)
            ssh_channel_close(ch->channel);
        server_channel_finalize(ch);
        acton_free(ch);
        session_drive(s);
        return $R_CONT(c$cont, B_None);
    }

    ch->next = s->channels;
    ACTON_STORE(s, s->channels, ch);
    ACTON_STORE(channel, channel->_channel_id, ch);

    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_reject_channelG_local(sshQ_libQ_ServerSession self, $Cont c$cont, B_str reason) {
    ssh_server_session_ctx *s = session_from_actor(self);
    if (s == NULL || s->pending_channel_open == NULL)
        return $R_CONT(c$cont, B_None);

    int rc = ssh_message_reply_default(s->pending_channel_open);
    ssh_message_free(s->pending_channel_open);
    s->pending_channel_open = NULL;
    (void)reason;
    if (session_check_reply_rc(s, rc, "SSH channel open reject failed") != 0)
        return $R_CONT(c$cont, B_None);
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_closeG_local(sshQ_libQ_ServerSession self, $Cont c$cont) {
    ssh_server_session_ctx *s = session_from_actor(self);
    if (s == NULL)
        return $R_CONT(c$cont, B_None);
    session_close_internal(s, "closed", 0);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD__cleanup_nativeG_local(sshQ_libQ_ServerSession self, $Cont c$cont) {
    ssh_server_session_ctx *s = session_from_actor(self);
    if (ssh_debug_enabled)
        ssh_debug_log("server session GC cleanup: ctx=%p", (void *)s);
    if (s != NULL)
        session_close_internal(s, "collected", 1);
    return $R_CONT(c$cont, B_None);
}

/* Returns 0 = OK, -1 = invalid. */
static int server_channel_validate(ssh_server_session_ctx *s, ssh_server_channel_ctx *ch) {
    if (s == NULL || ch == NULL) {
        return -1;
    }
    if (s->state != SESSION_STATE_READY) {
        return -1;
    }
    if (ch->session != s) {
        return -1;
    }
    if (ch->state == SCHAN_STATE_CLOSED || ch->state == SCHAN_STATE_ERROR) {
        return -1;
    }
    return 0;
}

$R sshQ_libQ_ServerSessionD_channel_accept_requestG_local(sshQ_libQ_ServerSession self, $Cont c$cont, sshQ_libQ_ServerChannel channel) {
    ssh_server_session_ctx *s = session_from_actor(self);
    ssh_server_channel_ctx *ch = server_channel_from_actor(channel);
    if (server_channel_validate(s, ch) != 0 || ch->pending_req == NULL)
        return $R_CONT(c$cont, B_None);

    int rc = ssh_message_channel_request_reply_success(ch->pending_req);
    ssh_message_free(ch->pending_req);
    ch->pending_req = NULL;
    ch->pending_req_type = SCHAN_REQ_NONE;
    if (session_check_reply_rc(s, rc, "SSH channel request accept failed") != 0)
        return $R_CONT(c$cont, B_None);
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_channel_reject_requestG_local(sshQ_libQ_ServerSession self, $Cont c$cont, sshQ_libQ_ServerChannel channel, B_str reason) {
    ssh_server_session_ctx *s = session_from_actor(self);
    ssh_server_channel_ctx *ch = server_channel_from_actor(channel);
    if (server_channel_validate(s, ch) != 0 || ch->pending_req == NULL)
        return $R_CONT(c$cont, B_None);

    int rc = ssh_message_reply_default(ch->pending_req);
    ssh_message_free(ch->pending_req);
    ch->pending_req = NULL;
    ch->pending_req_type = SCHAN_REQ_NONE;
    (void)reason;
    if (session_check_reply_rc(s, rc, "SSH channel request reject failed") != 0)
        return $R_CONT(c$cont, B_None);
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_channel_writeG_local(sshQ_libQ_ServerSession self, $Cont c$cont, sshQ_libQ_ServerChannel channel, B_bytes data) {
    ssh_server_session_ctx *s = session_from_actor(self);
    ssh_server_channel_ctx *ch = server_channel_from_actor(channel);
    if (server_channel_validate(s, ch) != 0)
        return $R_CONT(c$cont, B_None);
    if (server_channel_queue_write(s, ch, data, 0) != 0) {
        server_channel_fail(s, ch, "SSH server channel write buffer limit exceeded");
        session_drive(s);
        return $R_CONT(c$cont, B_None);
    }
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_channel_write_stderrG_local(sshQ_libQ_ServerSession self, $Cont c$cont, sshQ_libQ_ServerChannel channel, B_bytes data) {
    ssh_server_session_ctx *s = session_from_actor(self);
    ssh_server_channel_ctx *ch = server_channel_from_actor(channel);
    if (server_channel_validate(s, ch) != 0)
        return $R_CONT(c$cont, B_None);
    if (server_channel_queue_write(s, ch, data, 1) != 0) {
        server_channel_fail(s, ch, "SSH server channel write buffer limit exceeded");
        session_drive(s);
        return $R_CONT(c$cont, B_None);
    }
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_channel_send_eofG_local(sshQ_libQ_ServerSession self, $Cont c$cont, sshQ_libQ_ServerChannel channel) {
    ssh_server_session_ctx *s = session_from_actor(self);
    ssh_server_channel_ctx *ch = server_channel_from_actor(channel);
    if (server_channel_validate(s, ch) != 0)
        return $R_CONT(c$cont, B_None);
    ch->send_eof = 1;
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_channel_send_exit_statusG_local(sshQ_libQ_ServerSession self, $Cont c$cont, sshQ_libQ_ServerChannel channel, int64_t status) {
    ssh_server_session_ctx *s = session_from_actor(self);
    ssh_server_channel_ctx *ch = server_channel_from_actor(channel);
    if (server_channel_validate(s, ch) != 0 || ch->channel == NULL)
        return $R_CONT(c$cont, B_None);
    if (ch->exit_status_sent)
        return $R_CONT(c$cont, B_None);
    ch->exit_status_pending = 1;
    ch->exit_status_value = (int)status;
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerSessionD_channel_closeG_local(sshQ_libQ_ServerSession self, $Cont c$cont, sshQ_libQ_ServerChannel channel) {
    ssh_server_session_ctx *s = session_from_actor(self);
    ssh_server_channel_ctx *ch = server_channel_from_actor(channel);
    if (server_channel_validate(s, ch) != 0)
        return $R_CONT(c$cont, B_None);
    ch->send_eof = 1;
    ch->close_requested = 1;
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

$R sshQ_libQ_ServerChannelD__cleanup_nativeG_local(sshQ_libQ_ServerChannel self, $Cont c$cont) {
    ssh_server_channel_ctx *ch = server_channel_from_actor(self);
    if (ssh_debug_enabled)
        ssh_debug_log("server channel GC cleanup: ctx=%p", (void *)ch);
    if (ch == NULL || ch->state == SCHAN_STATE_CLOSED || ch->state == SCHAN_STATE_ERROR)
        return $R_CONT(c$cont, B_None);
    ssh_server_session_ctx *s = ch->session;
    if (s == NULL)
        return $R_CONT(c$cont, B_None);
    ch->send_eof = 1;
    ch->close_requested = 1;
    session_drive(s);
    return $R_CONT(c$cont, B_None);
}

// --- Restore from the database

/* A restore from the database (acton --db) gives every ?cptr back as None,
 * so a restored actor has no context, and it never gets one again. The RTS
 * calls __resume__ of each restored actor before any restored message runs,
 * with no actor current. An Acton mut method can neither read nor write the
 * actor's state nor call an action, so __resume__ is written here: each
 * sends its actor _resume(), which runs after the restored messages and
 * reports the restore once, from what lib.act keeps of the reports in the
 * actor's state. A Client or Server whose __startup__ is still pending in
 * the database must not make a new context: _restored, set first, tells it
 * so (a store of a bool, which needs no barrier). */
B_NoneType sshQ_libQ_ClientD___resume__(sshQ_libQ_Client self) {
    self->_restored = true;
    self->$class->_resume(self);
    return B_None;
}

B_NoneType sshQ_libQ_ChannelD___resume__(sshQ_libQ_Channel self) {
    self->$class->_resume(self);
    return B_None;
}

B_NoneType sshQ_libQ_SftpD___resume__(sshQ_libQ_Sftp self) {
    self->$class->_resume(self);
    return B_None;
}

B_NoneType sshQ_libQ_ServerD___resume__(sshQ_libQ_Server self) {
    self->_restored = true;
    self->$class->_resume(self);
    return B_None;
}

B_NoneType sshQ_libQ_ServerSessionD___resume__(sshQ_libQ_ServerSession self) {
    self->$class->_resume(self);
    return B_None;
}

B_NoneType sshQ_libQ_ServerChannelD___resume__(sshQ_libQ_ServerChannel self) {
    self->$class->_resume(self);
    return B_None;
}
