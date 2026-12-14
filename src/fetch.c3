module fetch;
import std::io;
import libbpf;
import linsys;
import std::collections::list;
import std::collections::map;
import std::thread::channel;
import std::time;
import libc;

const ushort AF_INET  = 2;
const ushort AF_INET6 = 10;

struct Application {
    String name;
    String executable;
}

fn uint Application.hash(Application self) {
    return self.executable.hash();
}

fn bool Application.equals(Application self, Application other) {
    return self.executable == other.executable;
}

enum EventType {
    CONNECT,
    ACCEPT,
    BIND,
    LISTEN,
    CLOSE,
    STATE_CHANGE,
}

struct Event {
    uint pid;
    uint tid;

    char family;
    char protocol;

    ushort local_port;
    ushort remote_port;

    char[16] local_addr;
    char[16] remote_addr;

    ulong timestamp_ns;
    EventType event_type;
    ulong sock_cookie;
    char state;
}

alias SocketId = ulong;
alias AppId = ulong;

struct Socket {
    SocketIdentity identity;

    SocketState state;

    SocketId sock_cookie;

    ulong app_id;
    uint pid;
    Clock last_seen;
}


enum SocketState {
    ESTABLISHED,
    SYN_SENT,
    SYN_RECV,
    FIN_WAIT1,
    FIN_WAIT2,
    TIME_WAIT,
    CLOSE,
    CLOSE_WAIT,
    LAST_ACK,
    LISTEN,
    CLOSING,
    UNKNOWN
}

struct SocketIdentity {
    Endpoint local;
    Endpoint remote;
    Protocol protocol;
    char family;
}

struct Endpoint {
    char[16] addr;
    ushort port;
}

struct NetworkStats {
    BpfMap* sent;
    BpfMap* recv;
}

fn TrafficStats NetworkStats.traffic(NetworkStats* self, ulong cookie) {
    ulong sent = lookup_bytes(self.sent, cookie);
    ulong recv = lookup_bytes(self.recv, cookie);

    return { .sock_cookie = cookie, .sent = sent, .received = recv };
}

struct TrafficStats {
    ulong sock_cookie;
    ulong sent;
    ulong received;
}

enum Protocol {
    TCP,
    UDP
}

fn String convert_ip(Allocator allocator, ushort family, char[16] addr) {
    switch (family) {
        case AF_INET:
            return string::format(
                allocator,
                "%d.%d.%d.%d",
                (uint)addr[0] & 0xFF,
                (uint)addr[1] & 0xFF,
                (uint)addr[2] & 0xFF,
                (uint)addr[3] & 0xFF
            );

        case AF_INET6:
            return string::format(
                allocator,
                "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                addr[0],
                addr[1],
                addr[2],
                addr[3],
                addr[4],
                addr[5],
                addr[6],
                addr[7],
                addr[8],
                addr[9],
                addr[10],
                addr[11],
                addr[12],
                addr[13],
                addr[14],
                addr[15]
            );

        default:
            return string::format(allocator, "<unknown>");
    }
}


struct RingBufContext {
    List{Event} events;
    bool has_value;
}

fn int ringbuf_callback(void* ctx, void* data, usz size) {
    RingBufContext* context = ctx;
    if (stopping()) return -1;
    if (size != Event::size) return 0;

    Event event;
    mem::copy(&event, data, Event::size);
    context.events.push(event);
    context.has_value = true;
    return 0;
}

struct Metadata {
    char[256] hostname;
    char[256] canonical;
    char[48] resolver;
    char[128] subject;
    char[128] issuer;
    char[32] service;
}

extern fn void request_stop() @cname("fw_stop");
extern fn bool stopping() @cname("fw_stopping");
extern fn void capture_start() @cname("fw_start");
extern fn void capture_end() @cname("fw_end");
extern fn void capture_poll() @cname("fw_poll");
extern fn void describe(Metadata* meta, int family, char* ip, ushort remote, ushort local) @cname("fw_describe");

struct NetworkChannel {
    LibcAllocator libc;
    BufferedChannel{Event}* channel;
    BufferedChannel{NetworkSnapshot}* snapshot_channel;
    int map_fd;
    RingBufContext* ring_buf_ctx;
    RingBuffer* rb;
    NetworkStats network_stats;
    NanoDuration fetch_interval;
    HashMap{Application, ulong} app_map;
    HashMap{ulong, Socket} sock_map;
    HashMap{uint, ProcessInfo} process_map;
    ulong next_app_id;
    NanoDuration retention;
}

fn ulong lookup_bytes(BpfMap* map, ulong cookie) {
    ulong value = 0;
    int ret     = libbpf::bpf_map__lookup_elem(map, &cookie, ulong::size, &value, ulong::size, 0);
    if (ret != 0) {
        return 0;
    }
    return value;
}

fn void fetch_data_from_ebpf(NetworkChannel* nc) {
    LibcAllocator libc;

    @pool_init(&libc, 8192) {
        while (!stopping()) {
            int ret = libbpf::ring_buffer__poll(nc.rb, 25);

            if (stopping()) break;
            if (ret < 0) {
                io::printfn("poll error: %d", ret);
                break;
            }

            foreach (event : nc.ring_buf_ctx.events) {
                if (stopping()) break;
                if (!@ok(nc.channel.try_push(event))) {
                    io::printn("Failed to send event");
                }
            }

            nc.ring_buf_ctx.events.clear();
        }
    };
}

faultdef EVENT_NOT_FOUND_ERROR, EXISTING_SOCKET, NO_PTR_RECORD_ERROR, NAMEINFO_FAILED, NOT_TLS_ERROR, NOT_CLIENT_HELLO_ERROR, MALFORMED_ERROR, NO_SNI_FOUND_ERROR;


struct NetworkInfo {
    Event event;
    ProcessInfo process_info;
}

fn SocketState get_state(char state) {
    switch (state) {
        case 1:
            return ESTABLISHED;
        case 2:
            return SYN_SENT;
        case 3:
            return SYN_RECV;
        case 4:
            return FIN_WAIT1;
        case 5:
            return FIN_WAIT2;
        case 6:
            return TIME_WAIT;
        case 7:
            return CLOSE;
        case 8:
            return CLOSE_WAIT;
        case 9:
            return LAST_ACK;
        case 10:
            return LISTEN;
        case 11:
            return CLOSING;
        default:
            return UNKNOWN;
    }
}

fn NetworkInfo? get_process_info(NetworkChannel* recv) {
    @pool_init(&recv.libc, 8192) {
        NetworkInfo ni = { };
        Event? ev      = recv.channel.try_pop();
        if (catch ev) return EVENT_NOT_FOUND_ERROR~;

        if (ev.event_type == EventType.STATE_CHANGE) {
            Socket? existing = recv.sock_map.get(ev.sock_cookie);
            if (catch existing) return EVENT_NOT_FOUND_ERROR~;

            existing.state = get_state(ev.state);
            existing.last_seen = clock::now();
            recv.sock_map.set(ev.sock_cookie, existing);

            ni.event = ev;
            return ni;
        }

        ProcessInfo? cached = recv.process_map.get((uint)ev.pid);
        ProcessInfo pi;

        if (catch cached) {
            pi = linsys::process::info(&recv.libc, (int)ev.pid) ?? { };

            ProcessInfo process_copy = {
                .process = {
                    .pid = pi.process.pid,
                    .ppid = pi.process.ppid,
                    .name = pi.process.name.copy(&recv.libc),
                    .state = pi.process.state,
                },
                .exe_path = pi.exe_path.copy(&recv.libc),
                .cmdline = pi.cmdline.copy(&recv.libc),
                .uid = pi.uid,
                .gid = pi.gid,
                .threads = pi.threads,
                .vm_size = pi.vm_size,
                .vm_rss = pi.vm_rss,
            };

            recv.process_map.set((uint)ev.pid, process_copy);
        } else {
            pi = cached;
        }

        Application app = {
            .name = pi.process.name.copy(&recv.libc),
            .executable = pi.exe_path.copy(&recv.libc),
        };

        ulong app_id;
        if (recv.app_map.has_key(app)) {
            app_id = recv.app_map.get(app)!!;
            app.name.free(&recv.libc);
            app.executable.free(&recv.libc);
        } else if (app.executable.len > 0) {
            recv.next_app_id += 1;
            app_id = recv.next_app_id;
            recv.app_map.set(app, app_id);
        } else {
            app.name.free(&recv.libc);
            app.executable.free(&recv.libc);
        }

        Endpoint local = { .addr = ev.local_addr, .port = ev.local_port };

        Endpoint remote = { .addr = ev.remote_addr, .port = ev.remote_port };

        SocketIdentity identity = {
            .local = local,
            .remote = remote,
            .protocol = Protocol.TCP,
            .family = ev.family
        };

        Socket new_socket = {
            .identity = identity,
            .state = get_state(ev.state),
            .sock_cookie = ev.sock_cookie,
            .app_id = app_id,
            .pid = (uint)ev.pid,
            .last_seen = clock::now(),
        };

        recv.sock_map.set(ev.sock_cookie, new_socket);

        ni.event = ev;
        ni.process_info = pi;
        return ni;
    };
}

fn void? collect_network_snapshot(NetworkChannel* network_channel, List{ulong}* to_remove) {
    Clock start = clock::now();

    List{Socket} sockets_list;
    sockets_list.init(&network_channel.libc);

    List{TrafficStats} traffic_stats_list;
    traffic_stats_list.init(&network_channel.libc);

    List{InspectInformation} inspect_info_list;
    inspect_info_list.init(&network_channel.libc);

    to_remove.clear();

    capture_poll();
    while (!stopping()) {
        if (clock::now() - start >= network_channel.fetch_interval) {
            break;
        }

        NetworkInfo? info = get_process_info(network_channel);
        if (catch info) {
            capture_poll();
            continue;
        }
    }

    foreach (sock : network_channel.sock_map.value_iter()) {
        if (stopping()) break;
        ulong sent = lookup_bytes(network_channel.network_stats.sent, sock.sock_cookie);

        ulong recv = lookup_bytes(network_channel.network_stats.recv, sock.sock_cookie);

        TrafficStats traffic_stats = {
            .sock_cookie = sock.sock_cookie,
            .sent = sent,
            .received = recv
        };

        ProcessInfo? process_info = network_channel.process_map.get(sock.pid);
        if (catch process_info) {
            continue;
        }

        Metadata meta;
        describe(&meta, sock.identity.family, &sock.identity.remote.addr[0],
            sock.identity.remote.port, sock.identity.local.port);

        InspectInformation inspect_info = {
            .remote_addr = sock.identity.remote.addr,
            .local_addr = sock.identity.local.addr,
            .local_port = sock.identity.local.port,
            .remote_port = sock.identity.remote.port,
            .pid = (int)sock.pid,
            .sock_state = sock.state,
            .traffic_stats = traffic_stats,
            .ppid = process_info.process.ppid,
            .process_name = process_info.process.name,
            .meta = meta,
            .state = process_info.process.state,
            .exe_path = process_info.exe_path,
            .cmdline = process_info.cmdline,
            .uid = process_info.uid,
            .family = sock.identity.family,
            .protocol = sock.identity.protocol,
            .sock_cookie = sock.sock_cookie
            };

        sockets_list.push(sock);
        traffic_stats_list.push(traffic_stats);


        inspect_info_list.push(inspect_info);
    }

    foreach (sock : network_channel.sock_map.value_iter()) {
        if (sock.state == SocketState.CLOSE
            && clock::now() - sock.last_seen >= network_channel.retention) {
            to_remove.push(sock.sock_cookie);
        }
    }

    foreach (cookie : to_remove) {
        network_channel.sock_map.remove(cookie);
    }

    List{AppRow} apps;
    apps.init(&network_channel.libc);
    network_channel.app_map.@each(; Application app, ulong id) {
        apps.push({ .app = app, .id = id });
    };
    NetworkSnapshot ns = {
        .apps = apps,
        .sock = sockets_list,
        .traffic_stats = traffic_stats_list,
        .information = inspect_info_list,
    };

    if (!@ok(network_channel.snapshot_channel.try_push(ns))) {
        apps.free();
        sockets_list.free();
        traffic_stats_list.free();
        inspect_info_list.free();
    }

    return;
}

struct InspectInformation {
    // Process Information
    int pid;
    int ppid;
    String process_name;
    ProcState state;
    String exe_path;
    String cmdline;
    int uid;

    // Event
    char[16] remote_addr;
    char[16] local_addr;
    ushort local_port;
    ushort remote_port;
    char family;
    Protocol protocol;
    Metadata meta;
    SocketState sock_state;
    TrafficStats traffic_stats;
    ulong sock_cookie;
}

struct AppRow {
    Application app;
    ulong id;
}

struct NetworkSnapshot {
    List{AppRow} apps;
    List{Socket} sock;
    List{TrafficStats} traffic_stats;
    List{InspectInformation} information;
}

fn void? snapshot_loop(NetworkChannel* network_channel) {
    capture_start();
    defer capture_end();
    List{ulong} to_remove;
    to_remove.init(&network_channel.libc);
    defer to_remove.free();

    while (!stopping()) {
        if (catch collect_network_snapshot(network_channel, &to_remove)) return;
    }
}
