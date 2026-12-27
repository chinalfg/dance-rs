/* dance-rs eBPF 重定向：cgroup sock_addr 钩子把本机出站 TCP/UDP
 * 目标改写到 127.0.0.1/[::1]:tproxy-port，原始目标存入 map，
 * 用户态 TProxy 入站按 socket cookie（TCP）/ 源五元组（UDP）查回。
 * 编译：clang -O2 -target bpf -c redirect.bpf.c
 * 字节码由脚本提取为 prog.rs 里的指令数组（map fd 占位在加载时回填）。
 */
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define BPF_ANY 0
#define __always_inline inline __attribute__((always_inline))

struct bpf_sock_addr {
    __u32 user_family;
    __u32 user_ip4;
    __u32 user_ip6[4];
    __u32 user_port;
    __u32 family;
    __u32 type;
    __u32 protocol;
    __u32 msg_src_ip4;
    __u32 msg_src_ip6[4];
    __u32 msg_src_port;
};

struct orig_dst {
    __u32 family;
    __u32 ip4;
    __u32 ip6[4];
    __u32 port_be; /* 与 user_port 同格式：bpf_htons(port) 的 u32 值 */
    __u32 proto;
};

struct src_key {
    __u32 family;
    __u32 ip4;
    __u32 ip6[4];
    __u32 port_be;
};

struct cfg_val {
    __u32 tproxy_port_be;
    __u32 own_pid;
    __u32 bypass_uid;
    __u32 bypass_uid_on;
};

struct bpf_map_def {
    unsigned int type;
    unsigned int key_size;
    unsigned int value_size;
    unsigned int max_entries;
    unsigned int map_flags;
};

/* map 定义用旧式 section，加载器按名字创建后回填 fd 占位。
 * type: 1=HASH, 2=ARRAY */
struct bpf_map_def orig_map __attribute__((section("maps"), used)) = {
    1, sizeof(__u64), sizeof(struct orig_dst), 65536, 0};
struct bpf_map_def src_map __attribute__((section("maps"), used)) = {
    1, sizeof(struct src_key), sizeof(struct orig_dst), 65536, 0};
struct bpf_map_def cfg_map __attribute__((section("maps"), used)) = {
    2, sizeof(__u32), sizeof(struct cfg_val), 1, 0};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
                                   __u64 flags) = (void *)2;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *)46;

#define SEC(name) __attribute__((section(name), used))

static __always_inline struct cfg_val *get_cfg(void) {
    __u32 k = 0;
    return bpf_map_lookup_elem(&cfg_map, &k);
}

static __always_inline int skip_self(struct cfg_val *cfg) {
    if ((__u32)(bpf_get_current_pid_tgid() >> 32) == cfg->own_pid)
        return 1;
    if (cfg->bypass_uid_on &&
        (__u32)bpf_get_current_uid_gid() == cfg->bypass_uid)
        return 1;
    return 0;
}

/* IPv4 是否回环/未指定/组播（user_ip4 为网络序，低字节是第一段） */
static __always_inline int ip4_skip(__u32 ip) {
    __u32 a = ip & 0xff;
    return a == 127 || a == 0 || (a & 0xf0) == 0xe0 || ip == 0xffffffff;
}

static __always_inline int connect4(struct bpf_sock_addr *ctx, int is_sendmsg) {
    if (ctx->type != SOCK_STREAM && ctx->type != SOCK_DGRAM)
        return 1;
    struct cfg_val *cfg = get_cfg();
    if (!cfg || skip_self(cfg))
        return 1;
    __u32 loop = 0x0100007f; /* 127.0.0.1 网络序 */
    if (ctx->user_ip4 == loop && ctx->user_port == cfg->tproxy_port_be) {
        /* 已连接 UDP：sendmsg 时补源五元组映射，供用户态查原始目标 */
        if (is_sendmsg && ctx->msg_src_port) {
            __u64 cookie = bpf_get_socket_cookie(ctx);
            struct orig_dst *orig = bpf_map_lookup_elem(&orig_map, &cookie);
            if (orig) {
                struct src_key sk = {};
                sk.family = AF_INET;
                sk.ip4 = ctx->msg_src_ip4;
                sk.port_be = ctx->msg_src_port;
                bpf_map_update_elem(&src_map, &sk, orig, BPF_ANY);
            }
        }
        return 1;
    }
    if (ip4_skip(ctx->user_ip4))
        return 1;
    struct orig_dst orig = {};
    orig.family = AF_INET;
    orig.ip4 = ctx->user_ip4;
    orig.port_be = ctx->user_port;
    orig.proto = ctx->type;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    bpf_map_update_elem(&orig_map, &cookie, &orig, BPF_ANY);
    if (is_sendmsg && ctx->msg_src_port) {
        struct src_key sk = {};
        sk.family = AF_INET;
        sk.ip4 = ctx->msg_src_ip4;
        sk.port_be = ctx->msg_src_port;
        bpf_map_update_elem(&src_map, &sk, &orig, BPF_ANY);
    }
    ctx->user_ip4 = loop;
    ctx->user_port = cfg->tproxy_port_be;
    return 1;
}

static __always_inline int ip6_is_loopback(struct bpf_sock_addr *ctx) {
    return ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
           ctx->user_ip6[2] == 0 && ctx->user_ip6[3] == 0x01000000;
}

static __always_inline int connect6(struct bpf_sock_addr *ctx, int is_sendmsg) {
    if (ctx->type != SOCK_STREAM && ctx->type != SOCK_DGRAM)
        return 1;
    struct cfg_val *cfg = get_cfg();
    if (!cfg || skip_self(cfg))
        return 1;
    if (ip6_is_loopback(ctx) && ctx->user_port == cfg->tproxy_port_be) {
        if (is_sendmsg && ctx->msg_src_port) {
            __u64 cookie = bpf_get_socket_cookie(ctx);
            struct orig_dst *orig = bpf_map_lookup_elem(&orig_map, &cookie);
            if (orig) {
                struct src_key sk = {};
                sk.family = AF_INET6;
                sk.ip6[0] = ctx->msg_src_ip6[0];
                sk.ip6[1] = ctx->msg_src_ip6[1];
                sk.ip6[2] = ctx->msg_src_ip6[2];
                sk.ip6[3] = ctx->msg_src_ip6[3];
                sk.port_be = ctx->msg_src_port;
                bpf_map_update_elem(&src_map, &sk, orig, BPF_ANY);
            }
        }
        return 1;
    }
    /* 跳过 ::1 与 fe80::/10 链路本地、ff00::/8 组播 */
    __u32 a = ctx->user_ip6[0] & 0xff;
    if (ip6_is_loopback(ctx) || a == 0xff)
        return 1;
    if (a == 0xfe && ((ctx->user_ip6[0] >> 8) & 0xc0) == 0x80)
        return 1;
    struct orig_dst orig = {};
    orig.family = AF_INET6;
    orig.ip6[0] = ctx->user_ip6[0];
    orig.ip6[1] = ctx->user_ip6[1];
    orig.ip6[2] = ctx->user_ip6[2];
    orig.ip6[3] = ctx->user_ip6[3];
    orig.port_be = ctx->user_port;
    orig.proto = ctx->type;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    bpf_map_update_elem(&orig_map, &cookie, &orig, BPF_ANY);
    if (is_sendmsg && ctx->msg_src_port) {
        struct src_key sk = {};
        sk.family = AF_INET6;
        sk.ip6[0] = ctx->msg_src_ip6[0];
        sk.ip6[1] = ctx->msg_src_ip6[1];
        sk.ip6[2] = ctx->msg_src_ip6[2];
        sk.ip6[3] = ctx->msg_src_ip6[3];
        sk.port_be = ctx->msg_src_port;
        bpf_map_update_elem(&src_map, &sk, &orig, BPF_ANY);
    }
    ctx->user_ip6[0] = 0;
    ctx->user_ip6[1] = 0;
    ctx->user_ip6[2] = 0;
    ctx->user_ip6[3] = 0x01000000; /* ::1 */
    ctx->user_port = cfg->tproxy_port_be;
    return 1;
}

SEC("cgroup/connect4")
int dance_connect4(struct bpf_sock_addr *ctx) { return connect4(ctx, 0); }

SEC("cgroup/connect6")
int dance_connect6(struct bpf_sock_addr *ctx) { return connect6(ctx, 0); }

SEC("cgroup/sendmsg4")
int dance_sendmsg4(struct bpf_sock_addr *ctx) { return connect4(ctx, 1); }

SEC("cgroup/sendmsg6")
int dance_sendmsg6(struct bpf_sock_addr *ctx) { return connect6(ctx, 1); }

/* UDP 回包源地址改回原始目标（客户端以为在跟原始目标通信） */
SEC("cgroup/recvmsg4")
int dance_recvmsg4(struct bpf_sock_addr *ctx) {
    struct cfg_val *cfg = get_cfg();
    if (!cfg || skip_self(cfg))
        return 1;
    if (ctx->msg_src_ip4 != 0x0100007f || ctx->msg_src_port != cfg->tproxy_port_be)
        return 1;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct orig_dst *orig = bpf_map_lookup_elem(&orig_map, &cookie);
    if (orig && orig->family == AF_INET) {
        ctx->msg_src_ip4 = orig->ip4;
        ctx->msg_src_port = orig->port_be;
    }
    return 1;
}

SEC("cgroup/recvmsg6")
int dance_recvmsg6(struct bpf_sock_addr *ctx) {
    struct cfg_val *cfg = get_cfg();
    if (!cfg || skip_self(cfg))
        return 1;
    int loop = ctx->msg_src_ip6[0] == 0 && ctx->msg_src_ip6[1] == 0 &&
               ctx->msg_src_ip6[2] == 0 && ctx->msg_src_ip6[3] == 0x01000000;
    if (!loop || ctx->msg_src_port != cfg->tproxy_port_be)
        return 1;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct orig_dst *orig = bpf_map_lookup_elem(&orig_map, &cookie);
    if (orig && orig->family == AF_INET6) {
        ctx->msg_src_ip6[0] = orig->ip6[0];
        ctx->msg_src_ip6[1] = orig->ip6[1];
        ctx->msg_src_ip6[2] = orig->ip6[2];
        ctx->msg_src_ip6[3] = orig->ip6[3];
        ctx->msg_src_port = orig->port_be;
    }
    return 1;
}

char _license[] SEC("license") = "GPL";
