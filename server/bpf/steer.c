// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

#include <linux/bpf.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define MAX_WORKERS 1024
#define MAX_ENTRIES 4096
#define MAX_ID_LENGTH 20
#define MIN_INITIAL_ID_LENGTH 8
#define MIN_INITIAL_SIZE 1200
#define SERVER_ID_LENGTH 16
#define LONG_HEADER 0x80
#define PACKET_TYPE_MASK 0x30
#define INITIAL_PACKET 0x00
#define QUIC_VERSION_1 0x00000001

struct connection_id {
    __u8 length;
    __u8 bytes[MAX_ID_LENGTH];
};

struct {
    __uint(type, BPF_MAP_TYPE_REUSEPORT_SOCKARRAY);
    __uint(max_entries, MAX_WORKERS);
    __type(key, __u32);
    __type(value, __u32);
} sockets SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, struct connection_id);
    __type(value, __u32);
} connections SEC(".maps"), pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_WORKERS);
    __type(key, __u32);
    __type(value, __u64);
} held SEC(".maps"), assigned SEC(".maps"), released SEC(".maps");

const volatile __u32 workers = 1;

static __always_inline __u64 count(void *map, __u32 worker)
{
    __u64 *value = bpf_map_lookup_elem(map, &worker);

    return value ? *value : 0;
}

static __always_inline __u32 emptiest_worker(void)
{
    __u32 emptiest = 0;
    __u64 lowest = ~0ULL;

    for (__u32 worker = 0; worker < workers && worker < MAX_WORKERS; worker++) {
        __u64 settled = count(&released, worker);
        __u64 started = count(&assigned, worker);
        __u64 load = count(&held, worker);

        if (started > settled)
            load += started - settled;
        if (load < lowest) {
            lowest = load;
            emptiest = worker;
        }
    }
    return emptiest;
}

static __always_inline __u32 *reserve(struct connection_id *id)
{
    __u32 *reserved = bpf_map_lookup_elem(&pending, id);

    if (reserved)
        return reserved;

    __u32 worker = emptiest_worker();

    if (!bpf_map_update_elem(&pending, id, &worker, BPF_NOEXIST)) {
        __u64 *total = bpf_map_lookup_elem(&assigned, &worker);

        if (total)
            __sync_fetch_and_add(total, 1);
    }
    return bpf_map_lookup_elem(&pending, id);
}

SEC("sk_reuseport")
int steer(struct sk_reuseport_md *context)
{
    const __u32 payload = sizeof(struct udphdr);
    struct connection_id id = {};
    __u8 first = 0;
    int initial = 0;

    if (bpf_skb_load_bytes(context, payload, &first, sizeof(first)))
        return SK_DROP;

    if (first & LONG_HEADER) {
        __u32 version = 0;
        __u8 length = 0;

        if (bpf_skb_load_bytes(context, payload + 1, &version, sizeof(version)))
            return SK_DROP;
        if (version == 0)
            return SK_DROP;
        if (bpf_ntohl(version) != QUIC_VERSION_1)
            return SK_PASS;
        if (bpf_skb_load_bytes(context, payload + 5, &length, sizeof(length)))
            return SK_DROP;

        __u32 size = length;

        if (size < 1 || size > MAX_ID_LENGTH)
            return SK_DROP;
        if (bpf_skb_load_bytes(context, payload + 6, id.bytes, size))
            return SK_DROP;
        id.length = size;
        initial = (first & PACKET_TYPE_MASK) == INITIAL_PACKET
            && size >= MIN_INITIAL_ID_LENGTH
            && context->len >= payload + MIN_INITIAL_SIZE;
    } else {
        if (bpf_skb_load_bytes(context, payload + 1, id.bytes, SERVER_ID_LENGTH))
            return SK_DROP;
        id.length = SERVER_ID_LENGTH;
    }

    __u32 *owner = bpf_map_lookup_elem(&connections, &id);

    if (!owner && initial)
        owner = reserve(&id);
    if (!owner)
        return SK_DROP;

    __u32 worker = *owner;

    if (bpf_sk_select_reuseport(context, &sockets, &worker, 0))
        return SK_DROP;
    return SK_PASS;
}

char __license[] SEC("license") = "AGPL-3.0-only";
