// Kernel-facing calls mocked for the xdpfw-list CLI tests.
#include <assert.h>
#include <fcntl.h>
#include <loader/utils/xdp.h>

enum { FILTERS, RANGES, IPV4, IPV6 };
static int map_fd[4];

static int fail(int code)
{
    errno = code;
    return -1;
}

static int scenario(const char *name)
{
    return strcmp(getenv("LIST_SCENARIO"), name) == 0;
}

int bpf_obj_get_opts(const char *path, const struct bpf_obj_get_opts *opts)
{
    assert(opts->file_flags == BPF_F_RDONLY);
    const char *names[] = {"map_filters", "map_range_drop", "map_block", "map_block6"};
    for (int i = FILTERS; i <= IPV6; i++)
    {
        if (strcmp(strrchr(path, '/') + 1, names[i]) != 0)
            continue;
        if (scenario("missing") || (i == RANGES && scenario("partial")))
            return fail(ENOENT);
        if (i == IPV4 && scenario("denied"))
            return fail(EACCES);
        // Each section closes its FD before opening the next one.
        memset(map_fd, -1, sizeof(map_fd));
        return map_fd[i] = open("/dev/null", O_RDONLY);
    }
    abort();
}

int bpf_obj_get_info_by_fd(int fd, void *data, u32 *size)
{
    struct bpf_map_info *info = data;
    assert(*size >= sizeof(*info));
    info->type = BPF_MAP_TYPE_LRU_HASH;
    info->value_size = sizeof(u64);
    info->key_size = fd == map_fd[IPV6] ? 16 : 4;
    info->max_entries = 4;
    if (fd == map_fd[FILTERS])
    {
        info->type = BPF_MAP_TYPE_PERCPU_ARRAY;
        info->value_size = sizeof(filter_t) + scenario("bad_size");
    }
    if (fd == map_fd[RANGES])
    {
        info->type = BPF_MAP_TYPE_LPM_TRIE;
        info->key_size = sizeof(lpm_trie_key_t);
    }
    return 0;
}

int libbpf_num_possible_cpus(void) { return 3; }

int bpf_map_get_next_key(int fd, const void *previous, void *key)
{
    if (scenario("empty"))
        return fail(ENOENT);
    if (fd == map_fd[IPV4])
    {
        const char *ips[] = {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"};
        unsigned int next = previous ? ((const u8 *)previous)[3] : 0;
        if (next == 4)
            return fail(ENOENT);
        assert(inet_pton(AF_INET, ips[next], key) == 1);
    }
    else if (previous)
        return fail(ENOENT);
    else if (fd == map_fd[RANGES])
        *(lpm_trie_key_t *)key = (lpm_trie_key_t){.prefix_len = 24, .data = inet_addr("198.51.100.0")};
    else if (fd == map_fd[IPV6])
        assert(inet_pton(AF_INET6, "2001:db8::42", key) == 1);
    else
        abort();
    return 0;
}

int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    if (fd == map_fd[FILTERS])
    {
        u32 slot = *(const u32 *)key;
        assert(slot < 3); // Never scan past the first unset slot.
        filter_t filter = {.set = slot < 2 && !scenario("empty"), .enabled = 1, .action = slot};
        filter.tcp.enabled = 1;
        filter.tcp.do_syn = 1; // Explicitly match a clear SYN flag.
        filter.tcp.do_dport_min = 1;
        filter.tcp.dport_min = 443;
        for (int cpu = 0; cpu < libbpf_num_possible_cpus(); cpu++)
            ((filter_t *)value)[cpu] = filter;
    }
    else if (fd == map_fd[IPV6])
        *(u64 *)value = 0;
    else if (fd == map_fd[IPV4])
    {
        switch (((const u8 *)key)[3])
        {
            case 1: *(u64 *)value = 0; break;
            case 2: *(u64 *)value = get_boot_nano_time() + NANO_TO_SEC; break;
            case 3: *(u64 *)value = 1; break;
            case 4: return fail(ENOENT); // Deleted between iteration and lookup.
            default: abort();
        }
    }
    else
        abort();
    return 0;
}
