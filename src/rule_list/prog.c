#include "output.h"

#include <getopt.h>
#include <unistd.h>
#include <loader/utils/xdp.h>

struct map_spec
{
    int mode;
    const char *name;
    const char *label;
    enum bpf_map_type type;
    u32 key_size;
    u32 value_size;
};

static const struct map_spec maps[] = {
    {0, "map_filters", "Filter rules", BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(u32), sizeof(filter_t)},
    {1, "map_range_drop", "IPv4 CIDR drops", BPF_MAP_TYPE_LPM_TRIE, sizeof(lpm_trie_key_t), sizeof(u64)},
    {2, "map_block", "IPv4 source blocks", BPF_MAP_TYPE_LRU_HASH, sizeof(struct in_addr), sizeof(u64)},
    {2, "map_block6", "IPv6 source blocks", BPF_MAP_TYPE_LRU_HASH, sizeof(struct in6_addr), sizeof(u64)},
};

static int list_filters(int fd, u32 capacity, struct output *out)
{
    int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0)
        return cpus < 0 ? -cpus : EINVAL;

    // filter_t is 8-byte aligned. The loader writes the same rule to every CPU.
    filter_t *values = calloc(cpus, sizeof(*values));
    if (!values)
        return ENOMEM;

    int error = 0;
    for (u32 slot = 0; slot < capacity; slot++)
    {
        if (bpf_map_lookup_elem(fd, &slot, values) != 0)
        {
            error = errno;
            break;
        }
        if (!values[0].set)
            break; // XDP stops here; higher slots can contain stale rules.
        print_live_filter(out, slot, values);
    }
    free(values);
    return error;
}

static int list_ips(int fd, const struct map_spec *map, u32 capacity, struct output *out, bool include_expired)
{
    union key {
        struct in6_addr ip6;
        struct in_addr ip;
        lpm_trie_key_t range;
    } current, next = {0};

    u64 now = get_boot_nano_time();
    if (!now)
        return EIO;

    const void *previous = NULL;
    for (u64 count = 0; ; count++)
    {
        if (bpf_map_get_next_key(fd, previous, &next) != 0)
            return errno == ENOENT ? 0 : errno;
        // Deleting the previous key can restart iteration. Do not loop forever.
        if (count >= capacity)
            return EAGAIN;
        current = next;
        previous = &current;
        if (map->mode == 1)
        {
            print_range(out, &next.range);
            continue;
        }

        u64 expiry;
        if (bpf_map_lookup_elem(fd, &next, &expiry) != 0)
        {
            if (errno == ENOENT)
                continue; // Removed between enumeration and lookup.
            return errno;
        }
        if (!expiry || expiry >= now || include_expired)
        {
            int family = map->key_size == sizeof(struct in_addr) ? AF_INET : AF_INET6;
            print_block(out, family, &next, expiry, now);
        }
    }
}

enum section_status { AVAILABLE, UNAVAILABLE, ERROR };

static enum section_status list_map(const struct map_spec *map, bool json, bool include_expired)
{
    struct output out = {.json = json};
    if (json)
        printf("{\"mode\":%d,\"map\":\"%s\",\"entries\":[", map->mode, map->name);
    else
        printf("Mode %d — %s (%s):\n", map->mode, map->label, map->name);

    char path[sizeof(XDP_MAP_PIN_DIR) + BPF_OBJ_NAME_LEN + 1];
    snprintf(path, sizeof(path), "%s/%s", XDP_MAP_PIN_DIR, map->name);
    struct bpf_obj_get_opts opts = {.sz = sizeof(opts), .file_flags = BPF_F_RDONLY};
    int fd = bpf_obj_get_opts(path, &opts);
    int error = 0;
    enum section_status status = AVAILABLE;
    if (fd < 0)
    {
        error = errno;
        status = error == ENOENT ? UNAVAILABLE : ERROR;
    }
    else
    {
        struct bpf_map_info info = {0};
        u32 size = sizeof(info);
        if (bpf_obj_get_info_by_fd(fd, &info, &size) != 0)
            error = errno;
        else if (info.type != map->type || info.key_size != map->key_size || info.value_size != map->value_size)
            error = EPROTO; // Never read a mismatched map into local ABI-sized buffers.
        else if (map->mode == 0)
            error = list_filters(fd, info.max_entries, &out);
        else
            error = list_ips(fd, map, info.max_entries, &out, include_expired);

        close(fd);
        if (error)
            status = ERROR;
    }

    const char *label = "available";
    if (status == UNAVAILABLE)
        label = "unavailable";
    if (status == ERROR)
    {
        label = "error";
        fprintf(stderr, "%s: %s\n", path, error == EPROTO ? "incompatible map layout" : strerror(error));
    }
    if (json)
        printf("],\"status\":\"%s\"}", label);
    else if (status != AVAILABLE)
        printf("  (%s)\n", label);
    else if (!out.has_entries)
        puts("  (empty)");

    return status;
}

static void usage(FILE *stream)
{
    fputs("Usage: xdpfw-list [-m MODE] [--json] [--include-expired]\n"
          "  -m, --mode MODE    0: filters, 1: IPv4 CIDRs, 2: IPv4/IPv6 source blocks (default: all)\n"
          "      --json         Print machine-readable results\n"
          "      --include-expired  Include expired source blocks still in the maps\n"
          "  -h, --help         Show this help\n", stream);
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"mode", required_argument, NULL, 'm'},
        {"json", no_argument, NULL, 'j'},
        {"include-expired", no_argument, NULL, 'e'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    int mode = -1;
    bool json = false, include_expired = false;
    int option;
    while ((option = getopt_long(argc, argv, "m:h", options, NULL)) != -1)
    {
        switch (option)
        {
            case 'm':
                if (strlen(optarg) != 1 || optarg[0] < '0' || optarg[0] > '2')
                {
                    usage(stderr);
                    return EXIT_FAILURE;
                }
                mode = optarg[0] - '0';
                break;
            case 'j': json = true; break;
            case 'e': include_expired = true; break;
            case 'h': usage(stdout); return EXIT_SUCCESS;
            default: usage(stderr); return EXIT_FAILURE;
        }
    }
    if (optind < argc)
    {
        usage(stderr);
        return EXIT_FAILURE;
    }

    bool available = false, failed = false, first = true;
    if (json)
        putchar('[');
    for (size_t i = 0; i < sizeof(maps) / sizeof(maps[0]); i++)
    {
        if (mode != -1 && maps[i].mode != mode)
            continue;
        if (json && !first)
            putchar(',');
        first = false;
        enum section_status status = list_map(&maps[i], json, include_expired);
        available |= status == AVAILABLE;
        failed |= status == ERROR;
    }
    if (json)
        puts("]");
    if (!available && !failed)
        fprintf(stderr, "No requested maps pinned under %s. Check that xdpfw is running with pin_maps enabled.\n", XDP_MAP_PIN_DIR);
    return available && !failed && fflush(stdout) == 0 && !ferror(stdout) ? EXIT_SUCCESS : EXIT_FAILURE;
}
