#include "output.h"

#include <arpa/inet.h>
#include <stdio.h>

static void begin_entry(struct output *out)
{
    if (out->json)
    {
        printf("%s{", out->has_entries ? "," : "");
    }
    else
    {
        printf("  ");
    }
    out->has_entries = true;
}

static void end_entry(const struct output *out)
{
    fputs(out->json ? "}" : "\n", stdout);
}

// Strings passed to these formatters are literals or inet_ntop output.
static void string_field(const struct output *out, const char *name, const char *value)
{
    printf(out->json ? ",\"%s\":\"%s\"" : " %s=%s", name, value);
}

static void number_field(const struct output *out, const char *name, u64 value)
{
    printf(out->json ? ",\"%s\":%llu" : " %s=%llu", name, value);
}

static void format_cidr(char *buf, size_t size, u32 address, u32 prefix)
{
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &address, ip, sizeof(ip));
    snprintf(buf, size, "%s/%u", ip, prefix);
}

void print_range(struct output *out, const lpm_trie_key_t *key)
{
    char cidr[INET_ADDRSTRLEN + 4];
    format_cidr(cidr, sizeof(cidr), key->data, key->prefix_len);
    begin_entry(out);
    printf(out->json ? "\"cidr\":\"%s\"" : "%s", cidr);
    end_entry(out);
}

void print_block(struct output *out, int family, const void *key, u64 expiry, u64 now)
{
    char ip[INET6_ADDRSTRLEN];
    inet_ntop(family, key, ip, sizeof(ip));
    begin_entry(out);
    printf(out->json ? "\"ip\":\"%s\"" : "%s", ip);
    if (!expiry)
    {
        string_field(out, "expiry", "permanent");
    }
    else if (expiry < now)
    {
        string_field(out, "expiry", "expired");
    }
    else
    {
        string_field(out, "expiry", "active");
        u64 remaining = expiry - now;
        number_field(out, "remaining_seconds", remaining / NANO_TO_SEC + (remaining % NANO_TO_SEC != 0));
    }
    end_entry(out);
}

void print_live_filter(struct output *out, u32 slot, const filter_t *filter)
{
    begin_entry(out);
    printf(out->json ? "\"live_slot\":%u" : "live_slot=%u", slot);
    string_field(out, "action", filter->action == 0 ? "drop" : "allow");
    number_field(out, "block_time", filter->block_time);
    number_field(out, "log", filter->log);

    char address[INET6_ADDRSTRLEN];
    if (filter->ip.do_src_ip)
    {
        format_cidr(address, sizeof(address), filter->ip.src_ip, filter->ip.src_cidr);
        string_field(out, "sip", address);
    }
    if (filter->ip.do_dst_ip)
    {
        format_cidr(address, sizeof(address), filter->ip.dst_ip, filter->ip.dst_cidr);
        string_field(out, "dip", address);
    }
#ifdef ENABLE_IPV6
    if (filter->ip.do_src_ip6)
    {
        inet_ntop(AF_INET6, filter->ip.src_ip6, address, sizeof(address));
        string_field(out, "sip6", address);
    }
    if (filter->ip.do_dst_ip6)
    {
        inet_ntop(AF_INET6, filter->ip.dst_ip6, address, sizeof(address));
        string_field(out, "dip6", address);
    }
#endif

    // The presence bit matters: zero is a valid explicit match.
#define MATCH(group, field, name) \
    do { if ((group).do_##field) number_field(out, name, (group).field); } while (0)
    MATCH(filter->ip, min_ttl, "min_ttl");
    MATCH(filter->ip, max_ttl, "max_ttl");
    MATCH(filter->ip, min_len, "min_len");
    MATCH(filter->ip, max_len, "max_len");
    MATCH(filter->ip, tos, "tos");
#ifdef ENABLE_RL_IP
    MATCH((*filter), ip_pps, "ip_pps");
    MATCH((*filter), ip_bps, "ip_bps");
#endif
#ifdef ENABLE_RL_FLOW
    MATCH((*filter), flow_pps, "flow_pps");
    MATCH((*filter), flow_bps, "flow_bps");
#endif
    if (filter->tcp.enabled)
    {
        number_field(out, "tcp", 1);
        MATCH(filter->tcp, sport_min, "tcp_sport_min");
        MATCH(filter->tcp, sport_max, "tcp_sport_max");
        MATCH(filter->tcp, dport_min, "tcp_dport_min");
        MATCH(filter->tcp, dport_max, "tcp_dport_max");
        MATCH(filter->tcp, urg, "tcp_urg");
        MATCH(filter->tcp, ack, "tcp_ack");
        MATCH(filter->tcp, rst, "tcp_rst");
        MATCH(filter->tcp, psh, "tcp_psh");
        MATCH(filter->tcp, syn, "tcp_syn");
        MATCH(filter->tcp, fin, "tcp_fin");
        MATCH(filter->tcp, ece, "tcp_ece");
        MATCH(filter->tcp, cwr, "tcp_cwr");
    }
    if (filter->udp.enabled)
    {
        number_field(out, "udp", 1);
        MATCH(filter->udp, sport_min, "udp_sport_min");
        MATCH(filter->udp, sport_max, "udp_sport_max");
        MATCH(filter->udp, dport_min, "udp_dport_min");
        MATCH(filter->udp, dport_max, "udp_dport_max");
    }
    if (filter->icmp.enabled)
    {
        number_field(out, "icmp", 1);
        MATCH(filter->icmp, code, "icmp_code");
        MATCH(filter->icmp, type, "icmp_type");
    }
#undef MATCH
    end_entry(out);
}
