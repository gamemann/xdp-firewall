#pragma once

#include <stdbool.h>
#include <common/all.h>

struct output
{
    bool json;
    bool has_entries;
};

void print_live_filter(struct output *out, u32 slot, const filter_t *filter);
void print_range(struct output *out, const lpm_trie_key_t *key);
void print_block(struct output *out, int family, const void *key, u64 expiry, u64 now);
