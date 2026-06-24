#include "flowguard.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void trim(char *s)
{
    char *p = s;
    while (isspace((unsigned char)*p)) {
        p++;
    }
    if (p != s) {
        memmove(s, p, strlen(p) + 1);
    }
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
}

static int load_list(fg_rule_list_t *list, const char *path)
{
    FILE *fp = fopen(path, "r");
    char line[FG_MAX_RULE_LEN];
    if (!fp) {
        return 0;
    }

    while (fgets(line, sizeof(line), fp)) {
        trim(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (list->count >= FG_MAX_ITEMS) {
            fprintf(stderr, "Rule list full while loading %s\n", path);
            fclose(fp);
            return -1;
        }
        list->items[list->count] = strdup(line);
        if (!list->items[list->count]) {
            fclose(fp);
            return -1;
        }
        list->count++;
    }
    fclose(fp);
    return 0;
}

static int load_named(fg_rule_list_t *list, const char *dir, const char *name)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    return load_list(list, path);
}

int fg_rules_load(fg_rules_t *rules, const char *dir)
{
    memset(rules, 0, sizeof(*rules));
    if (load_named(&rules->keywords, dir, "keywords.txt") != 0 ||
        load_named(&rules->bad_ips, dir, "bad_ips.txt") != 0 ||
        load_named(&rules->bad_domains, dir, "bad_domains.txt") != 0 ||
        load_named(&rules->bad_urls, dir, "bad_urls.txt") != 0 ||
        load_named(&rules->icp_domains, dir, "icp_domains.txt") != 0) {
        fprintf(stderr, "Failed to load rules from %s\n", dir);
        return -1;
    }

    printf("rules loaded: keywords=%zu bad_ips=%zu bad_domains=%zu bad_urls=%zu icp_domains=%zu\n",
           rules->keywords.count,
           rules->bad_ips.count,
           rules->bad_domains.count,
           rules->bad_urls.count,
           rules->icp_domains.count);
    return 0;
}

static void free_list(fg_rule_list_t *list)
{
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i]);
    }
    memset(list, 0, sizeof(*list));
}

void fg_rules_free(fg_rules_t *rules)
{
    free_list(&rules->keywords);
    free_list(&rules->bad_ips);
    free_list(&rules->bad_domains);
    free_list(&rules->bad_urls);
    free_list(&rules->icp_domains);
}
