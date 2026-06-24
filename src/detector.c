#include "flowguard.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

static bool list_has_domain(const fg_rule_list_t *list, const char *domain, char *matched, size_t matched_len)
{
    if (!domain || domain[0] == '\0') {
        return false;
    }
    for (size_t i = 0; i < list->count; i++) {
        if (fg_domain_matches(domain, list->items[i])) {
            snprintf(matched, matched_len, "%s", list->items[i]);
            return true;
        }
    }
    return false;
}

static bool list_has_text(const fg_rule_list_t *list, const uint8_t *data, size_t len, char *matched, size_t matched_len)
{
    for (size_t i = 0; i < list->count; i++) {
        if (fg_contains_casefold(data, len, list->items[i])) {
            snprintf(matched, matched_len, "%s", list->items[i]);
            return true;
        }
    }
    return false;
}

static bool list_has_exact(const fg_rule_list_t *list, const char *value, char *matched, size_t matched_len)
{
    for (size_t i = 0; i < list->count; i++) {
        if (strcasecmp(value, list->items[i]) == 0) {
            snprintf(matched, matched_len, "%s", list->items[i]);
            return true;
        }
    }
    return false;
}

static bool domain_is_icp_known(const fg_rules_t *rules, const char *domain)
{
    char matched[FG_MAX_RULE_LEN];
    return list_has_domain(&rules->icp_domains, domain, matched, sizeof(matched));
}

void fg_detect(fg_context_t *ctx, const fg_packet_t *pkt, fg_event_t *evt)
{
    char src[64];
    char dst[64];
    char matched[FG_MAX_RULE_LEN] = {0};

    fg_ip_to_str(pkt->src_ip, src, sizeof(src));
    fg_ip_to_str(pkt->dst_ip, dst, sizeof(dst));

    if (list_has_exact(&ctx->rules.bad_ips, dst, matched, sizeof(matched)) ||
        list_has_exact(&ctx->rules.bad_ips, src, matched, sizeof(matched))) {
        evt->violation = true;
        snprintf(evt->reason, sizeof(evt->reason), "abnormal_ip:%s", matched);
        return;
    }

    if (evt->domain[0] != '\0' &&
        list_has_domain(&ctx->rules.bad_domains, evt->domain, matched, sizeof(matched))) {
        evt->violation = true;
        snprintf(evt->reason, sizeof(evt->reason), "bad_domain:%s", matched);
        return;
    }

    if (evt->url[0] != '\0' &&
        list_has_text(&ctx->rules.bad_urls, (const uint8_t *)evt->url, strlen(evt->url), matched, sizeof(matched))) {
        evt->violation = true;
        snprintf(evt->reason, sizeof(evt->reason), "bad_url:%s", matched);
        return;
    }

    if (evt->type == FG_EVT_HTTP &&
        list_has_text(&ctx->rules.keywords, pkt->payload, pkt->payload_len, matched, sizeof(matched))) {
        evt->violation = true;
        snprintf(evt->keyword, sizeof(evt->keyword), "%s", matched);
        snprintf(evt->reason, sizeof(evt->reason), "keyword:%s", matched);
        return;
    }

    if (ctx->config.enforce_icp &&
        evt->domain[0] != '\0' &&
        ctx->rules.icp_domains.count > 0 &&
        !domain_is_icp_known(&ctx->rules, evt->domain)) {
        evt->violation = true;
        snprintf(evt->reason, sizeof(evt->reason), "icp_missing:%s", evt->domain);
    }
}
