#include "flowguard.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static const char *event_name(fg_event_type_t type)
{
    switch (type) {
    case FG_EVT_HTTP:
        return "HTTP";
    case FG_EVT_DNS:
        return "DNS";
    case FG_EVT_TLS:
        return "TLS";
    default:
        return "UNKNOWN";
    }
}

void fg_handle_event(fg_context_t *ctx, const fg_packet_t *pkt, const fg_event_t *evt)
{
    char src[64];
    char dst[64];
    char ts[64];
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);

    fg_ip_to_str(pkt->src_ip, src, sizeof(src));
    fg_ip_to_str(pkt->dst_ip, dst, sizeof(dst));

    FILE *out = evt->violation ? stderr : stdout;
    if (evt->violation || ctx->config.verbose) {
        fprintf(out,
                "[%s] %-4s %s:%u -> %s:%u domain=%s method=%s url=%s verdict=%s reason=%s\n",
                ts,
                event_name(evt->type),
                src,
                pkt->src_port,
                dst,
                pkt->dst_port,
                evt->domain[0] ? evt->domain : "-",
                evt->method[0] ? evt->method : "-",
                evt->url[0] ? evt->url : "-",
                evt->violation ? "BLOCK" : "PASS",
                evt->reason[0] ? evt->reason : "-");
    }

    if (ctx->log_fp) {
        fprintf(ctx->log_fp,
                "{\"ts\":\"%s\",\"type\":\"%s\",\"src\":\"%s\",\"sport\":%u,\"dst\":\"%s\",\"dport\":%u,"
                "\"domain\":\"%s\",\"method\":\"%s\",\"url\":\"%s\",\"violation\":%s,\"reason\":\"%s\"}\n",
                ts,
                event_name(evt->type),
                src,
                pkt->src_port,
                dst,
                pkt->dst_port,
                evt->domain,
                evt->method,
                evt->url,
                evt->violation ? "true" : "false",
                evt->reason);
        fflush(ctx->log_fp);
    }

    if (!evt->violation || !pkt->is_tcp) {
        return;
    }

    if (ctx->config.action == FG_ACTION_403 && evt->type == FG_EVT_HTTP) {
        if (fg_send_http_403(pkt) != 0) {
            fprintf(stderr, "http 403 send failed; run as root and check raw socket permission\n");
        }
        if (fg_send_tcp_rst_pair(pkt) != 0) {
            fprintf(stderr, "tcp rst send failed after 403; run as root and check raw socket permission\n");
        }
    } else if (ctx->config.action == FG_ACTION_RST || ctx->config.action == FG_ACTION_403) {
        if (fg_send_tcp_rst_pair(pkt) != 0) {
            fprintf(stderr, "tcp rst send failed; run as root and check raw socket permission\n");
        }
    }
}
