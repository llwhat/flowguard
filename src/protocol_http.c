#include "flowguard.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static bool starts_with_method(const uint8_t *p, size_t n, char *method, size_t method_len)
{
    static const char *methods[] = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT"};
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        size_t len = strlen(methods[i]);
        if (n > len + 1 && memcmp(p, methods[i], len) == 0 && p[len] == ' ') {
            snprintf(method, method_len, "%s", methods[i]);
            return true;
        }
    }
    return false;
}

static void copy_token(char *dst, size_t dst_len, const uint8_t *src, size_t src_len)
{
    size_t n = src_len < dst_len - 1 ? src_len : dst_len - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

bool fg_parse_http(const fg_packet_t *pkt, fg_event_t *evt)
{
    if (!pkt->is_tcp || pkt->payload_len < 16) {
        return false;
    }

    char method[16];
    if (!starts_with_method(pkt->payload, pkt->payload_len, method, sizeof(method))) {
        return false;
    }

    const uint8_t *line_end = memmem(pkt->payload, pkt->payload_len, "\r\n", 2);
    if (!line_end) {
        return false;
    }

    const uint8_t *uri_start = memchr(pkt->payload, ' ', (size_t)(line_end - pkt->payload));
    if (!uri_start) {
        return false;
    }
    uri_start++;
    const uint8_t *uri_end = memchr(uri_start, ' ', (size_t)(line_end - uri_start));
    if (!uri_end) {
        return false;
    }

    memset(evt, 0, sizeof(*evt));
    evt->type = FG_EVT_HTTP;
    snprintf(evt->method, sizeof(evt->method), "%s", method);
    copy_token(evt->url, sizeof(evt->url), uri_start, (size_t)(uri_end - uri_start));

    const uint8_t *headers = line_end + 2;
    size_t headers_len = pkt->payload_len - (size_t)(headers - pkt->payload);
    const char host_key[] = "\r\nHost:";
    const uint8_t *host = memmem(headers, headers_len, host_key, strlen(host_key));
    if (!host && headers_len >= 5 && strncasecmp((const char *)headers, "Host:", 5) == 0) {
        host = headers - 2;
    }
    if (host) {
        host += host == headers - 2 ? 7 : strlen(host_key);
        while ((size_t)(host - pkt->payload) < pkt->payload_len && (*host == ' ' || *host == '\t')) {
            host++;
        }
        const uint8_t *end = host;
        while ((size_t)(end - pkt->payload) < pkt->payload_len && *end != '\r' && *end != '\n' && *end != ':') {
            end++;
        }
        copy_token(evt->domain, sizeof(evt->domain), host, (size_t)(end - host));
    }

    if (strcasecmp(method, "CONNECT") == 0 && evt->domain[0] == '\0') {
        const char *colon = strchr(evt->url, ':');
        if (colon) {
            size_t n = (size_t)(colon - evt->url);
            if (n >= sizeof(evt->domain)) {
                n = sizeof(evt->domain) - 1;
            }
            memcpy(evt->domain, evt->url, n);
            evt->domain[n] = '\0';
        }
    }

    return true;
}
