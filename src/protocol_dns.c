#include "flowguard.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

bool fg_parse_dns(const fg_packet_t *pkt, fg_event_t *evt)
{
    if (!pkt->is_udp || pkt->payload_len < 12 || (pkt->src_port != 53 && pkt->dst_port != 53)) {
        return false;
    }

    const uint8_t *p = pkt->payload;
    uint16_t flags = ntohs(*(const uint16_t *)(p + 2));
    uint16_t qdcount = ntohs(*(const uint16_t *)(p + 4));
    if ((flags & 0x8000) || qdcount == 0) {
        return false;
    }

    size_t off = 12;
    char name[FG_MAX_TEXT];
    size_t pos = 0;
    while (off < pkt->payload_len) {
        uint8_t label_len = p[off++];
        if (label_len == 0) {
            break;
        }
        if ((label_len & 0xc0) != 0 || label_len > 63 || off + label_len > pkt->payload_len) {
            return false;
        }
        if (pos && pos < sizeof(name) - 1) {
            name[pos++] = '.';
        }
        size_t copy = label_len;
        if (pos + copy >= sizeof(name)) {
            copy = sizeof(name) - pos - 1;
        }
        memcpy(name + pos, p + off, copy);
        pos += copy;
        off += label_len;
    }
    if (pos == 0) {
        return false;
    }
    name[pos] = '\0';

    memset(evt, 0, sizeof(*evt));
    evt->type = FG_EVT_DNS;
    snprintf(evt->domain, sizeof(evt->domain), "%s", name);
    return true;
}
