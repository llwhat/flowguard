#include "flowguard.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static bool read_u16(const uint8_t *p, size_t len, size_t off, uint16_t *v)
{
    if (off + 2 > len) {
        return false;
    }
    *v = ntohs(*(const uint16_t *)(p + off));
    return true;
}

bool fg_parse_tls_sni(const fg_packet_t *pkt, fg_event_t *evt)
{
    const uint8_t *p = pkt->payload;
    size_t len = pkt->payload_len;
    if (!pkt->is_tcp || len < 5 || p[0] != 0x16 || p[1] != 0x03) {
        return false;
    }

    uint16_t rec_len;
    if (!read_u16(p, len, 3, &rec_len) || rec_len + 5 > len || len < 9 || p[5] != 0x01) {
        return false;
    }

    size_t off = 9;
    off += 2 + 32;
    if (off + 1 > len) {
        return false;
    }
    uint8_t sid_len = p[off++];
    off += sid_len;
    uint16_t cs_len;
    if (!read_u16(p, len, off, &cs_len)) {
        return false;
    }
    off += 2 + cs_len;
    if (off + 1 > len) {
        return false;
    }
    uint8_t comp_len = p[off++];
    off += comp_len;
    uint16_t ext_total;
    if (!read_u16(p, len, off, &ext_total)) {
        return false;
    }
    off += 2;
    size_t ext_end = off + ext_total;
    if (ext_end > len) {
        return false;
    }

    while (off + 4 <= ext_end) {
        uint16_t ext_type;
        uint16_t ext_len;
        read_u16(p, len, off, &ext_type);
        read_u16(p, len, off + 2, &ext_len);
        off += 4;
        if (off + ext_len > ext_end) {
            return false;
        }
        if (ext_type == 0x0000 && ext_len >= 5) {
            uint16_t list_len;
            read_u16(p, len, off, &list_len);
            size_t sni_off = off + 2;
            size_t sni_end = sni_off + list_len;
            if (sni_end > off + ext_len) {
                return false;
            }
            while (sni_off + 3 <= sni_end) {
                uint8_t name_type = p[sni_off++];
                uint16_t name_len;
                read_u16(p, len, sni_off, &name_len);
                sni_off += 2;
                if (sni_off + name_len > sni_end) {
                    return false;
                }
                if (name_type == 0 && name_len > 0) {
                    size_t copy = name_len < FG_MAX_TEXT - 1 ? name_len : FG_MAX_TEXT - 1;
                    memset(evt, 0, sizeof(*evt));
                    evt->type = FG_EVT_TLS;
                    memcpy(evt->domain, p + sni_off, copy);
                    evt->domain[copy] = '\0';
                    return true;
                }
                sni_off += name_len;
            }
        }
        off += ext_len;
    }

    return false;
}
