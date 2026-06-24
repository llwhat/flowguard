#include "flowguard.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

bool fg_parse_packet(const uint8_t *bytes, size_t len, fg_packet_t *pkt)
{
    memset(pkt, 0, sizeof(*pkt));
    if (len < sizeof(struct ether_header)) {
        return false;
    }

    const struct ether_header *eth = (const struct ether_header *)bytes;
    uint16_t ether_type = ntohs(eth->ether_type);
    size_t off = sizeof(*eth);
    memcpy(pkt->src_mac, eth->ether_shost, sizeof(pkt->src_mac));
    memcpy(pkt->dst_mac, eth->ether_dhost, sizeof(pkt->dst_mac));

    if (ether_type == ETHERTYPE_VLAN) {
        if (len < off + 4) {
            return false;
        }
        ether_type = ntohs(*(const uint16_t *)(bytes + off + 2));
        off += 4;
    }

    if (ether_type != ETHERTYPE_IP || len < off + sizeof(struct iphdr)) {
        return false;
    }

    const struct iphdr *ip = (const struct iphdr *)(bytes + off);
    size_t ip_hl = (size_t)ip->ihl * 4;
    if (ip->version != 4 || ip_hl < sizeof(*ip) || len < off + ip_hl) {
        return false;
    }

    size_t ip_total = ntohs(ip->tot_len);
    if (ip_total < ip_hl || len < off + ip_total) {
        return false;
    }

    pkt->is_ipv4 = true;
    pkt->src_ip = ip->saddr;
    pkt->dst_ip = ip->daddr;
    pkt->ip_proto = ip->protocol;
    pkt->ip_id = ntohs(ip->id);
    pkt->l4 = bytes + off + ip_hl;
    pkt->l4_len = ip_total - ip_hl;

    if (ip->protocol == IPPROTO_TCP) {
        if (pkt->l4_len < sizeof(struct tcphdr)) {
            return false;
        }
        const struct tcphdr *tcp = (const struct tcphdr *)pkt->l4;
        size_t tcp_hl = (size_t)tcp->doff * 4;
        if (tcp_hl < sizeof(*tcp) || pkt->l4_len < tcp_hl) {
            return false;
        }
        pkt->is_tcp = true;
        pkt->src_port = ntohs(tcp->source);
        pkt->dst_port = ntohs(tcp->dest);
        pkt->tcp_seq = ntohl(tcp->seq);
        pkt->tcp_ack = ntohl(tcp->ack_seq);
        pkt->tcp_flags = ((const uint8_t *)tcp)[13];
        pkt->payload = pkt->l4 + tcp_hl;
        pkt->payload_len = pkt->l4_len - tcp_hl;
        return true;
    }

    if (ip->protocol == IPPROTO_UDP) {
        if (pkt->l4_len < sizeof(struct udphdr)) {
            return false;
        }
        const struct udphdr *udp = (const struct udphdr *)pkt->l4;
        size_t udp_len = ntohs(udp->len);
        if (udp_len < sizeof(*udp) || pkt->l4_len < udp_len) {
            return false;
        }
        pkt->is_udp = true;
        pkt->src_port = ntohs(udp->source);
        pkt->dst_port = ntohs(udp->dest);
        pkt->payload = pkt->l4 + sizeof(*udp);
        pkt->payload_len = udp_len - sizeof(*udp);
        return true;
    }

    return false;
}

const char *fg_ip_to_str(uint32_t ip, char *buf, size_t len)
{
    struct in_addr addr;
    addr.s_addr = ip;
    if (!inet_ntop(AF_INET, &addr, buf, len)) {
        snprintf(buf, len, "0.0.0.0");
    }
    return buf;
}

bool fg_contains_casefold(const uint8_t *haystack, size_t haystack_len, const char *needle)
{
    size_t needle_len = strlen(needle);
    if (needle_len == 0 || haystack_len < needle_len) {
        return false;
    }

    for (size_t i = 0; i <= haystack_len - needle_len; i++) {
        size_t j = 0;
        while (j < needle_len &&
               tolower((unsigned char)haystack[i + j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == needle_len) {
            return true;
        }
    }
    return false;
}

bool fg_domain_matches(const char *domain, const char *rule)
{
    size_t dl = strlen(domain);
    size_t rl = strlen(rule);
    if (dl == 0 || rl == 0 || dl < rl) {
        return false;
    }
    const char *tail = domain + dl - rl;
    if (strcasecmp(tail, rule) != 0) {
        return false;
    }
    return dl == rl || tail[-1] == '.';
}
