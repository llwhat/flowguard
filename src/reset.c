#include "flowguard.h"

#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct rst_packet {
    struct iphdr ip;
    struct tcphdr tcp;
};

static uint16_t csum16(const void *data, size_t len)
{
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len) {
        sum += *(const uint8_t *)p;
    }
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

static uint16_t tcp_checksum(const struct iphdr *ip, const struct tcphdr *tcp)
{
    struct {
        uint32_t src;
        uint32_t dst;
        uint8_t zero;
        uint8_t proto;
        uint16_t len;
        struct tcphdr tcp;
    } pseudo;

    memset(&pseudo, 0, sizeof(pseudo));
    pseudo.src = ip->saddr;
    pseudo.dst = ip->daddr;
    pseudo.proto = IPPROTO_TCP;
    pseudo.len = htons(sizeof(struct tcphdr));
    memcpy(&pseudo.tcp, tcp, sizeof(struct tcphdr));
    return csum16(&pseudo, sizeof(pseudo));
}

static uint16_t tcp_checksum_payload(const struct iphdr *ip, const struct tcphdr *tcp,
                                     const uint8_t *payload, size_t payload_len)
{
    size_t pseudo_len = 12 + sizeof(struct tcphdr) + payload_len;
    uint8_t *buf = calloc(1, pseudo_len);
    if (!buf) {
        return 0;
    }

    memcpy(buf, &ip->saddr, 4);
    memcpy(buf + 4, &ip->daddr, 4);
    buf[8] = 0;
    buf[9] = IPPROTO_TCP;
    uint16_t tcp_len = htons((uint16_t)(sizeof(struct tcphdr) + payload_len));
    memcpy(buf + 10, &tcp_len, 2);
    memcpy(buf + 12, tcp, sizeof(struct tcphdr));
    memcpy(buf + 12 + sizeof(struct tcphdr), payload, payload_len);

    uint16_t sum = csum16(buf, pseudo_len);
    free(buf);
    return sum;
}

static int send_rst(int fd, uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                    uint32_t seq, uint32_t ack)
{
    struct rst_packet rp;
    struct sockaddr_in sin;
    memset(&rp, 0, sizeof(rp));

    rp.ip.version = 4;
    rp.ip.ihl = 5;
    rp.ip.tos = 0;
    rp.ip.tot_len = htons(sizeof(rp));
    rp.ip.id = htons(0);
    rp.ip.frag_off = 0;
    rp.ip.ttl = 64;
    rp.ip.protocol = IPPROTO_TCP;
    rp.ip.saddr = src_ip;
    rp.ip.daddr = dst_ip;
    rp.ip.check = csum16(&rp.ip, sizeof(rp.ip));

    rp.tcp.source = htons(src_port);
    rp.tcp.dest = htons(dst_port);
    rp.tcp.seq = htonl(seq);
    rp.tcp.ack_seq = htonl(ack);
    rp.tcp.doff = 5;
    rp.tcp.rst = 1;
    rp.tcp.ack = 1;
    rp.tcp.window = 0;
    rp.tcp.check = tcp_checksum(&rp.ip, &rp.tcp);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = dst_ip;
    return sendto(fd, &rp, sizeof(rp), 0, (struct sockaddr *)&sin, sizeof(sin)) == (ssize_t)sizeof(rp) ? 0 : -1;
}

int fg_send_tcp_rst_pair(const fg_packet_t *pkt)
{
    if (!pkt->is_tcp) {
        return -1;
    }

    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        return -1;
    }

    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) != 0) {
        close(fd);
        return -1;
    }

    uint32_t next_seq = pkt->tcp_seq + (uint32_t)pkt->payload_len;
    if (pkt->tcp_flags & 0x02) {
        next_seq++;
    }
    if (pkt->tcp_flags & 0x01) {
        next_seq++;
    }

    int rc1 = send_rst(fd, pkt->src_ip, pkt->dst_ip, pkt->src_port, pkt->dst_port, next_seq, pkt->tcp_ack);
    int rc2 = send_rst(fd, pkt->dst_ip, pkt->src_ip, pkt->dst_port, pkt->src_port, pkt->tcp_ack, next_seq);
    close(fd);
    return rc1 == 0 && rc2 == 0 ? 0 : -1;
}

int fg_send_http_403(const fg_packet_t *pkt)
{
    static const char body[] =
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>403 Forbidden</title></head>"
        "<body><h1>403 Forbidden</h1><p>Access denied by local policy.</p></body></html>";
    char header[512];
    int header_len = snprintf(header, sizeof(header),
                              "HTTP/1.1 403 Forbidden\r\n"
                              "Content-Type: text/html; charset=utf-8\r\n"
                              "Content-Length: %zu\r\n"
                              "Connection: close\r\n"
                              "Cache-Control: no-store\r\n"
                              "\r\n",
                              strlen(body));
    if (header_len <= 0 || (size_t)header_len >= sizeof(header)) {
        return -1;
    }

    size_t payload_len = (size_t)header_len + strlen(body);
    size_t packet_len = sizeof(struct iphdr) + sizeof(struct tcphdr) + payload_len;
    uint8_t *buf = calloc(1, packet_len);
    if (!buf) {
        return -1;
    }

    struct iphdr *ip = (struct iphdr *)buf;
    struct tcphdr *tcp = (struct tcphdr *)(buf + sizeof(struct iphdr));
    uint8_t *payload = buf + sizeof(struct iphdr) + sizeof(struct tcphdr);
    memcpy(payload, header, (size_t)header_len);
    memcpy(payload + header_len, body, strlen(body));

    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = htons((uint16_t)packet_len);
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = pkt->dst_ip;
    ip->daddr = pkt->src_ip;
    ip->check = csum16(ip, sizeof(struct iphdr));

    uint32_t next_seq = pkt->tcp_seq + (uint32_t)pkt->payload_len;
    if (pkt->tcp_flags & 0x02) {
        next_seq++;
    }
    if (pkt->tcp_flags & 0x01) {
        next_seq++;
    }

    tcp->source = htons(pkt->dst_port);
    tcp->dest = htons(pkt->src_port);
    tcp->seq = htonl(pkt->tcp_ack);
    tcp->ack_seq = htonl(next_seq);
    tcp->doff = 5;
    tcp->ack = 1;
    tcp->psh = 1;
    tcp->fin = 1;
    tcp->window = htons(1024);
    tcp->check = tcp_checksum_payload(ip, tcp, payload, payload_len);

    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        free(buf);
        return -1;
    }
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) != 0) {
        close(fd);
        free(buf);
        return -1;
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = pkt->src_ip;
    int ok = sendto(fd, buf, packet_len, 0, (struct sockaddr *)&sin, sizeof(sin)) == (ssize_t)packet_len;
    close(fd);
    free(buf);
    return ok ? 0 : -1;
}
