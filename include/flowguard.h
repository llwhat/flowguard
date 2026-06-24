#ifndef FLOWGUARD_H
#define FLOWGUARD_H

#include <pcap/pcap.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define FG_MAX_TEXT 512
#define FG_MAX_ITEMS 4096
#define FG_MAX_RULE_LEN 256

typedef enum {
    FG_MODE_MIRROR = 0,
    FG_MODE_INLINE = 1
} fg_deploy_mode_t;

typedef enum {
    FG_ACTION_ALERT = 0,
    FG_ACTION_RST = 1,
    FG_ACTION_403 = 2
} fg_action_t;

typedef struct {
    char *items[FG_MAX_ITEMS];
    size_t count;
} fg_rule_list_t;

typedef struct {
    fg_rule_list_t keywords;
    fg_rule_list_t bad_ips;
    fg_rule_list_t bad_domains;
    fg_rule_list_t bad_urls;
    fg_rule_list_t icp_domains;
} fg_rules_t;

typedef struct {
    char iface[64];
    char rules_dir[256];
    char bpf[256];
    fg_deploy_mode_t mode;
    fg_action_t action;
    bool enforce_icp;
    bool verbose;
} fg_config_t;

typedef struct {
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t ip_proto;
    const uint8_t *l4;
    size_t l4_len;
    const uint8_t *payload;
    size_t payload_len;
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t tcp_flags;
    uint16_t ip_id;
    bool is_ipv4;
    bool is_tcp;
    bool is_udp;
} fg_packet_t;

typedef enum {
    FG_EVT_NONE = 0,
    FG_EVT_HTTP = 1,
    FG_EVT_DNS = 2,
    FG_EVT_TLS = 3
} fg_event_type_t;

typedef struct {
    fg_event_type_t type;
    char domain[FG_MAX_TEXT];
    char url[FG_MAX_TEXT];
    char method[16];
    char keyword[FG_MAX_RULE_LEN];
    char reason[FG_MAX_TEXT];
    bool violation;
} fg_event_t;

typedef struct {
    pcap_t *pcap;
    fg_config_t config;
    fg_rules_t rules;
    FILE *log_fp;
} fg_context_t;

int fg_capture_run(fg_context_t *ctx);
bool fg_parse_packet(const uint8_t *bytes, size_t len, fg_packet_t *pkt);
bool fg_parse_http(const fg_packet_t *pkt, fg_event_t *evt);
bool fg_parse_dns(const fg_packet_t *pkt, fg_event_t *evt);
bool fg_parse_tls_sni(const fg_packet_t *pkt, fg_event_t *evt);
int fg_rules_load(fg_rules_t *rules, const char *dir);
void fg_rules_free(fg_rules_t *rules);
void fg_detect(fg_context_t *ctx, const fg_packet_t *pkt, fg_event_t *evt);
void fg_handle_event(fg_context_t *ctx, const fg_packet_t *pkt, const fg_event_t *evt);
int fg_send_tcp_rst_pair(const fg_packet_t *pkt);
int fg_send_http_403(const fg_packet_t *pkt);

const char *fg_ip_to_str(uint32_t ip, char *buf, size_t len);
bool fg_contains_casefold(const uint8_t *haystack, size_t haystack_len, const char *needle);
bool fg_domain_matches(const char *domain, const char *rule);

#endif
