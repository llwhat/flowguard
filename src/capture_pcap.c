#include "flowguard.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static void on_packet(uint8_t *user, const struct pcap_pkthdr *hdr, const uint8_t *bytes)
{
    fg_context_t *ctx = (fg_context_t *)user;
    fg_packet_t pkt;
    fg_event_t evt;

    if (!fg_parse_packet(bytes, hdr->caplen, &pkt)) {
        return;
    }

    memset(&evt, 0, sizeof(evt));
    if (!(fg_parse_http(&pkt, &evt) ||
          fg_parse_dns(&pkt, &evt) ||
          fg_parse_tls_sni(&pkt, &evt))) {
        return;
    }

    fg_detect(ctx, &pkt, &evt);
    fg_handle_event(ctx, &pkt, &evt);
}

int fg_capture_run(fg_context_t *ctx)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    bpf_u_int32 net = 0;
    bpf_u_int32 mask = 0;

    // 查找网卡信息
    if (pcap_lookupnet(ctx->config.iface, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "pcap_lookupnet warning: %s\n", errbuf);
    }
    // 获取句柄，并设置捕获数据包的最大长度65535、混杂模式1、超时时间1ms
    ctx->pcap = pcap_open_live(ctx->config.iface, 65535, 1, 1000, errbuf);
    if (!ctx->pcap) {
        fprintf(stderr, "pcap_open_live failed: %s\n", errbuf);
        return 1;
    }

    // 判断是Ethernet类型
    if (pcap_datalink(ctx->pcap) != DLT_EN10MB) {
        fprintf(stderr, "Only Ethernet capture is supported in this MVP.\n");
        pcap_close(ctx->pcap);
        return 1;
    }

    // 把过滤规则编译进程序
    if (pcap_compile(ctx->pcap, &fp, ctx->config.bpf, 1, mask) == -1) {
        fprintf(stderr, "pcap_compile failed: %s\n", pcap_geterr(ctx->pcap));
        pcap_close(ctx->pcap);
        return 1;
    }
    // 设置过滤规则
    if (pcap_setfilter(ctx->pcap, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(ctx->pcap));
        pcap_freecode(&fp);
        pcap_close(ctx->pcap);
        return 1;
    }
    pcap_freecode(&fp);

    printf("flowguard listening on %s, mode=%s, action=%s, bpf=\"%s\"\n",
           ctx->config.iface,
           ctx->config.mode == FG_MODE_INLINE ? "inline" : "mirror",
           ctx->config.action == FG_ACTION_403 ? "403" : (ctx->config.action == FG_ACTION_RST ? "rst" : "alert"),
           ctx->config.bpf);

    int rc = pcap_loop(ctx->pcap, -1, on_packet, (uint8_t *)ctx);
    if (rc == -1) {
        fprintf(stderr, "pcap_loop failed: %s\n", pcap_geterr(ctx->pcap));
    }

    pcap_close(ctx->pcap);
    return rc == -1 ? 1 : 0;
}
