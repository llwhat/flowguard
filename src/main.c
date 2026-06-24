#include "flowguard.h"

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *argv0)
{
    printf("Usage: %s -i <iface> [-r rules_dir] [-m mirror|inline] [-a alert|rst|403] [--no-icp] [-v]\n", argv0);
    printf("\nExamples:\n");
    printf("  sudo %s -i eth0 -r rules -m mirror -a alert\n", argv0);
    printf("  sudo %s -i eth0 -r rules -m inline -a rst\n", argv0);
}

static void defaults(fg_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->rules_dir, sizeof(cfg->rules_dir), "rules");
    snprintf(cfg->bpf, sizeof(cfg->bpf), "tcp or udp port 53");
    cfg->mode = FG_MODE_MIRROR;
    cfg->action = FG_ACTION_ALERT;
    cfg->enforce_icp = true;
}

int main(int argc, char **argv)
{
    fg_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    defaults(&ctx.config);

    static const struct option long_opts[] = {
        {"iface", required_argument, NULL, 'i'},
        {"rules", required_argument, NULL, 'r'},
        {"mode", required_argument, NULL, 'm'},
        {"action", required_argument, NULL, 'a'},
        {"bpf", required_argument, NULL, 'b'},
        {"no-icp", no_argument, NULL, 1000},
        {"verbose", no_argument, NULL, 'v'},
        {"help", no_argument, NULL, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:r:m:a:b:vh", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'i':
            snprintf(ctx.config.iface, sizeof(ctx.config.iface), "%s", optarg);
            break;
        case 'r':
            snprintf(ctx.config.rules_dir, sizeof(ctx.config.rules_dir), "%s", optarg);
            break;
        case 'm':
            if (strcmp(optarg, "inline") == 0) {
                ctx.config.mode = FG_MODE_INLINE;
            } else if (strcmp(optarg, "mirror") == 0) {
                ctx.config.mode = FG_MODE_MIRROR;
            } else {
                fprintf(stderr, "Unknown mode: %s\n", optarg);
                return 2;
            }
            break;
        case 'a':
            if (strcmp(optarg, "403") == 0) {
                ctx.config.action = FG_ACTION_403;
            } else if (strcmp(optarg, "rst") == 0) {
                ctx.config.action = FG_ACTION_RST;
            } else if (strcmp(optarg, "alert") == 0) {
                ctx.config.action = FG_ACTION_ALERT;
            } else {
                fprintf(stderr, "Unknown action: %s\n", optarg);
                return 2;
            }
            break;
        case 'b':
            snprintf(ctx.config.bpf, sizeof(ctx.config.bpf), "%s", optarg);
            break;
        case 'v':
            ctx.config.verbose = true;
            break;
        case 1000:
            ctx.config.enforce_icp = false;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return opt == 'h' ? 0 : 2;
        }
    }

    if (ctx.config.iface[0] == '\0') {
        usage(argv[0]);
        return 2;
    }

    if (fg_rules_load(&ctx.rules, ctx.config.rules_dir) != 0) {
        fg_rules_free(&ctx.rules);
        return 1;
    }

    ctx.log_fp = fopen("flowguard.log", "a");
    if (!ctx.log_fp) {
        perror("fopen flowguard.log");
        fg_rules_free(&ctx.rules);
        return 1;
    }

    int rc = fg_capture_run(&ctx);
    fclose(ctx.log_fp);
    fg_rules_free(&ctx.rules);
    return rc;
}
