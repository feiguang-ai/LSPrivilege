typedef unsigned long u64;

struct module_layout {
    unsigned char pre_name[0x18];
    char name[0x38];
    unsigned char pre_init[0x128];
    int (*init)(void);
    unsigned char pre_exit[0x480];
    void (*exit)(void);
    unsigned char post_exit[0x78];
};

#ifndef NOOP
#define MAX_GUARDS 16
static u64 guard_tps[MAX_GUARDS];
static unsigned int guard_count;

struct kernel_param;

struct kernel_param_ops {
    unsigned int flags;
    int (*set)(const char *val, const struct kernel_param *kp);
    int (*get)(char *buffer, const struct kernel_param *kp);
    void (*free)(void *arg);
};

struct kernel_param {
    const char *name;
    void *mod;
    const struct kernel_param_ops *ops;
    unsigned short perm;
    signed char level;
    unsigned char flags;
    unsigned char pad[5];
    void *arg;
};

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_addrs(const char *val, const struct kernel_param *kp)
{
    (void)kp;
    guard_count = 0;
    while (*val && guard_count < MAX_GUARDS) {
        while (*val == ',' || *val == ' ') val++;
        if (!*val) break;
        if (val[0] == '0' && (val[1] == 'x' || val[1] == 'X')) val += 2;
        u64 value = 0;
        int any = 0;
        while (hex_digit(*val) >= 0) {
            value = (value << 4) | (u64)hex_digit(*val);
            val++;
            any = 1;
        }
        if (!any) return -22;
        guard_tps[guard_count++] = value;
        while (*val == ' ') val++;
        if (*val == ',') val++;
    }
    return guard_count ? 0 : -22;
}

static int get_addrs(char *buffer, const struct kernel_param *kp)
{
    (void)buffer;
    (void)kp;
    return 0;
}

static const struct kernel_param_ops addrs_ops = {
    .set = parse_addrs,
    .get = get_addrs,
};

static const struct kernel_param __param_addrs
    __attribute__((section("__param"), used)) = {
    .name = "addrs",
    .ops = &addrs_ops,
    .perm = 0,
    .level = 0,
    .flags = 0,
    .arg = guard_tps,
};
#endif

extern int init_module(void);
extern void cleanup_module(void);

int cleanup_impl(void)
{
#ifndef NOOP
    if (guard_count == 0) return -22;
    for (unsigned long i = 0; i < guard_count; i++)
        *(volatile u64 *)(guard_tps[i] + 0x38) = 0;
#endif
    return 0;
}

__attribute__((section(".text"), used)) void module_text_marker(void)
{
}

struct module_layout __this_module
    __attribute__((section(".gnu.linkonce.this_module"), aligned(64), used)) = {
    .name = "guard_cleanup",
    .init = init_module,
    .exit = cleanup_module,
};

#define MODINFO(name, value) \
    static const char modinfo_##name[] \
        __attribute__((section(".modinfo"), used, aligned(1))) = #name "=" value

#ifndef VERMAGIC_RELEASE
#define VERMAGIC_RELEASE "6.18.21-android17-5-g805aa6adea19-abogki576585092-4k"
#endif

MODINFO(name, "guard_cleanup");
MODINFO(license, "GPL");
MODINFO(depends, "");
MODINFO(vermagic, VERMAGIC_RELEASE " SMP preempt mod_unload modversions aarch64");
MODINFO(description, "one-shot guard tracepoint cleanup");
MODINFO(version, "1.0");
MODINFO(retpoline, "Y");
#ifndef NOOP
MODINFO(parm, "addrs:guard tracepoint addresses");
#endif

static const unsigned char note_linux[48]
    __attribute__((section(".note.Linux"), used, aligned(4))) = {
    0x06, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x4c, 0x69, 0x6e, 0x75,
    0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x01, 0x01, 0x00, 0x00, 0x4c, 0x69, 0x6e, 0x75,
    0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static const unsigned int module_layout_crc
    __attribute__((section("__version_ext_crcs"), used, aligned(4))) = 0x60801db3;
static const char module_layout_name[]
    __attribute__((section("__version_ext_names"), used, aligned(1))) = "module_layout";

__asm__(".section __versions,\"a\",@progbits\n");
__asm__(".section .plt,\"a\",@progbits\n");
__asm__(".section .init.plt,\"a\",@progbits\n");
__asm__(".section .text.ftrace_trampoline,\"a\",@progbits\n");
__asm__(".section .init.text.ftrace_trampoline,\"a\",@progbits\n");
__asm__(".section .note.GNU-stack,\"\",@progbits\n");
