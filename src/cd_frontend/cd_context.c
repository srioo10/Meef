#include "cd_context.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

#define GROW(arr, len, cap) do { \
    if ((len) >= (cap)) { (cap) = (cap) ? (cap) * 2 : 64; \
        (arr) = realloc((arr), (cap) * sizeof(*(arr))); } } while (0)

void ctx_init(CDContext *ctx, const char *filename) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->filename = strdup(filename);
}

static void add_count(KeyCount **arr, size_t *len, size_t *cap, const char *key) {
    for (size_t i = 0; i < *len; i++)
        if (strcmp((*arr)[i].key, key) == 0) { (*arr)[i].count++; return; }
    GROW(*arr, *len, *cap);
    (*arr)[*len].key = strdup(key);
    (*arr)[*len].count = 1;
    (*len)++;
}

void ctx_add_api(CDContext *ctx, const char *api) {
    add_count(&ctx->apis, &ctx->apis_len, &ctx->apis_cap, api);
}

void ctx_add_opcode(CDContext *ctx, const char *op) {
    add_count(&ctx->opcodes, &ctx->opcodes_len, &ctx->opcodes_cap, op);
}

void ctx_add_func(CDContext *ctx, char *name, unsigned long long addr) {
    GROW(ctx->funcs, ctx->n_funcs, ctx->funcs_cap);
    ctx->funcs[ctx->n_funcs++] = (Func){ name, addr, ctx->n_insns, 0 };
}

// Name of the called symbol in "401020 <CreateFileA@plt>" or, after pe_imports.py,
// "QWORD PTR [rip+0x10bfc] <USER32.dll!MessageBoxA>". NULL for unresolved
// indirect calls and calls into the middle of a function ("<main+0x10>").
static char *call_symbol(const char *ops) {
    const char *lt = ops ? strchr(ops, '<') : NULL, *gt = lt ? strchr(lt, '>') : NULL;
    if (!gt || memchr(lt, '+', gt - lt)) return NULL;
    const char *bang = memchr(lt, '!', gt - lt);
    if (bang) lt = bang;        // drop the DLL
    char *s = strndup(lt + 1, gt - lt - 1), *at = strchr(s, '@');
    if (at) *at = '\0';     // puts@plt, memcpy@@GLIBC_2.14
    return s;
}

void ctx_add_insn(CDContext *ctx, unsigned long long addr, char *mnem, char *ops) {
    if (ctx->n_funcs == 0) ctx_add_func(ctx, strdup("<unnamed>"), addr);
    GROW(ctx->insns, ctx->n_insns, ctx->insns_cap);
    char *base = strrchr(mnem, ' ');
    base = base ? base + 1 : mnem;
    ctx->insns[ctx->n_insns++] = (Insn){ addr, mnem, base, ops, (int)ctx->n_funcs - 1, -1 };
    ctx->funcs[ctx->n_funcs - 1].count++;

    char up[32];
    size_t n = 0;
    for (; base[n] && n < sizeof(up) - 1; n++) up[n] = toupper((unsigned char)base[n]);
    up[n] = '\0';
    ctx_add_opcode(ctx, up);

    if (is_call(base) || is_jmp(base)) {    // jmp to an import = tail call
        char *sym = call_symbol(ops);
        if (sym && (is_call(base) || strstr(ops, "@plt") || strchr(ops, '!'))) ctx_add_api(ctx, sym);
        free(sym);
    }
}

int is_jcc(const char *m) {
    return (m[0] == 'j' && strcmp(m, "jmp") != 0) || strncmp(m, "loop", 4) == 0;
}
int is_jmp(const char *m)  { return strcmp(m, "jmp") == 0; }
int is_ret(const char *m)  { return strncmp(m, "ret", 3) == 0 || strncmp(m, "iret", 4) == 0; }
int is_call(const char *m) { return strcmp(m, "call") == 0; }
int ends_flow(const char *m) { return is_ret(m) || strcmp(m, "hlt") == 0 || strcmp(m, "ud2") == 0; }

// Direct branch target: objdump prints "401020 <sym>". Registers like "eax"
// start with hex digits but stop at a non-hex char, so they fail the check.
int direct_target(const char *ops, unsigned long long *t) {
    if (!ops) return 0;
    char *end;
    *t = strtoull(ops, &end, 16);
    return end != ops && (*end == '\0' || *end == ' ');
}

// Index of the instruction at addr inside f, or -1. insns are address-sorted per function.
int find_insn(const CDContext *ctx, const Func *f, unsigned long long addr) {
    size_t lo = f->first, hi = f->first + f->count;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (ctx->insns[mid].addr < addr) lo = mid + 1; else hi = mid;
    }
    return (lo < f->first + f->count && ctx->insns[lo].addr == addr) ? (int)lo : -1;
}

void ctx_free(CDContext *ctx) {
    free(ctx->filename);
    for (size_t i = 0; i < ctx->apis_len; i++) free(ctx->apis[i].key);
    for (size_t i = 0; i < ctx->opcodes_len; i++) free(ctx->opcodes[i].key);
    for (size_t i = 0; i < ctx->n_insns; i++) { free(ctx->insns[i].mnem); free(ctx->insns[i].ops); }
    for (size_t i = 0; i < ctx->n_funcs; i++) free(ctx->funcs[i].name);
    free(ctx->apis); free(ctx->opcodes); free(ctx->insns); free(ctx->funcs); free(ctx->blocks);
}
