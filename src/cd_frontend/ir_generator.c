#include <stdio.h>
#include <string.h>
#include "cd_context.h"

static void jstr(FILE *f, const char *s) {
    fputc('"', f);
    for (; s && *s; s++) {
        if (*s == '"' || *s == '\\') fprintf(f, "\\%c", *s);
        else if ((unsigned char)*s < 0x20 || (unsigned char)*s >= 0x80) fprintf(f, "\\u%04x", (unsigned char)*s);  // names come from the sample: keep the JSON valid
        else fputc(*s, f);
    }
    fputc('"', f);
}

// Split "a,b[,c]" at top-level commas (commas inside [] belong to the operand).
static int split_ops(const char *ops, char out[3][128]) {
    int n = 0, depth = 0;
    size_t k = 0;
    out[0][0] = '\0';
    for (const char *p = ops; p && *p && n < 3; p++) {
        if (*p == '[') depth++;
        if (*p == ']') depth--;
        if (*p == ',' && depth == 0) { out[n++][k] = '\0'; k = 0; if (n < 3) out[n][0] = '\0'; continue; }
        if (k < 127) out[n][k++] = *p;
    }
    if (ops && *ops && n < 3) out[n++][k] = '\0';
    // drop size noise: "QWORD PTR [rbp-0x8]" -> "[rbp-0x8]"
    for (int i = 0; i < n; i++) {
        char *ptr = strstr(out[i], "PTR ");
        if (ptr) memmove(out[i], ptr + 4, strlen(ptr + 4) + 1);
    }
    return n;
}

static void target_label(const CDContext *ctx, const Insn *in, char *buf, size_t sz) {
    unsigned long long t;
    const char *lt = in->ops ? strchr(in->ops, '<') : NULL;
    int ti = direct_target(in->ops, &t) ? find_insn(ctx, &ctx->funcs[in->func], t) : -1;
    if (ti >= 0 && !(lt && is_call(in->base)))  // a named call (import thunk) beats a block label
        snprintf(buf, sz, "B%d", ctx->insns[ti].block);
    else if (lt) {
        const char *gt = strchr(lt, '>');
        snprintf(buf, sz, "%.*s", gt ? (int)(gt - lt - 1) : 64, lt + 1);
    } else snprintf(buf, sz, "*%s", in->ops ? in->ops : "?");
}

// One instruction as three-address code. Returns 0 for instructions with no effect (nop, endbr).
static int tac(const CDContext *ctx, const Insn *in, char *out, size_t sz) {
    static const struct { const char *m, *op; } bin[] = {
        {"add","+"},{"sub","-"},{"imul","*"},{"and","&"},{"or","|"},{"xor","^"},
        {"shl","<<"},{"sal","<<"},{"shr",">>"},{"sar",">>s"},{"adc","+c"},{"sbb","-c"},
    };
    const char *m = in->base;
    char o[3][128], lbl[128];
    int n = split_ops(in->ops, o);

    if (!strncmp(m, "nop", 3) || !strncmp(m, "endbr", 5)) return 0;
    if (is_jcc(m))  { target_label(ctx, in, lbl, sizeof lbl); snprintf(out, sz, "if %s goto %s", m + 1, lbl); return 1; }
    if (is_jmp(m))  { target_label(ctx, in, lbl, sizeof lbl); snprintf(out, sz, "goto %s", lbl); return 1; }
    if (is_call(m)) { target_label(ctx, in, lbl, sizeof lbl); snprintf(out, sz, "call %s", lbl); return 1; }
    if (is_ret(m))  { snprintf(out, sz, "return"); return 1; }
    if (!strcmp(m, "leave")) { snprintf(out, sz, "sp = bp; bp = *(sp++)"); return 1; }
    if (!strcmp(m, "push") && n == 1) { snprintf(out, sz, "*(--sp) = %s", o[0]); return 1; }
    if (!strcmp(m, "pop") && n == 1)  { snprintf(out, sz, "%s = *(sp++)", o[0]); return 1; }
    if (n == 1) {
        if (!strcmp(m, "inc")) { snprintf(out, sz, "%s = %s + 1", o[0], o[0]); return 1; }
        if (!strcmp(m, "dec")) { snprintf(out, sz, "%s = %s - 1", o[0], o[0]); return 1; }
        if (!strcmp(m, "neg")) { snprintf(out, sz, "%s = -%s", o[0], o[0]); return 1; }
        if (!strcmp(m, "not")) { snprintf(out, sz, "%s = ~%s", o[0], o[0]); return 1; }
        if (!strncmp(m, "set", 3)) { snprintf(out, sz, "%s = %s", o[0], m + 3); return 1; }
    }
    if (n == 2) {
        if (!strcmp(m, "mov") || !strcmp(m, "movabs") || !strncmp(m, "movap", 5) || !strncmp(m, "movup", 5)
            || !strcmp(m, "movdqa") || !strcmp(m, "movdqu") || !strcmp(m, "movq") || !strcmp(m, "movd")) {
            snprintf(out, sz, "%s = %s", o[0], o[1]); return 1;
        }
        if (!strncmp(m, "movz", 4)) { snprintf(out, sz, "%s = zext(%s)", o[0], o[1]); return 1; }
        if (!strncmp(m, "movs", 4) && m[4] == 'x') { snprintf(out, sz, "%s = sext(%s)", o[0], o[1]); return 1; }
        if (!strncmp(m, "cmov", 4)) { snprintf(out, sz, "if %s: %s = %s", m + 4, o[0], o[1]); return 1; }
        if (!strcmp(m, "lea")) {
            char *a = o[1];
            size_t l = strlen(a);
            if (a[0] == '[' && l > 1 && a[l-1] == ']') { a[l-1] = '\0'; a++; }
            snprintf(out, sz, "%s = %s", o[0], a); return 1;
        }
        if (!strcmp(m, "cmp"))  { snprintf(out, sz, "flags = %s - %s", o[0], o[1]); return 1; }
        if (!strcmp(m, "test")) { snprintf(out, sz, "flags = %s & %s", o[0], o[1]); return 1; }
        if (!strcmp(m, "xchg")) { snprintf(out, sz, "t = %s; %s = %s; %s = t", o[0], o[0], o[1], o[1]); return 1; }
        if (!strcmp(m, "xor") && !strcmp(o[0], o[1])) { snprintf(out, sz, "%s = 0", o[0]); return 1; }
        for (size_t i = 0; i < sizeof bin / sizeof *bin; i++)
            if (!strcmp(m, bin[i].m)) { snprintf(out, sz, "%s = %s %s %s", o[0], o[0], bin[i].op, o[1]); return 1; }
    }
    if (n == 3 && !strcmp(m, "imul")) { snprintf(out, sz, "%s = %s * %s", o[0], o[1], o[2]); return 1; }
    snprintf(out, sz, "%s %s", in->mnem, in->ops ? in->ops : "");  // opaque: SIMD, string ops, ...
    return 1;
}

static void write_counts(FILE *f, const char *name, KeyCount *kc, size_t n) {
    fprintf(f, "  \"%s\": [\n", name);
    for (size_t i = 0; i < n; i++) {
        fprintf(f, "    {\"name\": ");
        jstr(f, kc[i].key);
        fprintf(f, ", \"count\": %d}%s\n", kc[i].count, i + 1 < n ? "," : "");
    }
    fprintf(f, "  ],\n");
}

void write_ir_json(CDContext *ctx, const char *outpath) {
    FILE *f = fopen(outpath, "w");
    if (!f) { perror("fopen"); return; }

    fprintf(f, "{\n  \"filename\": ");
    jstr(f, ctx->filename);
    fprintf(f, ",\n  \"behavior\": {\n");
    fprintf(f, "    \"uses_network\": %d,\n    \"uses_fileops\": %d,\n    \"uses_registry\": %d,\n",
            ctx->uses_network, ctx->uses_fileops, ctx->uses_registry);
    fprintf(f, "    \"uses_memory\": %d,\n    \"uses_injection\": %d,\n    \"uses_crypto\": %d,\n    \"uses_persist\": %d\n  },\n",
            ctx->uses_memory, ctx->uses_injection, ctx->uses_crypto, ctx->uses_persist);
    fprintf(f, "  \"cfg\": {\n    \"num_blocks\": %d,\n    \"num_edges\": %d,\n", ctx->cfg_num_blocks, ctx->cfg_num_edges);
    fprintf(f, "    \"branch_density\": %.4f,\n    \"cyclomatic_complexity\": %.4f\n  },\n",
            ctx->cfg_branch_density, ctx->cfg_cyclomatic_complexity);
    write_counts(f, "apis", ctx->apis, ctx->apis_len);
    write_counts(f, "opcodes", ctx->opcodes, ctx->opcodes_len);

    fprintf(f, "  \"functions\": [");
    int first_fn = 1;
    char line[512];
    for (size_t fi = 0; fi < ctx->n_funcs; fi++) {
        Func *fn = &ctx->funcs[fi];
        if (!fn->count) continue;
        fprintf(f, "%s\n    {\"name\": ", first_fn ? "" : ",");
        first_fn = 0;
        jstr(f, fn->name);
        fprintf(f, ", \"addr\": \"0x%llx\", \"blocks\": [", fn->addr);
        int first_b = 1;
        for (size_t b = ctx->insns[fn->first].block; b < ctx->n_blocks && ctx->blocks[b].func == (int)fi; b++) {
            Block *bl = &ctx->blocks[b];
            fprintf(f, "%s\n      {\"id\": \"B%zu\", \"addr\": \"0x%llx\", \"succs\": [", first_b ? "" : ",",
                    b, ctx->insns[bl->first].addr);
            first_b = 0;
            for (int s = 0; s < bl->nsucc; s++) fprintf(f, "%s\"B%d\"", s ? ", " : "", bl->succ[s]);
            fprintf(f, "], \"indirect\": %s, \"tac\": [", bl->indirect ? "true" : "false");
            int first_t = 1;
            for (size_t i = bl->first; i <= bl->last; i++) {
                if (!tac(ctx, &ctx->insns[i], line, sizeof line)) continue;
                fprintf(f, "%s", first_t ? "" : ", ");
                first_t = 0;
                jstr(f, line);
            }
            fprintf(f, "]}");
        }
        fprintf(f, "\n    ]}");
    }
    fprintf(f, "\n  ]\n}\n");
    fclose(f);
}
