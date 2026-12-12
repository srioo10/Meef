#include "cd_context.h"
#include <string.h>

// Real basic blocks per function. Leaders: function start, every in-function
// jump target, and the instruction after any jump or return.
// shortcut: calls to noreturn functions (exit, abort) still fall through; fine for metrics.
void build_cfg(CDContext *ctx) {
    char *leader = calloc(ctx->n_insns + 1, 1);
    int edges = 0, cond = 0;
    double cyclomatic = 0;

    for (size_t fi = 0; fi < ctx->n_funcs; fi++) {
        Func *f = &ctx->funcs[fi];
        if (!f->count) continue;
        size_t end = f->first + f->count;
        leader[f->first] = 1;
        for (size_t i = f->first; i < end; i++) {
            const char *m = ctx->insns[i].base;
            unsigned long long t;
            if ((is_jcc(m) || is_jmp(m)) && direct_target(ctx->insns[i].ops, &t)) {
                int ti = find_insn(ctx, f, t);
                if (ti >= 0) leader[ti] = 1;
            }
            if ((is_jcc(m) || is_jmp(m) || ends_flow(m)) && i + 1 < end) leader[i + 1] = 1;
        }
    }

    size_t nb = 0;
    for (size_t i = 0; i < ctx->n_insns; i++) nb += leader[i];
    ctx->blocks = calloc(nb ? nb : 1, sizeof(Block));
    ctx->n_blocks = 0;
    for (size_t i = 0; i < ctx->n_insns; i++) {
        if (leader[i])
            ctx->blocks[ctx->n_blocks++] = (Block){ i, i, ctx->insns[i].func, {-1, -1}, 0, 0 };
        ctx->blocks[ctx->n_blocks - 1].last = i;
        ctx->insns[i].block = (int)ctx->n_blocks - 1;
    }

    for (size_t fi = 0; fi < ctx->n_funcs; fi++) {
        Func *f = &ctx->funcs[fi];
        if (!f->count) continue;
        int fb = 0, fe = 0, fx = 0;
        for (size_t b = ctx->insns[f->first].block; b < ctx->n_blocks && ctx->blocks[b].func == (int)fi; b++) {
            Block *bl = &ctx->blocks[b];
            Insn *last = &ctx->insns[bl->last];
            const char *m = last->base;
            int has_next = bl->last + 1 < f->first + f->count;
            unsigned long long t;
            fb++;
            if (is_jcc(m) || is_jmp(m)) {
                if (direct_target(last->ops, &t)) {
                    int ti = find_insn(ctx, f, t);
                    if (ti >= 0) bl->succ[bl->nsucc++] = ctx->insns[ti].block;
                } else {
                    bl->indirect = 1;   // switch table or tail call through a pointer
                }
                if (is_jcc(m)) { cond++; if (has_next) bl->succ[bl->nsucc++] = (int)b + 1; }
            } else if (!ends_flow(m) && has_next) {
                bl->succ[bl->nsucc++] = (int)b + 1;
            }
            fe += bl->nsucc;
            fx += bl->nsucc == 0;
        }
        // exits joined to one virtual exit node: M = E + X - (N + 1) + 2
        cyclomatic += fe + (fx ? fx : 1) - fb + 1;
        edges += fe;
    }
    free(leader);

    ctx->cfg_num_blocks = (int)ctx->n_blocks;
    ctx->cfg_num_edges = edges;
    ctx->cfg_branch_density = ctx->n_insns ? (double)cond / ctx->n_insns : 0.0;
    ctx->cfg_cyclomatic_complexity = cyclomatic;    // summed over functions
}
