#ifndef CD_CONTEXT_H
#define CD_CONTEXT_H

#include <stdlib.h>

// Key-value pair for counting APIs and opcodes
typedef struct {
    char *key;
    int count;
} KeyCount;

// One disassembled instruction
typedef struct {
    unsigned long long addr;
    char *mnem;     // as written, prefixes included ("rep stos")
    char *base;     // points into mnem, past any prefix ("stos")
    char *ops;      // operands, NULL if none
    int func;
    int block;      // filled by build_cfg
} Insn;

typedef struct {
    char *name;
    unsigned long long addr;
    size_t first, count;    // range in insns[]
} Func;

typedef struct {
    size_t first, last;     // insn range, inclusive
    int func;
    int succ[2];
    int nsucc;
    int indirect;           // ends in a jump through a register/memory
} Block;

typedef struct {
    char *filename;

    KeyCount *apis;
    size_t apis_len, apis_cap;
    KeyCount *opcodes;
    size_t opcodes_len, opcodes_cap;

    Insn *insns;
    size_t n_insns, insns_cap;
    Func *funcs;
    size_t n_funcs, funcs_cap;
    Block *blocks;
    size_t n_blocks;

    // Semantic analysis flags
    int uses_network;
    int uses_fileops;
    int uses_registry;
    int uses_memory;
    int uses_injection;
    int uses_crypto;
    int uses_persist;

    // CFG metrics
    int cfg_num_blocks;
    int cfg_num_edges;
    double cfg_branch_density;
    double cfg_cyclomatic_complexity;
} CDContext;

void ctx_init(CDContext *ctx, const char *filename);
void ctx_add_api(CDContext *ctx, const char *api);
void ctx_add_opcode(CDContext *ctx, const char *op);
void ctx_add_func(CDContext *ctx, char *name, unsigned long long addr);
void ctx_add_insn(CDContext *ctx, unsigned long long addr, char *mnem, char *ops);
void ctx_free(CDContext *ctx);

// Instruction classes shared by the CFG builder and the IR generator
int is_jcc(const char *m);
int is_jmp(const char *m);
int is_ret(const char *m);
int is_call(const char *m);
int ends_flow(const char *m);
int direct_target(const char *ops, unsigned long long *t);
int find_insn(const CDContext *ctx, const Func *f, unsigned long long addr);

#endif // CD_CONTEXT_H
