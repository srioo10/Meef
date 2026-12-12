%{
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cd_context.h"

extern int yylex(void);
extern int yylineno;
void yyerror(const char *s);
extern CDContext global_ctx;
static int parse_errors = 0;
%}

%union {
    char *s;
    unsigned long long a;
    struct { unsigned long long a; char *s; } f;
}

%token <f> FUNC
%token <a> ADDR
%token <s> MNEM OPERANDS
%token NEWLINE

%%

program
    : /* empty */
    | program line
    ;

line
    : FUNC NEWLINE                  { ctx_add_func(&global_ctx, $1.s, $1.a); }
    | ADDR MNEM OPERANDS NEWLINE    { ctx_add_insn(&global_ctx, $1, $2, $3); }
    | ADDR MNEM NEWLINE             { ctx_add_insn(&global_ctx, $1, $2, NULL); }
    | ADDR NEWLINE                  { /* wrapped bytes line */ }
    | NEWLINE
    | error NEWLINE                 { yyerrok; }
    ;

%%

void yyerror(const char *s) {
    if (++parse_errors <= 5)
        fprintf(stderr, "Parse error at line %d: %s\n", yylineno, s);
}
