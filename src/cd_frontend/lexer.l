%option noyywrap yylineno nounput noinput

%{
/* Lexer for `objdump -d -M intel` output (with or without raw bytes). */
#include "parser.tab.h"
#include <string.h>
#include <stdlib.h>
%}

%x INS OPS

HEX     [0-9a-fA-F]+
PFX     ((rep|repz|repe|repnz|repne|lock|bnd|notrack|data16|addr32|cs|ds|ss|es|fs|gs)[ \t]+)

%%

^{HEX}[ \t]+"<"[^>\n]*">:"  {
    char *lt = strchr(yytext, '<');
    yylval.f.a = strtoull(yytext, NULL, 16);
    yylval.f.s = strndup(lt + 1, strlen(lt) - 3);   /* drop "<" and ">:" */
    return FUNC;
}
^[ \t]*{HEX}":"             { yylval.a = strtoull(yytext, NULL, 16); BEGIN INS; return ADDR; }
\n                          { return NEWLINE; }
.                           { /* headers like "Disassembly of section .text:" */ }

<INS>([0-9a-f]{2}[ ])+[ ]*\t  { /* raw instruction bytes */ }
<INS>{PFX}*[a-z(][a-z0-9.()]*  { yylval.s = strdup(yytext); BEGIN OPS; return MNEM; }
<INS,OPS>[ \t]+               { }
<OPS>[^ \t\n][^\n]*           {
    char *s = strdup(yytext), *hash = strchr(s, '#');
    if (hash) *hash = '\0';                          /* objdump's "# 4010 <sym>" comment */
    size_t n = strlen(s);
    while (n && (s[n-1] == ' ' || s[n-1] == '\t')) s[--n] = '\0';
    yylval.s = s;
    return OPERANDS;
}
<INS,OPS>\n                   { BEGIN INITIAL; return NEWLINE; }
<INS>.                        { /* continuation bytes of a wrapped long instruction */ }
<*><<EOF>>                    { static int done; if (done) yyterminate(); done = 1; BEGIN INITIAL; return NEWLINE; }  /* file may lack a final newline */

%%
