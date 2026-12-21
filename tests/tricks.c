/* Harmless versions of tricks malware uses, for tricks.py. Compiled and read, never run. */
#include <stdint.h>
#include <string.h>
__attribute__((noinline)) void unxor(unsigned char *p, int n, unsigned char k) { for (int i = 0; i < n; i++) p[i] ^= k; }
__attribute__((noinline)) uint32_t ror13(const char *s) { uint32_t h = 0; while (*s) { h = (h >> 13) | (h << 19); h += (unsigned char)*s++; } return h; }
__attribute__((noinline)) uint32_t djb(const char *s) { uint32_t h = 5381; while (*s) h = h * 33 + *s++; return h; }
__attribute__((noinline)) void *peb(void) { void *p; __asm__("mov %%gs:0x60,%0" : "=r"(p)); return p; }
__attribute__((noinline)) long direct(long a) { long r; __asm__ volatile("mov %%rcx,%%r10; mov $0x18,%%eax; syscall" : "=a"(r) : "c"(a) : "r10", "r11"); return r; }
__attribute__((noinline)) uint64_t timing(void) { uint32_t a, d; __asm__ volatile("rdtsc" : "=a"(a), "=d"(d)); return ((uint64_t)d << 32) | a; }
__attribute__((noinline)) void use(volatile char *s) { (void)s[0]; }
__attribute__((noinline)) void stackstr(void) { volatile char s[13]; s[0]='c';s[1]='m';s[2]='d';s[3]='.';s[4]='e';s[5]='x';s[6]='e';s[7]=' ';s[8]='/';s[9]='c';s[10]=0; use(s); }
__attribute__((noinline)) int slow(void) { uint64_t a = timing(); for (volatile int i = 0; i < 9; i++); uint32_t lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi)); uint32_t l2, h2; __asm__ volatile("rdtsc" : "=a"(l2), "=d"(h2)); return (l2 - lo) > 1000 || a == 0; }
__attribute__((noinline)) int dbg(void) { unsigned char *p = peb(); __asm__("mov %%gs:0x60,%0" : "=r"(p)); return p[2]; }
__attribute__((noinline)) void fixed(unsigned char *p, int n) { for (int i = 0; i < n; i++) p[i] = p[i] ^ 0x5a; }
int main(int c, char **v) { unsigned char b[32]; memset(b, c, 32); unxor(b, 32, 7); stackstr(); fixed(b, 32); return slow() + dbg() + ror13(v[0]) + djb(v[0]) + (peb() != 0) + direct(1) + timing() + b[3]; }
