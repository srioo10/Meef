#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv) { puts(argv[0]); MessageBoxA(0, argv[0], "meef", 0); ExitProcess(0); }
