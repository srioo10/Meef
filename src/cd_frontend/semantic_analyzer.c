#include <string.h>
#include <strings.h>
#include <ctype.h>
#include "cd_context.h"

// Check if string looks like a hex address
int is_address(const char *str) {
    if (!str || strlen(str) == 0) return 0;
    
    // Check for 0x prefix
    if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
        for (size_t i = 2; i < strlen(str); i++) {
            if (!isxdigit((unsigned char)str[i])) return 0;
        }
        return strlen(str) > 4;  // Must be reasonable length
    }
    
    // Check if all hex digits (addresses without 0x)
    if (strlen(str) >= 6) {  // Addresses are typically 6+ hex digits
        for (size_t i = 0; i < strlen(str); i++) {
            if (!isxdigit((unsigned char)str[i])) return 0;
        }
        return 1;
    }
    
    return 0;
}

void semantic_analyze(CDContext *ctx) {
    // Flags come only from called API names; no names, no flags.
    for (size_t i = 0; i < ctx->apis_len; i++) {
        const char *api = ctx->apis[i].key;
        
        // Skip addresses
        if (is_address(api)) continue;
        
        // Skip single-char or very short strings
        if (strlen(api) < 4) continue;
        
        
        // Network operations
        if (strcasestr(api, "Internet") || strcasestr(api, "Http") || 
            strcasestr(api, "send") || strcasestr(api, "recv") ||
            strcasestr(api, "socket") || strcasestr(api, "connect") ||
            strcasestr(api, "WSA") || strcasestr(api, "WinHttp") ||
            strcasestr(api, "URL") || strcasestr(api, "Download")) {
            ctx->uses_network = 1;
        }
        
        // File operations
        if (strcasestr(api, "File") || strcasestr(api, "Read") ||
            strcasestr(api, "Write") || strcasestr(api, "Open") ||
            strcasestr(api, "Close") || strcasestr(api, "Find") ||
            strcasestr(api, "Delete") || strcasestr(api, "Copy") ||
            strcasestr(api, "Move")) {
            ctx->uses_fileops = 1;
        }
        
        // Registry operations
        if (strcasestr(api, "Reg") || strcasestr(api, "Key")) {
            ctx->uses_registry = 1;
        }
        
        // Memory operations
        if (strcasestr(api, "Alloc") || strcasestr(api, "Virtual") ||
            strcasestr(api, "Heap") || strcasestr(api, "Memory") ||
            strcasestr(api, "Process")) {
            ctx->uses_memory = 1;
        }
        
        // Injection
        if (strcasestr(api, "Thread") || strcasestr(api, "Inject") ||
            strcasestr(api, "Remote") || strcasestr(api, "Hook")) {
            ctx->uses_injection = 1;
        }
        
        // Crypto
        if (strcasestr(api, "Crypt") || strcasestr(api, "Encrypt") ||
            strcasestr(api, "Hash") || strcasestr(api, "Cipher")) {
            ctx->uses_crypto = 1;
        }
        
        // Persistence
        if (strcasestr(api, "Service") || strcasestr(api, "Startup") ||
            strcasestr(api, "Execute") || strcasestr(api, "Create")) {
            ctx->uses_persist = 1;
        }
    }
}
