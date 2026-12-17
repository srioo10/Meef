#!/usr/bin/env python3
"""Standard static PE features (pefile only, the file is never run), for the v2 classifier.

    python3 data/models/static_features.py sample.exe      # prints the features
"""
import json
import math
import sys
from collections import Counter
from pathlib import Path

import pefile

# Imported API names by category. A/W/Ex suffixes are stripped before matching.
API_CATEGORIES = {
    "crypto": {"CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptAcquireContext", "CryptImportKey",
               "CryptExportKey", "CryptDeriveKey", "CryptHashData", "CryptCreateHash", "CryptGenRandom",
               "BCryptEncrypt", "BCryptDecrypt", "BCryptGenRandom", "BCryptOpenAlgorithmProvider",
               "BCryptGenerateSymmetricKey", "BCryptImportKeyPair", "CryptProtectData", "CryptUnprotectData",
               "CryptStringToBinary", "CryptBinaryToString", "SystemFunction036"},
    "injection": {"VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "ReadProcessMemory",
                  "CreateRemoteThread", "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "QueueUserAPC",
                  "SetThreadContext", "GetThreadContext", "NtWriteVirtualMemory", "RtlCreateUserThread",
                  "NtCreateThread", "OpenProcess", "OpenThread", "SuspendThread", "NtAllocateVirtualMemory",
                  "NtProtectVirtualMemory", "MapViewOfFile", "NtMapViewOfSection"},
    "process": {"CreateProcess", "CreateProcessAsUser", "ShellExecute", "WinExec", "TerminateProcess",
                "CreateToolhelp32Snapshot", "Process32First", "Process32Next", "Module32First", "Thread32First",
                "OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValue", "EnumProcesses",
                "DuplicateToken", "ImpersonateLoggedOnUser"},
    "network": {"WSAStartup", "socket", "connect", "send", "recv", "sendto", "recvfrom", "gethostbyname",
                "getaddrinfo", "inet_addr", "InternetOpen", "InternetOpenUrl", "InternetReadFile",
                "InternetConnect", "HttpOpenRequest", "HttpSendRequest", "URLDownloadToFile", "WinHttpOpen",
                "WinHttpConnect", "WinHttpSendRequest", "WinHttpReadData", "WinHttpOpenRequest", "DnsQuery_",
                "InternetCrackUrl", "FtpPutFile", "WSASocket", "WSAConnect"},
    "registry": {"RegOpenKey", "RegSetValue", "RegCreateKey", "RegQueryValue", "RegDeleteKey", "RegDeleteValue",
                 "RegEnumKey", "RegEnumValue", "RegCloseKey", "SHGetValue", "SHSetValue"},
    "antidebug": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                  "OutputDebugString", "NtSetInformationThread", "ZwQueryInformationProcess",
                  "NtQuerySystemInformation", "GetTickCount"},
    "dynload": {"LoadLibrary", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress", "GetModuleHandle"},
    "service": {"CreateService", "OpenSCManager", "StartService", "ChangeServiceConfig", "OpenService",
                "ControlService", "DeleteService", "StartServiceCtrlDispatcher"},
    "fileenum": {"FindFirstFile", "FindNextFile", "GetLogicalDrives", "GetDriveType", "MoveFile",
                 "GetLogicalDriveStrings", "SetFileAttributes", "DeleteFile"},
    "spy": {"GetAsyncKeyState", "GetKeyState", "SetWindowsHook", "GetForegroundWindow", "BitBlt",
            "GetClipboardData", "OpenClipboard", "GetWindowText", "GetDC"},
}
STANDARD_SECTIONS = {".text", ".data", ".rdata", ".idata", ".edata", ".pdata", ".rsrc", ".reloc", ".tls", ".bss",
                     ".CRT", ".xdata", ".didat", ".gfids", ".00cfg", ".code", "CODE", "DATA", "BSS", ".gehcont",
                     ".fptable", ".retplne", ".voltbl", ".buildid", ".eh_fram", ".rodata", ".symtab"}


def entropy(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


def base_name(name):
    for suffix in ("ExA", "ExW", "Ex", "A", "W"):
        if name.endswith(suffix) and name[:-len(suffix)]:
            stem = name[:-len(suffix)]
            if any(stem in cat for cat in API_CATEGORIES.values()):
                return stem
    return name


def static_features(path):
    data = Path(path).read_bytes()
    pe = pefile.PE(data=data)
    f = {}

    imports = [(e.dll.decode(errors="ignore").lower(), i.name.decode(errors="ignore") if i.name else None)
               for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) for i in e.imports]
    names = {base_name(n) for _, n in imports if n}
    f["imp_total"] = len(imports)
    f["imp_dlls"] = len({d for d, _ in imports})
    f["imp_by_ordinal"] = sum(n is None for _, n in imports)
    for cat, apis in API_CATEGORIES.items():
        f[f"api_{cat}"] = len(names & apis)
    f["exports"] = len(getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or [])

    secs = pe.sections
    ent = [s.get_entropy() for s in secs]
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_sec = next((s for s in secs if s.contains_rva(ep)), None)
    f["sec_count"] = len(secs)
    f["sec_entropy_max"] = max(ent, default=0.0)
    f["sec_entropy_mean"] = sum(ent) / len(ent) if ent else 0.0
    f["sec_entropy_ep"] = ep_sec.get_entropy() if ep_sec else 0.0
    f["sec_exec"] = sum(bool(s.Characteristics & 0x20000000) for s in secs)
    f["sec_wx"] = sum(bool(s.Characteristics & 0x20000000 and s.Characteristics & 0x80000000) for s in secs)
    f["sec_nonstandard"] = sum(s.Name.rstrip(b"\0").decode(errors="ignore") not in STANDARD_SECTIONS for s in secs)
    f["sec_virt_raw_max"] = max((s.Misc_VirtualSize / max(s.SizeOfRawData, 1) for s in secs), default=0.0)
    f["sec_zero_raw"] = sum(s.SizeOfRawData == 0 for s in secs)
    f["ep_not_first_exec"] = int(ep_sec is None or ep_sec is not next((s for s in secs if s.Characteristics & 0x20000000), None))

    overlay_at = pe.get_overlay_data_start_offset()
    overlay = data[overlay_at:] if overlay_at else b""
    dirs, sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    f["log_size"] = math.log10(len(data))
    f["overlay_log"] = math.log10(1 + len(overlay))
    f["overlay_entropy"] = entropy(overlay[:1 << 20])
    f["signed"] = int(len(dirs) > sec and dirs[sec].Size > 0)   # a PE may list fewer directories

    res = [e for t in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", []) or []
           for n in getattr(getattr(t, "directory", None), "entries", []) or []
           for e in getattr(getattr(n, "directory", None), "entries", []) or [] if hasattr(e, "data")]
    res_bytes = sum(e.data.struct.Size for e in res)
    f["res_count"] = len(res)
    f["res_share"] = res_bytes / len(data)
    f["has_version_info"] = int(hasattr(pe, "VS_VERSIONINFO"))

    dc = pe.OPTIONAL_HEADER.DllCharacteristics
    f["is_dll"] = int(pe.is_dll())
    f["gui"] = int(pe.OPTIONAL_HEADER.Subsystem == 2)
    f["aslr"] = int(bool(dc & 0x40))
    f["nx"] = int(bool(dc & 0x100))
    f["cfg_guard"] = int(bool(dc & 0x4000))
    f["has_tls"] = int(hasattr(pe, "DIRECTORY_ENTRY_TLS"))
    f["has_debug"] = int(hasattr(pe, "DIRECTORY_ENTRY_DEBUG"))
    f["has_reloc"] = int(hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"))
    f["has_rich"] = int(pe.parse_rich_header() is not None)
    f["upx"] = int(any(s.Name.startswith(b"UPX") for s in secs))
    # packer sign: little to import, high-entropy code
    f["packed_sign"] = int(len(imports) < 20 and f["sec_entropy_max"] > 7.0)
    pe.close()
    return f


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(json.dumps(static_features(sys.argv[1]), indent=1))
