/**
 * hibiki (yane) engine, localization support
 *   v0.1.2, developed by devseed
 *
 * note:
 *
 *   If you want to make compatible for winxp, you can use tcc or llvm-mingw 18 to compile
 *   (mingw-w64 gcc 12 might failed for xp, also you can install One-Core-API)
 *
 * tested game:
 *   まほ×ろば
 *
 * override/config.ini // number must be decimal except patchpattern
 *   patch=addr:bytes;...
*/

#include <stdio.h>
#include <locale.h>
#include <windows.h>
#include <shlwapi.h>

#define WINDYN_NOINLINE
#define WINOVERRIDE_STATIC
#define WINOVERRIDE_NOCODEPAGE
#define WINOVERRIDE_IMPLEMENTATION
#ifdef USECOMPAT
// #include "winoverride_v0_1_9.h"
#include "winoverride_v0_2_4.h"
#else
#include "winoverride.h"
#endif

#define CONFIG_PATHA "override\\config.ini"

struct hibikicfg_t
{
    bool dummy;
};

static struct hibikicfg_t g_cfg =
{
    .dummy = TRUE
};

#if 1 // iat hooks
#endif

#if 1 // inline hooks
MINHOOK_DEFINE(MultiByteToWideChar);
MINHOOK_DEFINE(WideCharToMultiByte);

static int WINAPI MultiByteToWideChar_hook(
    UINT CodePage,
    DWORD dwFlags,
    LPCCH lpMultiByteStr,
    int cbMultiByte,
    LPWSTR lpWideCharStr,
    int cchWideChar)
{
    MINHOOK_ENTERFUNC(MultiByteToWideChar);
    volatile void *retaddr = 0;
#ifdef __GNUC__ // retaddr does not work on -Os
    asm volatile("mov 4(%%ebp), %0" : "=r" (retaddr));
#endif
    CodePage = CP_UTF8;

    // both text line or filename will go here, use "storage" to filter the filename for cp932
    // remove "@eval exp="tf.GoSceneStorage = 'koアペンド_01.ks'", "@bg storage=bg_001a"
    if(!strstr(lpMultiByteStr, "storage") && !strstr(lpMultiByteStr, "Storage")
        && !strchr(lpMultiByteStr, '"') && !strchr(lpMultiByteStr, '\''))
    {
        if(strstr(lpMultiByteStr, ".png") || strstr(lpMultiByteStr, ".ogg")
         || strstr(lpMultiByteStr, ".ks") || strstr(lpMultiByteStr, ".txt"))
        {
            CodePage = 932;
        }

        // xxx.csv might occurs in a line , like "0	ベース	0	base.csv"
        // in mahoroba, only stand_xxx needs to convert to cp932
        if(strstr(lpMultiByteStr, ".csv"))
        {
            if(strstr(lpMultiByteStr, "stand_"))   CodePage = 932;
        }
    }

    int res = pfn(CodePage, dwFlags,
        lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar);
    // printf("MultiByteToWideChar %p %s\n", retaddr, lpMultiByteStr);
    MINHOOK_LEAVEFUNC(MultiByteToWideChar);
    return res;
}

static int WINAPI WideCharToMultiByte_hook(
    UINT CodePage,
    DWORD dwFlags,
    LPCWCH lpWideCharStr,
    int cchWideChar,
    LPSTR lpMultiByteStr,
    int cbMultiByte,
    LPCCH lpDefaultChar,
    LPBOOL lpUsedDefaultChar)
{
    MINHOOK_ENTERFUNC(WideCharToMultiByte);
    volatile void *retaddr = 0;
#ifdef __GNUC__ // retaddr does not work on -Os
    asm volatile("mov 4(%%ebp), %0" : "=r" (retaddr));
#endif
    CodePage = CP_UTF8;
    int res = pfn(CodePage, dwFlags, lpWideCharStr, cchWideChar,
        lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);
    // printf("WideCharToMultiByte %p %s\n", retaddr, lpMultiByteStr);
    MINHOOK_LEAVEFUNC(WideCharToMultiByte);
    return res;
}

#endif

#if 1 // patches
#endif

static bool prepare_console(const char *title)
{
    FILE *fp = fopen("DEBUG_CONSOLE", "rb");
    if (!fp) return false;
    fclose(fp);
    AllocConsole();
    freopen("CONOUT$", "w", stdout);
    system("chcp 936");
    setlocale(LC_ALL, "chs");
    SetConsoleTitleA(title);
    puts(title);
    return true;
}

static bool read_config(const char *cfgpath)
{
    struct hibikicfg_t *cfg = &g_cfg;
    FILE *fp = fopen(cfgpath, "rb");
    if (!fp)
    {
        LOGw("can not find %s\n", cfgpath);
        return false;
    }

    wchar_t line[1024] = {0};
    wchar_t *k = NULL;
    wchar_t *v = NULL;
    fread(line, 2, 1, fp); // skip bom
    if(line[0] != 0xfeff) fseek(fp, 0, SEEK_SET);

#define LOAD_CFG_INT(name) \
    if (!_wcsicmp(k, L"" #name)) cfg->name = _wtoi(v);
#define LOAD_CFG_STR(name) \
    if (!_wcsicmp(k, L"" #name)) wcscpy(cfg->name, v);
    while (fgetws(line, sizeof(line)/2, fp))
    {
        k = wcstok(line, L"=\n\r");
        v = wcstok(NULL, L"=\n\r");
    }
#undef LOAD_CFG_INT
#undef LOAD_CFG_STR
    fclose(fp);
    return true;
}

static void init()
{
    // load config
    read_config(CONFIG_PATHA);

    // inline hooks
    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    MINHOOK_BINDEXP(kernel32, MultiByteToWideChar);
    MINHOOK_BINDEXP(kernel32, WideCharToMultiByte);
}

static void deinit()
{
    MINHOOK_UNBIND(MultiByteToWideChar);
    MINHOOK_UNBIND(WideCharToMultiByte);
}

EXPORT void dummy()
{

}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved )
{
    switch( fdwReason )
    {
        case DLL_PROCESS_ATTACH:
            prepare_console("hibiki_patch v0.1.2, developed by devseed");
            winoverride_install(true, CONFIG_PATHA);
            init();
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
        case DLL_PROCESS_DETACH:
            deinit();
            winoverride_uninstall(true);
            break;
    }
    return TRUE;
}

/** history
 * v0.1, initial version
 * v0.1.1, fix MultiByteToWideChar, storage
 * v0.1.2, update winoverride
*/
