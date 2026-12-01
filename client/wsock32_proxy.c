/*
 * wsock32.dll proxy (generated from the export table of Windows XP SP3 wsock32.dll: same names and
 * ordinals). hl.exe imports WSOCK32.dll, so a copy in the Half-Life folder is loaded at process start,
 * before the engine runs: this gives fastdl a load point that does not depend on Miles loading *.asi.
 * Every export jumps to the same export of the system wsock32.dll, loaded by full path.
 */
#include <windows.h>

#define WS_ORDINALS 1143
void *g_ws_real[WS_ORDINALS];

static int __stdcall ws_missing(void)
{
	SetLastError(ERROR_PROC_NOT_FOUND);
	return -1;
}

static const WORD g_ws_ords[] = {
	1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
	51, 52, 53, 54, 55, 56, 57,
	101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116,
	151, 500, 1000,
	1100, 1101, 1102, 1103, 1104, 1105, 1106, 1107, 1108, 1109, 1110,
	1111, 1112, 1113, 1114, 1115, 1116, 1117, 1118, 1119, 1120,
	1130, 1140, 1141, 1142
};

int WsProxyInit(void)
{
	char path[MAX_PATH];
	HMODULE m;
	size_t i;
	UINT n = GetSystemDirectoryA(path, MAX_PATH - 16);
	if (!n || n >= MAX_PATH - 16)
		return 0;
	lstrcatA(path, "\\wsock32.dll");
	m = LoadLibraryA(path);
	if (!m)
		return 0;
	for (i = 0; i < sizeof(g_ws_ords) / sizeof(g_ws_ords[0]); i++)
	{
		WORD ord = g_ws_ords[i];
		void *fn = (void *)GetProcAddress(m, (LPCSTR)(ULONG_PTR)ord);
		g_ws_real[ord] = fn ? fn : (void *)ws_missing;
	}
	return 1;
}

/* jmp [g_ws_real + 4*ordinal] - registers and stack untouched, so any calling convention passes through */
#define WS_STUB(ord) __asm__(".globl _ws_stub_" #ord "\n_ws_stub_" #ord ":\n\tjmp *_g_ws_real+(" #ord "*4)\n")

WS_STUB(1); WS_STUB(2); WS_STUB(3); WS_STUB(4); WS_STUB(5); WS_STUB(6); WS_STUB(7); WS_STUB(8);
WS_STUB(9); WS_STUB(10); WS_STUB(11); WS_STUB(12); WS_STUB(13); WS_STUB(14); WS_STUB(15); WS_STUB(16);
WS_STUB(17); WS_STUB(18); WS_STUB(19); WS_STUB(20); WS_STUB(21); WS_STUB(22); WS_STUB(23); WS_STUB(24);
WS_STUB(51); WS_STUB(52); WS_STUB(53); WS_STUB(54); WS_STUB(55); WS_STUB(56); WS_STUB(57);
WS_STUB(101); WS_STUB(102); WS_STUB(103); WS_STUB(104); WS_STUB(105); WS_STUB(106); WS_STUB(107); WS_STUB(108);
WS_STUB(109); WS_STUB(110); WS_STUB(111); WS_STUB(112); WS_STUB(113); WS_STUB(114); WS_STUB(115); WS_STUB(116);
WS_STUB(151); WS_STUB(500); WS_STUB(1000);
WS_STUB(1100); WS_STUB(1101); WS_STUB(1102); WS_STUB(1103); WS_STUB(1104); WS_STUB(1105); WS_STUB(1106);
WS_STUB(1107); WS_STUB(1108); WS_STUB(1109); WS_STUB(1110); WS_STUB(1111); WS_STUB(1112); WS_STUB(1113);
WS_STUB(1114); WS_STUB(1115); WS_STUB(1116); WS_STUB(1117); WS_STUB(1118); WS_STUB(1119); WS_STUB(1120);
WS_STUB(1130); WS_STUB(1140); WS_STUB(1141); WS_STUB(1142);
