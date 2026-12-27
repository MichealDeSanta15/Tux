/* Prebuilt carrier for Windows static TLS relocation (see tls_carrier.rs / teb_peb.rs).
 * Build: cl /nologo /LD /O1 /GS- tls_carrier.c /Fe:tls_carrier.dll
 * Copy tls_carrier.dll to tls_carrier.bin. */
__declspec(thread) unsigned char pengvin_tls_template[131072] = { 0x50, 0x56, 0x4e, 0x31 };
__declspec(dllexport) int pengvin_tls_carrier(void) { return pengvin_tls_template[0]; }
int __stdcall DllMain(void *module, unsigned long reason, void *reserved) {
    (void)module; (void)reason; (void)reserved; return 1;
}
